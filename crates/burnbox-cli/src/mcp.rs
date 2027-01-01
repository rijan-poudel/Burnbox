//! `burnbox mcp` — a Model Context Protocol server (JSON-RPC 2.0 over stdio,
//! newline-delimited) that exposes burnbox's sandbox lifecycle to coding
//! agents. Zero external crates: the JSON codec is `burnbox_core::util::Json`.
//!
//! Tools: `audit`, `run`, `diff`, `pull`, `ports`, `ls`, `burn`.
//!
//! Guardrails enforced in MCP mode (the transport refuses, it never asks):
//! * `--danger-mount-rw` and `--expose-lan` are refused at the protocol
//!   boundary **and** re-checked in the CLI parser (the parser rejects
//!   `--danger-mount-rw` and `--expose-lan` is never set here), so a host
//!   directory is never mounted and port proxies never bind non-loopback.
//! * At most `--max-sandboxes` (default 2) sandboxes may be alive at once.
//! * `run` has a default exec timeout (120 s, `--exec-timeout SECS`); `pull`
//!   is preview-only (`dry_run`) unless the caller passes `dry_run: false`.
//! * `exec` is capped at 600 s and refuses `dangerously*` arguments.
//! * Every sandbox created by the server is burned when the server exits, on
//!   EOF on stdin, and on SIGINT/SIGTERM (the same CleanupGuard the CLI uses).

use crate::cli::{self, McpArgs};
use crate::BurnOutcome;
use crate::run;
use crate::state;
use crate::workdirs;
use burnbox_core::types::{BackendSelection, NetMode, Profile, RunStatus, Tier};
use burnbox_core::util::Json;
use burnbox_safety::pull::{compute_diff, pull_changes, render_diff};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::Instant;

pub const PROTOCOL_VERSION: &str = "2025-06-18";
pub const DEFAULT_MAX_SANDBOXES: usize = 2;
pub const DEFAULT_EXEC_TIMEOUT_SECS: u64 = 120;
/// Hard ceiling for the MCP `exec` tool (a long build, not a dev server).
pub const MAX_EXEC_SECS: u64 = 600;
/// Arguments an agent must never talk burnbox into honouring in MCP mode.
const FORBIDDEN_ARGS: &[&str] = &[
    "--danger-mount-rw",
    "--mount-rw",
    "--expose-lan",
    "--expose-lan=true",
];

static STOP: AtomicBool = AtomicBool::new(false);
static STOP_SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn handle_stop_signal(sig: i32) {
    STOP_SIGNAL.store(sig, Ordering::SeqCst);
    STOP.store(true, Ordering::SeqCst);
}

#[cfg(unix)]
mod sig {
    extern "C" {
        pub fn signal(sig: i32, handler: usize) -> usize;
    }
    pub const SIGHUP: i32 = 1;
    pub const SIGINT: i32 = 2;
    pub const SIGPIPE: i32 = 13;
    pub const SIGTERM: i32 = 15;
    pub const SIG_DFL: usize = 0;
    pub fn install(handler: extern "C" fn(i32)) {
        let h = handler as *const () as usize;
        // SAFETY: the handler only touches atomics (async-signal-safe).
        unsafe {
            signal(SIGINT, h);
            signal(SIGTERM, h);
            signal(SIGHUP, h);
            signal(SIGPIPE, SIG_DFL);
        }
    }
    pub fn uninstall() {
        unsafe {
            signal(SIGINT, SIG_DFL);
            signal(SIGTERM, SIG_DFL);
            signal(SIGHUP, SIG_DFL);
        }
    }
}

#[cfg(not(unix))]
mod sig {
    pub const SIGINT: i32 = 2;
    pub const SIGTERM: i32 = 15;
    pub fn install(_handler: extern "C" fn(i32)) {}
    pub fn uninstall() {}
}

pub fn stop_requested() -> bool {
    STOP.load(Ordering::SeqCst)
}
pub fn reset_stop() {
    STOP.store(false, Ordering::SeqCst);
    STOP_SIGNAL.store(0, Ordering::SeqCst);
}

// ---------------------------------------------------------------------------
// JSON-RPC 2.0 envelope
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Id {
    Num(i64),
    Str(String),
}

impl Id {
    fn to_json(&self) -> Json {
        match self {
            Id::Num(n) => Json::Num(*n),
            Id::Str(s) => Json::Str(s.clone()),
        }
    }
    fn from_json(v: &Json) -> Option<Self> {
        match v {
            Json::Num(n) => Some(Id::Num(*n)),
            Json::Str(s) => Some(Id::Str(s.clone())),
            _ => None,
        }
    }
}

/// Standard JSON-RPC 2.0 error codes, plus the MCP/server range.
pub const PARSE_ERROR: i64 = -32700;
pub const INVALID_REQUEST: i64 = -32600;
pub const METHOD_NOT_FOUND: i64 = -32601;
pub const INVALID_PARAMS: i64 = -32602;
pub const INTERNAL_ERROR: i64 = -32603;
/// Implementation-defined server errors.
pub const GUARDRAIL_DENIED: i64 = -32001;
pub const TIMEOUT: i64 = -32002;

/// One parsed request. `id == None` means a notification (no reply at all).
#[derive(Debug, Clone)]
pub struct Request {
    pub id: Option<Id>,
    pub method: String,
    pub params: Option<Json>,
}

#[derive(Debug)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
}

impl RpcError {
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

// ---------------------------------------------------------------------------
// Handler: transport-independent MCP logic (unit-testable without a process)
// ---------------------------------------------------------------------------

pub struct McpServer {
    pub max_sandboxes: usize,
    pub exec_timeout_secs: u64,
    /// Sandbox ids created by this server (burned on exit / `burn --all`).
    pub owned: Vec<String>,
}

impl McpServer {
    pub fn new(cfg: &McpArgs) -> Self {
        Self {
            max_sandboxes: cfg.max_sandboxes.unwrap_or(DEFAULT_MAX_SANDBOXES),
            exec_timeout_secs: cfg
                .exec_timeout_secs
                .unwrap_or(DEFAULT_EXEC_TIMEOUT_SECS)
                .min(MAX_EXEC_SECS),
            owned: Vec::new(),
        }
    }

    /// Handles one raw line of JSON. Returns the response line, or `None` for
    /// notifications (which must not be answered).
    pub fn handle_line(&mut self, line: &str) -> Option<String> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }
        let parsed = match Json::parse(trimmed) {
            Ok(v) => v,
            Err(e) => {
                return Some(error_response(
                    None,
                    PARSE_ERROR,
                    &format!("invalid JSON: {e}"),
                ))
            }
        };
        self.handle_value(parsed)
    }

    pub fn handle_value(&mut self, value: Json) -> Option<String> {
        let obj = match value {
            Json::Obj(o) => o,
            _ => {
                return Some(error_response(
                    None,
                    INVALID_REQUEST,
                    "a JSON-RPC request must be an object",
                ))
            }
        };
        let id = obj.get("id").and_then(Id::from_json);
        let method = match obj.get("method").and_then(Json::as_str) {
            Some(m) => m.to_string(),
            None => {
                return id.map(|id| {
                    error_response(
                        Some(id),
                        INVALID_REQUEST,
                        "missing 'method' (this server does not accept responses)",
                    )
                })
            }
        };
        // JSON-RPC version field: be lenient about absent, strict about a
        // wrong literal.
        if let Some(v) = obj.get("jsonrpc").and_then(Json::as_str) {
            if v != "2.0" {
                return id.map(|id| {
                    error_response(
                        Some(id),
                        INVALID_REQUEST,
                        &format!("unsupported jsonrpc version '{v}' (expected \"2.0\")"),
                    )
                });
            }
        }
        let req = Request {
            id,
            method,
            params: obj.get("params").cloned(),
        };
        // Notifications (`notifications/*`, or any request without an id) get
        // no response at all — not even an error.
        let id = req.id.clone()?;
        match self.dispatch(&req) {
            Ok(result) => Some(success_response(id, result)),
            Err(e) => Some(error_response(Some(id), e.code, &e.message)),
        }
    }

    fn dispatch(&mut self, req: &Request) -> Result<Json, RpcError> {
        match req.method.as_str() {
            "initialize" => Ok(self.initialize_result()),
            "ping" => Ok(obj(vec![])),
            "tools/list" => Ok(obj(vec![("tools", Json::Arr(tool_definitions()))])),
            "tools/call" => self.call_tool(req.params.as_ref()),
            "resources/list" => Ok(obj(vec![("resources", Json::Arr(vec![]))])),
            "resources/templates/list" => Ok(obj(vec![(
                "resourceTemplates",
                Json::Arr(vec![]),
            )])),
            "prompts/list" => Ok(obj(vec![("prompts", Json::Arr(vec![]))])),
            other => Err(RpcError::new(
                METHOD_NOT_FOUND,
                format!("unknown method '{other}'"),
            )),
        }
    }

    fn initialize_result(&self) -> Json {
        obj(vec![
            ("protocolVersion", Json::Str(PROTOCOL_VERSION.into())),
            (
                "capabilities",
                obj(vec![("tools", obj(vec![("listChanged", Json::Bool(false))]))]),
            ),
            (
                "serverInfo",
                obj(vec![
                    ("name", Json::Str("burnbox".into())),
                    ("version", Json::Str(env!("CARGO_PKG_VERSION").into())),
                ]),
            ),
            (
                "instructions",
                Json::Str(
                    "Burnbox runs untrusted repos in ephemeral sandboxes. Typical flow: \
                     audit(target) to see the PASS/WARN/FAIL security receipt, run(target) to \
                     boot a sandbox, diff(run_id) to inspect changes, pull(run_id) to preview \
                     host changes (dry_run default) then apply with dry_run:false, burn(run_id) \
                     to destroy it. Guardrails: no host directory mounts, no LAN exposure, at \
                     most the configured number of concurrent sandboxes."
                        .into(),
                ),
            ),
        ])
    }

    // ------------------------------------------------------------------ tools

    fn call_tool(&mut self, params: Option<&Json>) -> Result<Json, RpcError> {
        let params = params.ok_or_else(|| RpcError::new(INVALID_PARAMS, "missing params"))?;
        let name = params
            .get("name")
            .and_then(Json::as_str)
            .ok_or_else(|| RpcError::new(INVALID_PARAMS, "tools/call needs params.name"))?;
        let empty = Json::Obj(BTreeMap::new());
        let args = match params.get("arguments") {
            Some(Json::Obj(_)) => params.get("arguments").unwrap(),
            Some(_) => {
                return Err(RpcError::new(
                    INVALID_PARAMS,
                    "tools/call params.arguments must be an object",
                ))
            }
            None => &empty,
        };
        match name {
            "audit" => self.tool_audit(args),
            "run" => self.tool_run(args),
            "diff" => self.tool_diff(args),
            "pull" => self.tool_pull(args),
            "ports" => self.tool_ports(args),
            "ls" => self.tool_ls(args),
            "burn" => self.tool_burn(args),
            other => Err(RpcError::new(
                INVALID_PARAMS,
                format!("unknown tool '{other}' (have: audit, run, diff, pull, ports, ls, burn)"),
            )),
        }
    }

    fn tool_audit(&mut self, args: &Json) -> Result<Json, RpcError> {
        // Refuse dangerous arguments BEFORE doing any work: the receipt is
        // printed for a refused request so the caller sees the reason.
        if let Some(msg) = forbidden_argument(args) {
            return Ok(tool_result(msg, true, Some(error_data(GUARDRAIL_DENIED, "guardrail"))));
        }
        let target = match resolve_target_arg(args) {
            Ok(t) => t,
            Err(e) => return Ok(tool_error(e)),
        };
        let AuditRequest {
            tier,
            profile,
            net,
            allow,
            allow_upload,
            gpu,
            clipboard,
            max_cpus,
            max_mem,
            include_deps,
            fast,
            backend,
        } = audit_request(args)?;
        let audit_args = cli::AuditArgs {
            target: Some(target.display().to_string()),
            tier,
            backend,
            profile,
            net,
            allow,
            allow_upload,
            gpu,
            clipboard,
            max_cpus,
            max_mem,
            include_deps,
            fast,
        };
        let outcome = match run::audit_capture(&audit_args) {
            Ok(o) => o,
            Err(e) => return Ok(tool_error(e)),
        };
        // The audit receipt is the tool text; structuredContent carries the
        // verdict so an agent does not have to parse the render.
        let report = outcome.report;
        let structured = obj(vec![
            ("passed", Json::Bool(report.passed)),
            (
                "checks",
                Json::Arr(
                    report
                        .checks
                        .iter()
                        .map(|c| {
                            obj(vec![
                                ("label", Json::Str(c.label.clone())),
                                ("status", Json::Str(c.status.tag().into())),
                                ("detail", Json::Str(c.detail.clone())),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "skipped_secrets",
                Json::Arr(report.skipped_secrets.iter().cloned().map(Json::Str).collect()),
            ),
            (
                "scrubbed_files",
                Json::Arr(report.scrubbed_files.iter().cloned().map(Json::Str).collect()),
            ),
        ]);
        Ok(tool_result(
            outcome.text,
            !report.passed,
            Some(structured),
        ))
    }

    fn tool_run(&mut self, args: &Json) -> Result<Json, RpcError> {
        // Guardrail 1: dangerous arguments are refused outright.
        if let Some(msg) = forbidden_argument(args) {
            return Ok(tool_result(msg, true, Some(error_data(GUARDRAIL_DENIED, "guardrail"))));
        }
        // Guardrail 2: concurrent sandbox cap. Counts every live sandbox this
        // host knows about (running with a live pid, or kept for diff/pull) plus
        // any id this server created — so a stale CLI sandbox counts too.
        let _ = self.reap_owned();
        let live = self.live_sandbox_ids();
        if live.len() >= self.max_sandboxes {
            return Ok(tool_result(
                format!(
                    "refused: {} sandbox(es) already running (cap = {} in MCP mode): {}. \
                     Burn one first: burn(run_id: \"{}\").",
                    live.len(),
                    self.max_sandboxes,
                    live.join(", "),
                    live.first().cloned().unwrap_or_default()
                ),
                true,
                Some(error_data(GUARDRAIL_DENIED, "sandbox-cap")),
            ));
        }
        let target = match resolve_target_arg(args) {
            Ok(t) => t,
            Err(e) => return Ok(tool_error(e)),
        };
        let run_req = RunRequest::from_json(args)?;
        // `run` in MCP mode is always `--exec <cmd>` (never a long-running
        // interactive sandbox: the server has no terminal to attach to).
        let exec_cmd = match args.get("exec").and_then(Json::as_str) {
            Some(s) if !s.trim().is_empty() => s.to_string(),
            _ => {
                return Ok(tool_result(
                    "refused: the MCP `run` tool requires an `exec` command (a command to run \
                     inside the sandbox and return). Use audit first, or pass exec: \"...\"."
                        .to_string(),
                    true,
                    Some(error_data(INVALID_PARAMS, "missing-exec")),
                ))
            }
        };
        let timeout = self.exec_timeout_secs;
        let run_args = cli::RunArgs {
            target: Some(target.display().to_string()),
            tier: run_req.tier,
            backend: run_req.backend,
            profile: run_req.profile,
            net: run_req.net,
            allow: run_req.allow,
            allow_upload: run_req.allow_upload,
            gpu: run_req.gpu,
            clipboard: run_req.clipboard,
            ports: vec![],
            open: false,
            max_mem: run_req.max_mem,
            max_cpus: run_req.max_cpus,
            max_disk: None,
            keep: run_req.keep,
            dry_run: run_req.dry_run,
            exec: Some(exec_cmd),
            cmd: None,
            env: run_req.env,
            include_deps: run_req.include_deps,
            expose_lan: false, // guardrail: MCP never exposes LAN
            fast: run_req.fast,
            timings: false,
            no_warm: false,
            no_cache: false,
        };
        let started = Instant::now();
        if run_args.dry_run {
            // A dry-run never boots: run it inline and return the plan.
            let (text, ok) = run::run_dry_run_capture(&run_args);
            return Ok(tool_result(
                text,
                !ok,
                Some(obj(vec![
                    ("dry_run", Json::Bool(true)),
                    ("ok", Json::Bool(ok)),
                ])),
            ));
        }
        // Real boot via this same binary (`burnbox run --exec ...`), capturing
        // output and enforcing the wall-clock timeout. A kept run stays alive
        // for diff/pull/burn; an unkept run auto-burns and leaves nothing.
        let text = run::run_exec_with_timeout_capture(&run_args, timeout);
        let elapsed_ms = started.elapsed().as_millis() as i64;
        match text {
            Ok((out, code)) => {
                // Identify the sandbox this run created: it is the newest
                // manifest pointing at our target (only a --keep run has one).
                let mut run_id = String::new();
                if run_args.keep {
                    if let Ok(all) = state::list_manifests() {
                        if let Some(m) = all
                            .into_iter()
                            .filter(|m| m.target == target)
                            .max_by(|a, b| a.created_at.cmp(&b.created_at))
                        {
                            run_id = m.id.clone();
                            if !self.owned.contains(&run_id) {
                                self.owned.push(run_id.clone());
                            }
                        }
                    }
                }
                let structured = obj(vec![
                    ("exit_code", Json::Num(code as i64)),
                    ("elapsed_ms", Json::Num(elapsed_ms)),
                    ("run_id", Json::Str(run_id)),
                ]);
                let body = if out.trim().is_empty() {
                    format!("(no output; exit code {code})")
                } else {
                    out
                };
                Ok(tool_result(body, code != 0, Some(structured)))
            }
            Err(e) => Ok(tool_result(
                format!(
                    "refused: `burnbox run` did not complete: {e} \
                     (MCP timeout = {timeout}s; change it with `burnbox mcp --exec-timeout SECS`).",
                ),
                true,
                Some(error_data(TIMEOUT, "timeout")),
            )),
        }
    }

    fn tool_diff(&mut self, args: &Json) -> Result<Json, RpcError> {
        let manifest = match self.resolve_manifest_arg(args) {
            Ok(m) => m,
            Err(e) => return Ok(tool_error(e)),
        };
        // Tart runs export the guest workspace to `pulled/`; Tier 1/mock runs
        // leave the host-side mirror. Accept either.
        let Some(guest_root) = workdirs::guest_snapshot(&manifest.workdir) else {
            return Ok(tool_error(format!(
                "no sandbox workspace for {} ({} or {}) — was this run kept? pass --keep on run",
                manifest.id,
                manifest.workdir.join("pulled").display(),
                workdirs::mirror_dir(&manifest.workdir).display()
            )));
        };
        match compute_diff(&manifest.target, &guest_root) {
            Ok(changes) => {
                let mut text = render_diff(&changes);
                if changes.is_empty() {
                    text.push_str("(no changes inside the sandbox)\n");
                }
                let files: Vec<Json> = changes
                    .iter()
                    .map(|c| {
                        obj(vec![
                            ("path", Json::Str(c.path.clone())),
                            (
                                "kind",
                                Json::Str(match &c.kind {
                                    burnbox_safety::pull::ChangeKind::Added(_) => "added".into(),
                                    burnbox_safety::pull::ChangeKind::Modified { .. } => {
                                        "modified".to_string()
                                    }
                                    burnbox_safety::pull::ChangeKind::Deleted(_) => {
                                        "deleted".to_string()
                                    }
                                }),
                            ),
                        ])
                    })
                    .collect();
                Ok(tool_result(
                    text,
                    false,
                    Some(obj(vec![
                        ("run_id", Json::Str(manifest.id.clone())),
                        ("files", Json::Arr(files)),
                    ])),
                ))
            }
            Err(e) => Ok(tool_error(e)),
        }
    }

    fn tool_pull(&mut self, args: &Json) -> Result<Json, RpcError> {
        let manifest = match self.resolve_manifest_arg(args) {
            Ok(m) => m,
            Err(e) => return Ok(tool_error(e)),
        };
        // Guardrail: preview/dry-run is the default. Only an explicit
        // `dry_run: false` writes to the host (and still with the baseline
        // conflict check + lossless backup in burnbox-safety::pull).
        let dry_run = args
            .get("dry_run")
            .and_then(Json::as_bool)
            .unwrap_or(true);
        let force = args.get("force").and_then(Json::as_bool).unwrap_or(false);
        let subpath = args
            .get("subpath")
            .and_then(Json::as_str)
            .map(str::to_string)
            .filter(|s| !s.trim().is_empty());
        // Either the guest export (Tart) or the host mirror (Tier 1/mock).
        let Some(guest_root) = workdirs::guest_snapshot(&manifest.workdir) else {
            return Ok(tool_error(format!(
                "no sandbox workspace for {} ({} or {}) — nothing to pull",
                manifest.id,
                manifest.workdir.join("pulled").display(),
                workdirs::mirror_dir(&manifest.workdir).display()
            )));
        };
        let changes = match compute_diff(&manifest.target, &guest_root) {
            Ok(c) => c,
            Err(e) => return Ok(tool_error(e)),
        };
        let selected: Vec<_> = changes
            .iter()
            .filter(|c| match &subpath {
                None => true,
                Some(sub) => {
                    let sub = sub.trim_end_matches('/');
                    c.path == sub || c.path.starts_with(&format!("{sub}/"))
                }
            })
            .cloned()
            .collect();
        if dry_run {
            if selected.is_empty() {
                return Ok(tool_result(
                    "(nothing to pull — no changes inside the sandbox)\n".into(),
                    false,
                    Some(obj(vec![
                        ("dry_run", Json::Bool(true)),
                        ("applied", Json::Arr(vec![])),
                    ])),
                ));
            }
            let mut text = String::from(
                "PREVIEW ONLY — nothing was written to the host. \
                 Pass dry_run:false to apply these changes (a lossless backup is taken \
                 under ~/.burnbox/backups and `burnbox undo <id>` restores it):\n\n",
            );
            text.push_str(&render_diff(&selected));
            let files: Vec<Json> = selected
                .iter()
                .map(|c| Json::Str(c.path.clone()))
                .collect();
            return Ok(tool_result(
                text,
                false,
                Some(obj(vec![
                    ("dry_run", Json::Bool(true)),
                    ("would_apply", Json::Arr(files)),
                ])),
            ));
        }
        let baseline = workdirs::load_baseline(&manifest.workdir);
        let backups = match state::backups_dir() {
            Ok(b) => b,
            Err(e) => return Ok(tool_error(e)),
        };
        match pull_changes(
            &manifest.target,
            &guest_root,
            &baseline,
            subpath.as_deref(),
            force,
            &backups,
            &manifest.id,
        ) {
            Ok(report) => {
                let applied: Vec<Json> = report.applied.iter().cloned().map(Json::Str).collect();
                let backed_up: Vec<Json> =
                    report.backed_up.iter().cloned().map(Json::Str).collect();
                let mut text = if report.applied.is_empty() {
                    "(nothing to pull)\n".to_string()
                } else {
                    let mut s = format!(
                        "pulled {} file(s) into {}\n",
                        report.applied.len(),
                        manifest.target.display()
                    );
                    for f in &report.applied {
                        s.push_str(&format!("  + {f}\n"));
                    }
                    if !report.backed_up.is_empty() {
                        s.push_str(&format!(
                            "  backup: {} overwritten host files backed up; undo with `burnbox undo {}`\n",
                            report.backed_up.len(),
                            manifest.id
                        ));
                    }
                    s
                };
                if report.applied.is_empty() {
                    text.truncate(text.trim_end().len()); // keep the line tidy
                }
                Ok(tool_result(
                    text.trim_end().to_string(),
                    false,
                    Some(obj(vec![
                        ("dry_run", Json::Bool(false)),
                        ("run_id", Json::Str(manifest.id.clone())),
                        ("applied", Json::Arr(applied)),
                        ("backed_up", Json::Arr(backed_up)),
                    ])),
                ))
            }
            Err(e) => Ok(tool_error(e)),
        }
    }

    fn tool_ports(&mut self, args: &Json) -> Result<Json, RpcError> {
        let manifest = match self.resolve_manifest_arg(args) {
            Ok(m) => m,
            Err(e) => return Ok(tool_error(e)),
        };
        if manifest.forwarded_ports.is_empty() {
            return Ok(tool_result(
                "(no forwarded ports recorded for this sandbox — run it with --open or -p PORT)"
                    .to_string(),
                false,
                Some(obj(vec![
                    ("run_id", Json::Str(manifest.id.clone())),
                    ("ports", Json::Arr(vec![])),
                ])),
            ));
        }
        let mut text = format!("Forwarded ports for {}:\n", manifest.id);
        let mut ports = Vec::new();
        for (guest, addr) in &manifest.forwarded_ports {
            let url = if addr.ip().to_string() == "127.0.0.1" || addr.ip().to_string() == "::1" {
                format!("http://localhost:{}", addr.port())
            } else {
                format!("http://{}:{}", addr.ip(), addr.port())
            };
            text.push_str(&format!("  {url}  (guest :{guest})\n"));
            ports.push(obj(vec![
                ("guest_port", Json::Num(*guest as i64)),
                ("host", Json::Str(addr.to_string())),
                ("url", Json::Str(url)),
            ]));
        }
        Ok(tool_result(
            text.trim_end().to_string(),
            false,
            Some(obj(vec![
                ("run_id", Json::Str(manifest.id.clone())),
                ("ports", Json::Arr(ports)),
            ])),
        ))
    }

    fn tool_ls(&mut self, _args: &Json) -> Result<Json, RpcError> {
        let manifests = match state::list_manifests() {
            Ok(m) => m,
            Err(e) => return Ok(tool_error(e)),
        };
        let mut text = String::from("Sandboxes:\n");
        if manifests.is_empty() {
            text.push_str("  (none)\n");
        }
        let mut rows = Vec::new();
        for m in &manifests {
            let alive = m.status == RunStatus::Running && state::pid_alive(m.pid);
            text.push_str(&format!(
                "  {}  status={}  tier={}  pid={}  alive={}  target={}\n",
                m.id,
                m.status,
                m.tier.as_str(),
                m.pid,
                if alive { "yes" } else { "no" },
                m.target.display()
            ));
            rows.push(obj(vec![
                ("run_id", Json::Str(m.id.clone())),
                ("status", Json::Str(m.status.to_string())),
                ("tier", Json::Str(m.tier.as_str().into())),
                ("backend", Json::Str(m.backend.clone())),
                ("pid", Json::Num(m.pid as i64)),
                ("alive", Json::Bool(alive)),
                ("target", Json::Str(m.target.display().to_string())),
                ("keep", Json::Bool(m.keep)),
            ]));
        }
        text.push_str(&format!(
            "  ({} total; MCP cap = {})\n",
            manifests.len(),
            self.max_sandboxes
        ));
        Ok(tool_result(
            text.trim_end().to_string(),
            false,
            Some(obj(vec![("sandboxes", Json::Arr(rows))])),
        ))
    }

    fn tool_burn(&mut self, args: &Json) -> Result<Json, RpcError> {
        let all = args.get("all").and_then(Json::as_bool).unwrap_or(false);
        let run_id = args
            .get("run_id")
            .and_then(Json::as_str)
            .map(str::to_string)
            .filter(|s| !s.trim().is_empty());
        if !all && run_id.is_none() {
            return Ok(tool_result(
                "refused: burn needs a run_id (or all:true). Call ls to list sandbox ids."
                    .to_string(),
                true,
                Some(error_data(INVALID_PARAMS, "missing-run-id")),
            ));
        }
        // `all: true` in BurnArgs means "attach to it even if its pid is gone"
        // (the CLI's `--all` semantics). Scoped to the requested id, never to
        // every sandbox on the machine.
        let outcome = match (all, run_id) {
            (true, Some(id)) => match state::resolve_manifest(Some(&id)) {
                Ok(_) => crate::burn_outcome(&cli::BurnArgs {
                    run_id: Some(id),
                    all: true,
                }),
                Err(e) => return Ok(tool_error(e)),
            },
            (true, None) => {
                // Burn every sandbox, one manifest at a time.
                let mut burned = Vec::new();
                let mut warnings = Vec::new();
                let mut rc = 0;
                let ids: Vec<String> = state::list_manifests()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|m| m.id)
                    .collect();
                for id in ids {
                    let o = crate::burn_outcome(&cli::BurnArgs {
                        run_id: Some(id.clone()),
                        all: true,
                    });
                    burned.extend(o.burned);
                    warnings.extend(o.warnings);
                    if o.rc != 0 {
                        rc = o.rc;
                    }
                }
                BurnOutcome {
                    burned,
                    warnings,
                    rc,
                }
            }
            (false, Some(id)) => match state::resolve_manifest(Some(&id)) {
                Ok(_) => crate::burn_outcome(&cli::BurnArgs {
                    run_id: Some(id),
                    all: false,
                }),
                Err(e) => return Ok(tool_error(e)),
            },
            (false, None) => unreachable!("checked above"),
        };
        self.owned.retain(|o| !outcome.burned.contains(o));
        if outcome.rc != 0 && outcome.burned.is_empty() {
            let msg = if outcome.warnings.is_empty() {
                "burn failed".to_string()
            } else {
                outcome.warnings.join("; ")
            };
            return Ok(tool_result(
                format!("refused: {msg}"),
                true,
                Some(error_data(INTERNAL_ERROR, &msg)),
            ));
        }
        let text = if outcome.burned.is_empty() {
            "(nothing to burn)".to_string()
        } else {
            let mut t = format!(
                "burned {} sandbox(es): {}\n(base images untouched)",
                outcome.burned.len(),
                outcome.burned.join(", ")
            );
            if !outcome.warnings.is_empty() {
                t.push_str(&format!("\nwarnings: {}", outcome.warnings.join("; ")));
            }
            t
        };
        Ok(tool_result(
            text,
            false,
            Some(obj(vec![(
                "burned",
                Json::Arr(outcome.burned.iter().cloned().map(Json::Str).collect()),
            )])),
        ))
    }

    /// Every sandbox currently alive on this host: running manifests with a
    /// live pid, kept manifests, and ids this server created whose manifest
    /// vanished (defensive). Used by the concurrency cap and `ls`.
    fn live_sandbox_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = Vec::new();
        for m in state::list_manifests().unwrap_or_default() {
            let alive = m.status == RunStatus::Running && state::pid_alive(m.pid);
            if alive || m.status == RunStatus::Kept {
                ids.push(m.id);
            }
        }
        for id in &self.owned {
            if !ids.contains(id) {
                ids.push(id.clone());
            }
        }
        ids
    }

    /// Removes owned ids whose manifest is gone (burned elsewhere) and returns
    /// the remaining owned ids.
    fn reap_owned(&mut self) -> &[String] {
        self.owned.retain(|id| {
            state::manifest_path(id)
                .map(|p| p.exists())
                .unwrap_or(false)
        });
        &self.owned
    }

    /// Resolves the `run_id` argument (or the most recent sandbox).
    fn resolve_manifest_arg(&self, args: &Json) -> Result<burnbox_core::types::RunManifest, String> {
        let id = args
            .get("run_id")
            .and_then(Json::as_str)
            .map(str::to_string)
            .filter(|s| !s.trim().is_empty());
        state::resolve_manifest(id.as_deref())
    }
}

// ---------------------------------------------------------------------------
// Tool schemas
// ---------------------------------------------------------------------------

fn tool_result(text: String, is_error: bool, structured: Option<Json>) -> Json {
    let mut fields = vec![
        (
            "content",
            Json::Arr(vec![obj(vec![
                ("type", Json::Str("text".into())),
                ("text", Json::Str(text)),
            ])]),
        ),
        ("isError", Json::Bool(is_error)),
    ];
    if let Some(s) = structured {
        fields.push(("structuredContent", s));
    }
    obj(fields)
}

fn tool_error(message: impl Into<String>) -> Json {
    let msg = message.into();
    tool_result(
        format!("error: {msg}"),
        true,
        Some(error_data(INTERNAL_ERROR, &msg)),
    )
}

fn error_data(code: i64, message: &str) -> Json {
    obj(vec![
        ("error", Json::Bool(true)),
        ("code", Json::Num(code)),
        ("message", Json::Str(message.into())),
    ])
}

fn obj(fields: Vec<(&str, Json)>) -> Json {
    let mut m = BTreeMap::new();
    for (k, v) in fields {
        m.insert(k.to_string(), v);
    }
    Json::Obj(m)
}

fn schema(properties: Vec<(&str, Json)>, required: Vec<&str>) -> Json {
    let mut props = BTreeMap::new();
    for (k, v) in properties {
        props.insert(k.to_string(), v);
    }
    obj(vec![
        ("type", Json::Str("object".into())),
        ("properties", Json::Obj(props)),
        (
            "required",
            Json::Arr(required.into_iter().map(|s| Json::Str(s.into())).collect()),
        ),
        ("additionalProperties", Json::Bool(false)),
    ])
}

fn prop(kind: &str, desc: &str) -> Json {
    obj(vec![
        ("type", Json::Str(kind.into())),
        ("description", Json::Str(desc.into())),
    ])
}

fn prop_enum(kind: &str, values: &[&str], desc: &str) -> Json {
    obj(vec![
        ("type", Json::Str(kind.into())),
        ("description", Json::Str(desc.into())),
        (
            "enum",
            Json::Arr(values.iter().map(|s| Json::Str((*s).into())).collect()),
        ),
    ])
}

pub fn tool_definitions() -> Vec<Json> {
    let target_prop = prop(
        "string",
        "Path to the directory (or file) to sandbox, relative to the server working directory or absolute.",
    );
    vec![
        obj(vec![
            ("name", Json::Str("audit".into())),
            (
                "description",
                Json::Str(
                    "Pre-flight security audit: prints the PASS/WARN/FAIL receipt, stripped \
                     secrets and backend readiness for a target. Never boots anything."
                        .into(),
                ),
            ),
            ("inputSchema", schema(vec![
                ("target", target_prop.clone()),
                ("tier", prop_enum("string", &["auto", "lite", "linux", "macos"], "Force a tier (default: auto-routed).")),
                ("backend", prop_enum("string", &["auto", "container", "tart", "seatbelt"], "Isolation engine; container is offline Linux exec only.")),
                ("profile", prop_enum("string", &["web", "api", "android", "macos", "interview", "agent"], "Egress profile (default: auto-detected).")),
                ("net", prop_enum("string", &["allowlist", "nat", "none"], "Network mode (default: allowlist).")),
                ("allow", prop("array", "Extra read-only domains (GET/HEAD only).")),
                ("allow_upload", prop("array", "Extra domains allowed to receive uploads.")),
                ("gpu", prop("boolean", "Request GPU acceleration (Tier 2 only).")),
                ("clipboard", prop("boolean", "Enable host clipboard sharing (default: off).")),
                ("max_cpus", prop("integer", "vCPU ceiling.")),
                ("max_mem", prop("string", "RAM ceiling, e.g. \"4G\".")),
                ("include_deps", prop("boolean", "Include node_modules/target/.venv in the sync.")),
                ("fast", prop("boolean", "Prefer Tier 1 lite for a single script.")),
                ("danger_mount_rw", prop("boolean", "Refused in MCP mode: Burnbox never mounts host directories.")),
                ("expose_lan", prop("boolean", "Refused in MCP mode: port proxies stay on 127.0.0.1.")),
            ], vec![])),
        ]),
        obj(vec![
            ("name", Json::Str("run".into())),
            (
                "description",
                Json::Str(
                    "Boot a sandbox, sync the sanitized target into it, run `exec` inside it \
                     and return the exit code plus output. MCP mode never mounts host \
                     directories, never exposes the LAN, and caps concurrency."
                        .into(),
                ),
            ),
            ("inputSchema", schema(vec![
                ("target", target_prop.clone()),
                ("exec", prop("string", "Command to run inside the sandbox (required).")),
                ("tier", prop_enum("string", &["auto", "lite", "linux", "macos"], "Force a tier.")),
                ("backend", prop_enum("string", &["auto", "container", "tart", "seatbelt"], "Isolation engine; container is offline Linux exec only.")),
                ("profile", prop_enum("string", &["web", "api", "android", "macos", "interview", "agent"], "Egress profile.")),
                ("net", prop_enum("string", &["allowlist", "nat", "none"], "Network mode.")),
                ("allow", prop("array", "Extra read-only domains.")),
                ("allow_upload", prop("array", "Extra upload domains.")),
                ("gpu", prop("boolean", "Request GPU acceleration.")),
                ("clipboard", prop("boolean", "Host clipboard sharing.")),
                ("max_cpus", prop("integer", "vCPU ceiling.")),
                ("max_mem", prop("string", "RAM ceiling, e.g. \"4G\".")),
                ("keep", prop("boolean", "Keep the sandbox after the command (for diff/pull).")),
                ("dry_run", prop("boolean", "Print the plan and receipt only; boot nothing.")),
                ("include_deps", prop("boolean", "Include dep dirs in the sync.")),
                ("fast", prop("boolean", "Prefer Tier 1 lite.")),
                ("env", prop("array", "Explicit KEY=VAL env vars (sensitive names are refused).")),
                ("danger_mount_rw", prop("boolean", "Refused in MCP mode.")),
                ("expose_lan", prop("boolean", "Refused in MCP mode.")),
            ], vec!["exec"])),
        ]),
        obj(vec![
            ("name", Json::Str("diff".into())),
            (
                "description",
                Json::Str("Unified diff of what changed inside a sandbox versus the host target.".into()),
            ),
            ("inputSchema", schema(vec![
                ("run_id", prop("string", "Sandbox id (default: most recent).")),
            ], vec![])),
        ]),
        obj(vec![
            ("name", Json::Str("pull".into())),
            (
                "description",
                Json::Str(
                    "Copy reviewed sandbox changes back to the host. PREVIEW ONLY by default \
                     (nothing is written); pass dry_run:false to apply. A lossless backup is \
                     taken before any overwrite (`burnbox undo` restores it)."
                        .into(),
                ),
            ),
            ("inputSchema", schema(vec![
                ("run_id", prop("string", "Sandbox id (default: most recent).")),
                ("subpath", prop("string", "Limit to a file or directory inside the target.")),
                ("dry_run", prop("boolean", "Preview only (default: true in MCP mode).")),
                ("force", prop("boolean", "Overwrite host files changed since the sandbox started.")),
            ], vec![])),
        ]),
        obj(vec![
            ("name", Json::Str("ports".into())),
            (
                "description",
                Json::Str("Forwarded host→guest localhost URLs for a sandbox.".into()),
            ),
            ("inputSchema", schema(vec![
                ("run_id", prop("string", "Sandbox id (default: most recent).")),
            ], vec![])),
        ]),
        obj(vec![
            ("name", Json::Str("ls".into())),
            (
                "description",
                Json::Str("List sandboxes: id, status, tier, pid, liveness, target.".into()),
            ),
            ("inputSchema", schema(vec![], vec![])),
        ]),
        obj(vec![
            ("name", Json::Str("burn".into())),
            (
                "description",
                Json::Str("Stop and delete a sandbox (base images are never touched).".into()),
            ),
            ("inputSchema", schema(vec![
                ("run_id", prop("string", "Sandbox id to burn.")),
                ("all", prop("boolean", "Burn every sandbox.")),
            ], vec![])),
        ]),
    ]
}

// ---------------------------------------------------------------------------
// Argument validation / guardrails
// ---------------------------------------------------------------------------

/// Returns a refusal message when the arguments ask for a forbidden capability.
///
/// The tool schemas name the two dangerous knobs (`danger_mount_rw`,
/// `expose_lan`) so an agent gets a clear refusal — and the CLI parser refuses
/// the flags themselves as a second, independent layer.
fn forbidden_argument(args: &Json) -> Option<String> {
    if args
        .get("danger_mount_rw")
        .and_then(Json::as_bool)
        .unwrap_or(false)
    {
        return Some(
            "refused: danger_mount_rw is not available in MCP mode. Burnbox never mounts host \
             directories — files cross one way as a sanitized tar stream. Drop the argument and \
             retry."
                .into(),
        );
    }
    if args
        .get("expose_lan")
        .and_then(Json::as_bool)
        .unwrap_or(false)
    {
        return Some(
            "refused: expose_lan is not available in MCP mode. Port proxies bind 127.0.0.1 \
             only, so nothing is reachable from your LAN. Drop the argument and retry."
                .into(),
        );
    }
    // Belt and braces: any string/array argument that smuggles the flags by name.
    for (key, value) in json_fields(args) {
        let lowered = value.to_ascii_lowercase();
        for flag in FORBIDDEN_ARGS {
            let needle = flag.trim_start_matches("--");
            if lowered.contains(needle) {
                return Some(format!(
                    "refused: argument '{key}' contains the forbidden flag '{flag}'. Burnbox \
                     never mounts host directories and never binds non-loopback in MCP mode."
                ));
            }
        }
    }
    None
}

fn json_fields(args: &Json) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Json::Obj(map) = args {
        for (k, v) in map {
            match v {
                Json::Str(s) => out.push((k.clone(), s.clone())),
                Json::Bool(b) => out.push((k.clone(), b.to_string())),
                Json::Num(n) => out.push((k.clone(), n.to_string())),
                Json::Arr(items) => {
                    for item in items {
                        if let Some(s) = item.as_str() {
                            out.push((k.clone(), s.to_string()));
                        }
                    }
                }
                _ => {}
            }
        }
    }
    out
}

fn resolve_target_arg(args: &Json) -> Result<PathBuf, String> {
    let raw = args
        .get("target")
        .and_then(Json::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(".");
    let path = Path::new(raw);
    let cwd = std::env::current_dir().map_err(|e| format!("current dir: {e}"))?;
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    };
    if !abs.exists() {
        return Err(format!(
            "target '{raw}' does not exist (looked in {}). Pass a real path, or use `.` for the server's working directory.",
            cwd.display()
        ));
    }
    fs::canonicalize(&abs).map_err(|e| format!("resolve target '{raw}': {e}"))
}

struct AuditRequest {
    tier: Option<Tier>,
    backend: BackendSelection,
    profile: Option<Profile>,
    net: Option<NetMode>,
    allow: Vec<String>,
    allow_upload: Vec<String>,
    gpu: bool,
    clipboard: Option<bool>,
    max_cpus: Option<u32>,
    max_mem: Option<String>,
    include_deps: bool,
    fast: bool,
}

fn audit_request(args: &Json) -> Result<AuditRequest, RpcError> {
    let r = RunRequest::from_json(args)?;
    Ok(AuditRequest {
        tier: r.tier,
        backend: r.backend,
        profile: r.profile,
        net: r.net,
        allow: r.allow,
        allow_upload: r.allow_upload,
        gpu: r.gpu,
        clipboard: r.clipboard,
        max_cpus: r.max_cpus,
        max_mem: r.max_mem,
        include_deps: r.include_deps,
        fast: r.fast,
    })
}

struct RunRequest {
    tier: Option<Tier>,
    backend: BackendSelection,
    profile: Option<Profile>,
    net: Option<NetMode>,
    allow: Vec<String>,
    allow_upload: Vec<String>,
    gpu: bool,
    clipboard: Option<bool>,
    max_cpus: Option<u32>,
    max_mem: Option<String>,
    keep: bool,
    dry_run: bool,
    include_deps: bool,
    fast: bool,
    env: Vec<(String, String)>,
}

impl RunRequest {
    fn from_json(args: &Json) -> Result<Self, RpcError> {
        let s = |k: &str| -> Option<String> {
            args.get(k)
                .and_then(Json::as_str)
                .map(str::to_string)
                .filter(|v| !v.trim().is_empty())
        };
        let b = |k: &str| args.get(k).and_then(Json::as_bool).unwrap_or(false);
        let tier = match s("tier") {
            None => None,
            Some(v) if v.eq_ignore_ascii_case("auto") => None,
            Some(v) => Some(
                v.parse::<Tier>()
                    .map_err(|e| RpcError::new(INVALID_PARAMS, e))?,
            ),
        };
        let backend = match s("backend") {
            None => BackendSelection::Auto,
            Some(v) => cli::parse_backend(&v)
                .map_err(|e| RpcError::new(INVALID_PARAMS, e))?,
        };
        let profile = match s("profile") {
            None => None,
            Some(v) => Some(
                v.parse::<Profile>()
                    .map_err(|e| RpcError::new(INVALID_PARAMS, e))?,
            ),
        };
        let net = match s("net") {
            None => None,
            Some(v) => Some(
                v.parse::<NetMode>()
                    .map_err(|e| RpcError::new(INVALID_PARAMS, e))?,
            ),
        };
        let str_list = |k: &str| -> Vec<String> {
            args.get(k)
                .and_then(Json::as_arr)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|i| i.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default()
        };
        let mut env = Vec::new();
        if let Some(items) = args.get("env").and_then(Json::as_arr) {
            for item in items {
                let Some(pair) = item.as_str() else { continue };
                match burnbox_safety::env::parse_env_arg(pair) {
                    Ok(p) => env.push(p),
                    Err(e) => return Err(RpcError::new(INVALID_PARAMS, e)),
                }
            }
        }
        let max_cpus = match args.get("max_cpus").and_then(Json::as_i64) {
            None => None,
            Some(n) if n <= 0 => {
                return Err(RpcError::new(
                    INVALID_PARAMS,
                    "max_cpus must be at least 1",
                ))
            }
            Some(n) => Some(n as u32),
        };
        let clipboard = args.get("clipboard").and_then(Json::as_bool);
        Ok(Self {
            tier,
            backend,
            profile,
            net,
            allow: str_list("allow"),
            allow_upload: str_list("allow_upload"),
            gpu: b("gpu"),
            clipboard,
            max_cpus,
            max_mem: s("max_mem"),
            keep: b("keep"),
            dry_run: b("dry_run"),
            include_deps: b("include_deps"),
            fast: b("fast"),
            env,
        })
    }
}

// ---------------------------------------------------------------------------
// Response helpers
// ---------------------------------------------------------------------------

fn success_response(id: Id, result: Json) -> String {
    obj(vec![
        ("jsonrpc", Json::Str("2.0".into())),
        ("id", id.to_json()),
        ("result", result),
    ])
    .to_json_string()
}

fn error_response(id: Option<Id>, code: i64, message: &str) -> String {
    obj(vec![
        ("jsonrpc", Json::Str("2.0".into())),
        (
            "id",
            match id {
                Some(i) => i.to_json(),
                None => Json::Null,
            },
        ),
        (
            "error",
            obj(vec![
                ("code", Json::Num(code)),
                ("message", Json::Str(message.into())),
            ]),
        ),
    ])
    .to_json_string()
}

// ---------------------------------------------------------------------------
// Transport loop
// ---------------------------------------------------------------------------

/// Runs the stdio server until EOF on stdin or a stop signal. Burns every
/// sandbox this server created before returning.
pub fn cmd_mcp(args: &McpArgs) -> i32 {
    reset_stop();
    sig::install(handle_stop_signal);
    let mut server = McpServer::new(args);
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut reader = std::io::BufReader::new(stdin.lock());
    let mut writer = stdout.lock();
    let mut line = String::new();
    let rc = loop {
        line.clear();
        let mut overlong = false;
        // Bounded read: a client streaming megabytes without a newline must
        // get an error, not exhaust server memory.
        match read_line_bounded(&mut reader, &mut line) {
            Ok(0) => {
                // EOF: the client hung up. Burn everything we started.
                break 0;
            }
            Ok(_) => {
                if stop_requested() {
                    break 0;
                }
                if let Some(resp) = server.handle_line(&line) {
                    if writeln!(writer, "{resp}").is_err() || writer.flush().is_err() {
                        break 0;
                    }
                }
            }
            Err(LineReadError::TooLong) => {
                overlong = true;
            }
            Err(LineReadError::Io(e)) => {
                eprintln!("burnbox mcp: read error: {e}");
                break 1;
            }
        }
        if overlong {
            let msg = format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{{\"code\":{PARSE_ERROR},\"message\":\"input line exceeds {MAX_LINE_BYTES} bytes\"}}}}"
            );
            if writeln!(writer, "{msg}").is_err() || writer.flush().is_err() {
                break 0;
            }
        }
        if stop_requested() {
            break 0;
        }
    };
    // Clean shutdown: burn any sandbox this server left alive. A burn that
    // failed is reported and makes the exit non-zero — "burned on exit" must
    // never be printed for a sandbox whose VM survived (its manifest is kept,
    // so `burnbox gc` retries).
    let (burned, failed) = burn_owned_on_exit(&server.owned);
    for (id, err) in &failed {
        eprintln!("burnbox mcp: could not burn {id} on exit: {err}");
    }
    if !burned.is_empty() {
        eprintln!("burnbox mcp: burned on exit: {}", burned.join(", "));
    }
    if !failed.is_empty() {
        eprintln!(
            "burnbox mcp: kept for `burnbox gc`: {}",
            failed
                .iter()
                .map(|(id, _)| id.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    sig::uninstall();
    if failed.is_empty() { rc } else { 1 }
}

/// Burns every sandbox this server still owns, returning `(burned_ids,
/// (id, error) pairs)`. A failed burn keeps its manifest so `burnbox gc`
/// retries — the caller must not report it as burned.
pub fn burn_owned_on_exit(owned: &[String]) -> (Vec<String>, Vec<(String, String)>) {
    let mut burned = Vec::new();
    let mut failed = Vec::new();
    for id in owned {
        match burn_one(id) {
            None => burned.push(id.clone()),
            Some(err) => failed.push((id.clone(), err)),
        }
    }
    (burned, failed)
}

/// Largest single JSON-RPC line accepted from a client (4 MiB). The biggest
/// legitimate request is a `pull` apply with a long path list.
const MAX_LINE_BYTES: u64 = 4 * 1024 * 1024;

enum LineReadError {
    TooLong,
    Io(std::io::Error),
}

/// Reads one newline-terminated line, refusing to buffer more than
/// `MAX_LINE_BYTES`. Returns the number of bytes consumed (`0` on EOF): on an
/// overlong line the rest of the line is drained so the stream stays framed.
fn read_line_bounded<R: std::io::BufRead>(
    reader: &mut R,
    out: &mut String,
) -> Result<usize, LineReadError> {
    let mut raw: Vec<u8> = Vec::new();
    let mut too_long = false;
    loop {
        let mut byte = [0u8; 1];
        match reader.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                if byte[0] == b'\n' {
                    break;
                }
                if raw.len() as u64 >= MAX_LINE_BYTES {
                    too_long = true;
                    continue;
                }
                raw.push(byte[0]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(LineReadError::Io(e)),
        }
    }
    if raw.is_empty() && !too_long {
        return Ok(0);
    }
    if too_long {
        return Err(LineReadError::TooLong);
    }
    *out = String::from_utf8_lossy(&raw).into_owned();
    Ok(raw.len())
}

/// Burns one sandbox id through the same code path as `burnbox burn <id>`,
/// forcing `all`-style stop+delete semantics when the owning process is gone.
fn burn_one(id: &str) -> Option<String> {
    let m = match state::resolve_manifest(Some(id)) {
        Ok(m) => m,
        Err(e) => return Some(e),
    };
    // `all: true` here means "stop it even if it still claims to be running":
    // in MCP mode the server owns its sandboxes, and a stale pid must not make
    // an agent unable to clean up.
    let args = cli::BurnArgs {
        run_id: Some(m.id.clone()),
        all: true,
    };
    let outcome = crate::burn_outcome(&args);
    if outcome.rc == 0 {
        None
    } else {
        Some(format!(
            "burn {} returned {} ({})",
            m.id,
            outcome.rc,
            outcome.warnings.join("; ")
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use burnbox_core::util::now_iso8601;

    fn line(server: &mut McpServer, raw: &str) -> Option<String> {
        server.handle_line(raw)
    }

    fn parse_resp(raw: &str) -> Json {
        Json::parse(raw).unwrap()
    }

    /// Tests that set `BURNBOX_HOME` must not run concurrently with ANY other
    /// test that sets a process-global env var (warm pool, bench, …): Rust runs
    /// all unit tests of this binary in one process, so the lock is crate-wide.
    fn env_lock() -> std::sync::MutexGuard<'static, ()> {
        crate::test_env::lock()
    }

    fn tmp_home(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "burnbox-mcp-unit-{tag}-{}-{}",
            std::process::id(),
            burnbox_core::util::short_random_hex()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn initialize_reports_protocol_capabilities_and_server_info() {
        let mut s = McpServer::new(&McpArgs::default());
        let resp = line(
            &mut s,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}"#,
        )
        .unwrap();
        let v = parse_resp(&resp);
        assert_eq!(v.get("jsonrpc").and_then(Json::as_str), Some("2.0"));
        assert_eq!(v.get("id").and_then(Json::as_i64), Some(1));
        assert_eq!(
            v.get("result")
                .and_then(|r| r.get("protocolVersion"))
                .and_then(Json::as_str),
            Some(PROTOCOL_VERSION)
        );
        assert_eq!(
            v.get("result")
                .and_then(|r| r.get("serverInfo"))
                .and_then(|i| i.get("name"))
                .and_then(Json::as_str),
            Some("burnbox")
        );
        assert!(v.get("result").and_then(|r| r.get("instructions")).is_some());
    }

    #[test]
    fn notifications_never_get_a_response() {
        let mut s = McpServer::new(&McpArgs::default());
        assert_eq!(
            line(&mut s, r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#),
            None
        );
        assert_eq!(line(&mut s, r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}"#), None);
        // Blank lines and a stray response object are ignored, not answered.
        assert_eq!(line(&mut s, "   "), None);
        // A stray response object (no method) gets an INVALID_REQUEST reply,
        // because it carries an id the client expects a response for.
        let stray = line(&mut s, r#"{"jsonrpc":"2.0","id":9,"result":{}}"#).unwrap();
        assert!(
            Json::parse(&stray)
                .unwrap()
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(Json::as_i64)
                == Some(INVALID_REQUEST)
        );
    }

    #[test]
    fn malformed_json_and_unknown_methods_return_jsonrpc_errors() {
        let mut s = McpServer::new(&McpArgs::default());
        let v = parse_resp(&line(&mut s, "{not json").unwrap());
        let err = v.get("error").unwrap();
        assert_eq!(err.get("code").and_then(Json::as_i64), Some(PARSE_ERROR));
        assert!(v.get("id").map(|i| *i == Json::Null).unwrap_or(false));

        let v = parse_resp(
            &line(
                &mut s,
                r#"{"jsonrpc":"2.0","id":"abc","method":"nope/nope"}"#,
            )
            .unwrap(),
        );
        assert_eq!(
            v.get("error").and_then(|e| e.get("code")).and_then(Json::as_i64),
            Some(METHOD_NOT_FOUND)
        );
        assert_eq!(
            v.get("id").and_then(Json::as_str),
            Some("abc"),
            "string ids are echoed verbatim"
        );

        // Wrong jsonrpc version is refused, not silently accepted.
        let v = parse_resp(
            &line(&mut s, r#"{"jsonrpc":"1.0","id":4,"method":"ping"}"#).unwrap(),
        );
        assert_eq!(
            v.get("error").and_then(|e| e.get("code")).and_then(Json::as_i64),
            Some(INVALID_REQUEST)
        );
    }

    #[test]
    fn tools_list_exposes_exactly_the_documented_seven_tools() {
        let mut s = McpServer::new(&McpArgs::default());
        let v = parse_resp(&line(&mut s, r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#).unwrap());
        let tools = v
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(Json::as_arr)
            .unwrap();
        let names: Vec<&str> = tools
            .iter()
            .filter_map(|t| t.get("name").and_then(Json::as_str))
            .collect();
        assert_eq!(names, vec!["audit", "run", "diff", "pull", "ports", "ls", "burn"]);
        for t in tools {
            let schema = t.get("inputSchema").unwrap();
            assert_eq!(schema.get("type").and_then(Json::as_str), Some("object"));
            assert!(t.get("description").and_then(Json::as_str).is_some());
        }
    }

    #[test]
    fn guardrail_refuses_danger_mount_rw_and_expose_lan() {
        let mut s = McpServer::new(&McpArgs::default());
        for (tool, arg) in [
            ("audit", "danger_mount_rw"),
            ("audit", "expose_lan"),
            ("run", "danger_mount_rw"),
            ("run", "expose_lan"),
        ] {
            let req = format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"{tool}","arguments":{{"target":".","exec":"true","{arg}":true}}}}}}"#
            );
            let v = parse_resp(&line(&mut s, &req).unwrap());
            let result = v.get("result").unwrap();
            assert_eq!(
                result.get("isError").and_then(Json::as_bool),
                Some(true),
                "{tool}.{arg} must be refused"
            );
            let text = result
                .get("content")
                .and_then(Json::as_arr)
                .and_then(|a| a.first())
                .and_then(|c| c.get("text"))
                .and_then(Json::as_str)
                .unwrap();
            assert!(text.contains("refused"), "{tool} {arg}: {text}");
            assert!(
                text.contains("MCP mode"),
                "refusal must say why: {tool} {arg}: {text}"
            );
            // structuredContent carries a machine-readable denial code
            assert_eq!(
                result
                    .get("structuredContent")
                    .and_then(|s| s.get("code"))
                    .and_then(Json::as_i64),
                Some(GUARDRAIL_DENIED)
            );
        }
    }

    #[test]
    fn guardrail_scans_string_arguments_for_forbidden_flags() {
        let mut s = McpServer::new(&McpArgs::default());
        let req = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run","arguments":{"target":".","exec":"echo hi --danger-mount-rw"}}}"#;
        let v = parse_resp(&line(&mut s, req).unwrap());
        let result = v.get("result").unwrap();
        assert_eq!(result.get("isError").and_then(Json::as_bool), Some(true));
        let text = result
            .get("content")
            .and_then(Json::as_arr)
            .and_then(|a| a.first())
            .and_then(|c| c.get("text"))
            .and_then(Json::as_str)
            .unwrap();
        assert!(text.contains("forbidden flag"), "{text}");
    }

    #[test]
    fn run_requires_an_exec_command_and_a_real_target() {
        let mut s = McpServer::new(&McpArgs::default());
        let v = parse_resp(
            &line(
                &mut s,
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run","arguments":{"target":"."}}}"#,
            )
            .unwrap(),
        );
        let text = v
            .get("result")
            .and_then(|r| r.get("content"))
            .and_then(Json::as_arr)
            .and_then(|a| a.first())
            .and_then(|c| c.get("text"))
            .and_then(Json::as_str)
            .unwrap();
        assert!(text.contains("requires an `exec` command"), "{text}");

        let v = parse_resp(
            &line(
                &mut s,
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"audit","arguments":{"target":"definitely-not-a-real-path-xyz"}}}"#,
            )
            .unwrap(),
        );
        let text = v
            .get("result")
            .and_then(|r| r.get("content"))
            .and_then(Json::as_arr)
            .and_then(|a| a.first())
            .and_then(|c| c.get("text"))
            .and_then(Json::as_str)
            .unwrap();
        assert!(text.contains("does not exist"), "{text}");
    }

    #[test]
    fn run_request_rejects_future_backends_like_the_cli() {
        let request = Json::parse(r#"{"backend":"libkrun"}"#).unwrap();
        let error = match RunRequest::from_json(&request) {
            Err(error) => error,
            Ok(_) => panic!("libkrun must be rejected by MCP"),
        };
        assert_eq!(error.code, INVALID_PARAMS);
        assert!(error.message.contains("future engine"), "{}", error.message);

        let request = Json::parse(r#"{"backend":"container"}"#).unwrap();
        assert_eq!(
            RunRequest::from_json(&request).unwrap().backend,
            BackendSelection::Container
        );
    }

    #[test]
    fn sandbox_cap_blocks_the_third_run() {
        let _guard = env_lock();
        let mut s = McpServer::new(&McpArgs {
            max_sandboxes: Some(2),
            exec_timeout_secs: None,
        });
        // Two live manifests that look owned by this server.
        let a = format!("bb-cap-a-{}", std::process::id());
        let b = format!("bb-cap-b-{}", std::process::id());
        s.owned.push(a.clone());
        s.owned.push(b.clone());
        let req = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run","arguments":{"target":".","exec":"echo hi"}}}"#;
        // reap_owned() removes ids whose manifest is missing; create fake ones.
        let home = tmp_home("cap");
        // state_dir() honours BURNBOX_HOME, which is process-global — only this
        // test touches it, and it restores it on exit.
        let prev = std::env::var_os("BURNBOX_HOME");
        std::env::set_var("BURNBOX_HOME", &home);
        let runs = home.join("state").join("runs");
        fs::create_dir_all(&runs).unwrap();
        for id in [&a, &b] {
            let m = run_manifest_for_cap(id);
            fs::write(runs.join(format!("{id}.json")), m.to_json()).unwrap();
        }
        let v = parse_resp(&line(&mut s, req).unwrap());
        match prev {
            Some(p) => std::env::set_var("BURNBOX_HOME", p),
            None => std::env::remove_var("BURNBOX_HOME"),
        }
        let result = v.get("result").unwrap();
        assert_eq!(result.get("isError").and_then(Json::as_bool), Some(true));
        let text = result
            .get("content")
            .and_then(Json::as_arr)
            .and_then(|a| a.first())
            .and_then(|c| c.get("text"))
            .and_then(Json::as_str)
            .unwrap();
        assert!(text.contains("cap = 2"), "{text}");
        assert!(text.contains("already running"), "{text}");
        let _ = fs::remove_dir_all(&home);
    }

    fn run_manifest_for_cap(id: &str) -> burnbox_core::types::RunManifest {
        burnbox_core::types::RunManifest {
            id: id.to_string(),
            target: PathBuf::from("/tmp"),
            tier: Tier::Lite,
            profile: Profile::Web,
            backend: "mock".into(),
            pid: std::process::id(),
            created_at: now_iso8601(),
            keep: false,
            status: RunStatus::Running,
            workdir: PathBuf::from("/tmp"),
            host_bind: "127.0.0.1".parse().unwrap(),
            forwarded_ports: vec![],
            egress_token: "tok".into(),
            parent: None,
            vm_name: None,
        }
    }

    #[test]
    fn pull_is_preview_only_by_default() {
        let _guard = env_lock();
        let home = tmp_home("pull");
        let target = home.join("target");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("app.txt"), "host-v1").unwrap();
        let workdir = home.join("state").join("runs").join("bb-pull-preview");
        let mirror = workdir.join("sandbox").join("workspace");
        fs::create_dir_all(&mirror).unwrap();
        fs::write(mirror.join("app.txt"), "sandbox-v2").unwrap();
        let prev = std::env::var_os("BURNBOX_HOME");
        std::env::set_var("BURNBOX_HOME", &home);
        let m = burnbox_core::types::RunManifest {
            id: "bb-pull-preview".into(),
            target: target.clone(),
            tier: Tier::Lite,
            profile: Profile::Web,
            backend: "mock".into(),
            pid: std::process::id(),
            created_at: now_iso8601(),
            keep: true,
            status: RunStatus::Kept,
            workdir: workdir.clone(),
            host_bind: "127.0.0.1".parse().unwrap(),
            forwarded_ports: vec![],
            egress_token: "tok".into(),
            parent: None,
            vm_name: None,
        };
        fs::create_dir_all(workdir.clone()).unwrap();
        fs::write(workdir.join("bb-pull-preview.json"), "").unwrap();
        let runs = home.join("state").join("runs");
        fs::create_dir_all(&runs).unwrap();
        fs::write(runs.join("bb-pull-preview.json"), m.to_json()).unwrap();
        // A real run records the host baseline; without it `pull_changes`
        // refuses to overwrite a file it cannot prove is unchanged (fail closed).
        let baseline: BTreeMap<String, String> = [(
            "app.txt".to_string(),
            burnbox_core::util::sha256_hex(b"host-v1"),
        )]
        .into_iter()
        .collect();
        workdirs::save_baseline(&workdir, &baseline).unwrap();

        let mut s = McpServer::new(&McpArgs::default());
        // No dry_run flag => preview only, host file untouched.
        let v = parse_resp(
            &line(
                &mut s,
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pull","arguments":{"run_id":"bb-pull-preview"}}}"#,
            )
            .unwrap(),
        );
        let sc = v.get("result").and_then(|r| r.get("structuredContent")).unwrap();
        assert_eq!(sc.get("dry_run").and_then(Json::as_bool), Some(true));
        assert_eq!(
            fs::read_to_string(target.join("app.txt")).unwrap(),
            "host-v1",
            "preview must never write to the host"
        );
        // Explicit dry_run:false applies and backs up.
        let v = parse_resp(
            &line(
                &mut s,
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"pull","arguments":{"run_id":"bb-pull-preview","dry_run":false}}}"#,
            )
            .unwrap(),
        );
        let sc = v.get("result").and_then(|r| r.get("structuredContent")).unwrap();
        assert_eq!(sc.get("dry_run").and_then(Json::as_bool), Some(false));
        assert_eq!(
            fs::read_to_string(target.join("app.txt")).unwrap(),
            "sandbox-v2"
        );
        match prev {
            Some(p) => std::env::set_var("BURNBOX_HOME", p),
            None => std::env::remove_var("BURNBOX_HOME"),
        }
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn ls_and_burn_operate_on_real_manifests_and_protect_bases() {
        let _guard = env_lock();
        let home = tmp_home("lsburn");
        let workdir = home.join("state").join("runs").join("bb-ish");
        fs::create_dir_all(&workdir).unwrap();
        fs::write(workdir.join("scratch.txt"), "x").unwrap();
        let m = burnbox_core::types::RunManifest {
            id: "bb-ish".into(),
            target: PathBuf::from("/tmp"),
            tier: Tier::Linux,
            profile: Profile::Web,
            backend: "mock".into(),
            pid: 999_999, // dead pid: burn is allowed
            created_at: now_iso8601(),
            keep: true,
            status: RunStatus::Kept,
            workdir: workdir.clone(),
            host_bind: "127.0.0.1".parse().unwrap(),
            forwarded_ports: vec![],
            egress_token: "tok".into(),
            parent: None,
            vm_name: None,
        };
        let prev = std::env::var_os("BURNBOX_HOME");
        std::env::set_var("BURNBOX_HOME", &home);
        let runs = home.join("state").join("runs");
        fs::create_dir_all(&runs).unwrap();
        fs::write(runs.join("bb-ish.json"), m.to_json()).unwrap();

        let mut s = McpServer::new(&McpArgs::default());
        let v = parse_resp(&line(&mut s, r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ls","arguments":{}}}"#).unwrap());
        let text = v
            .get("result")
            .and_then(|r| r.get("content"))
            .and_then(Json::as_arr)
            .and_then(|a| a.first())
            .and_then(|c| c.get("text"))
            .and_then(Json::as_str)
            .unwrap();
        assert!(text.contains("bb-ish"), "ls must list the manifest: {text}");
        assert!(text.contains("status=kept"), "{text}");

        let v = parse_resp(&line(&mut s, r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"burn","arguments":{"run_id":"bb-ish"}}}"#).unwrap());
        let text = v
            .get("result")
            .and_then(|r| r.get("content"))
            .and_then(Json::as_arr)
            .and_then(|a| a.first())
            .and_then(|c| c.get("text"))
            .and_then(Json::as_str)
            .unwrap();
        assert!(text.contains("burned 1 sandbox"), "{text}");
        assert!(text.contains("base images untouched"), "{text}");
        assert!(!runs.join("bb-ish.json").exists(), "manifest removed");
        assert!(!workdir.exists(), "workdir removed");
        match prev {
            Some(p) => std::env::set_var("BURNBOX_HOME", p),
            None => std::env::remove_var("BURNBOX_HOME"),
        }
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn exit_burn_reports_a_failed_vm_delete_instead_of_claiming_success() {
        let _guard = env_lock();
        let home = tmp_home("exit-burn-fail");
        let bin = home.join("bin");
        fs::create_dir_all(&bin).unwrap();
        let shim = bin.join("tart");
        fs::write(
            &shim,
            "#!/bin/sh\nif [ \"$1\" = delete ]; then echo busy >&2; exit 1; fi\nexit 0\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let old_path = std::env::var("PATH").unwrap_or_default();
        std::env::set_var("PATH", format!("{}:{old_path}", bin.display()));
        let prev = std::env::var_os("BURNBOX_HOME");
        std::env::set_var("BURNBOX_HOME", &home);

        let workdir = home.join("state").join("runs").join("bb-tart-fail");
        fs::create_dir_all(&workdir).unwrap();
        let m = burnbox_core::types::RunManifest {
            id: "bb-tart-fail".into(),
            target: PathBuf::from("/tmp"),
            tier: Tier::Linux,
            profile: Profile::Agent,
            backend: "tart".into(),
            pid: 999_999,
            created_at: now_iso8601(),
            keep: false,
            status: RunStatus::Kept,
            workdir: workdir.clone(),
            host_bind: "127.0.0.1".parse().unwrap(),
            forwarded_ports: vec![],
            egress_token: "tok".into(),
            parent: Some("warm-tartfail1".into()),
            vm_name: Some("burnbox-warm-tartfail1".into()),
        };
        let runs = home.join("state").join("runs");
        fs::create_dir_all(&runs).unwrap();
        fs::write(runs.join("bb-tart-fail.json"), m.to_json()).unwrap();

        let owned = vec!["bb-tart-fail".to_string()];
        let (burned, failed) = burn_owned_on_exit(&owned);
        assert!(burned.is_empty(), "must not claim a burned VM: {burned:?}");
        assert_eq!(failed.len(), 1, "{failed:?}");
        assert!(failed[0].1.contains("tart"), "{failed:?}");
        assert!(
            runs.join("bb-tart-fail.json").exists(),
            "manifest kept so `burnbox gc` retries the delete"
        );

        std::env::set_var("PATH", old_path);
        match prev {
            Some(p) => std::env::set_var("BURNBOX_HOME", p),
            None => std::env::remove_var("BURNBOX_HOME"),
        }
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn diff_reports_changes_between_host_and_mirror() {
        let _guard = env_lock();
        let home = tmp_home("diff");
        let target = home.join("target");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("a.txt"), "one\n").unwrap();
        let workdir = home.join("state").join("runs").join("bb-diffy");
        let mirror = workdir.join("sandbox").join("workspace");
        fs::create_dir_all(&mirror).unwrap();
        fs::write(mirror.join("a.txt"), "two\n").unwrap();
        fs::write(mirror.join("new.txt"), "added\n").unwrap();
        let m = burnbox_core::types::RunManifest {
            id: "bb-diffy".into(),
            target: target.clone(),
            tier: Tier::Lite,
            profile: Profile::Web,
            backend: "mock".into(),
            pid: std::process::id(),
            created_at: now_iso8601(),
            keep: true,
            status: RunStatus::Kept,
            workdir: workdir.clone(),
            host_bind: "127.0.0.1".parse().unwrap(),
            forwarded_ports: vec![],
            egress_token: "tok".into(),
            parent: None,
            vm_name: None,
        };
        let prev = std::env::var_os("BURNBOX_HOME");
        std::env::set_var("BURNBOX_HOME", &home);
        let runs = home.join("state").join("runs");
        fs::create_dir_all(&runs).unwrap();
        fs::write(runs.join("bb-diffy.json"), m.to_json()).unwrap();

        let mut s = McpServer::new(&McpArgs::default());
        let v = parse_resp(&line(&mut s, r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"diff","arguments":{"run_id":"bb-diffy"}}}"#).unwrap());
        let text = v
            .get("result")
            .and_then(|r| r.get("content"))
            .and_then(Json::as_arr)
            .and_then(|a| a.first())
            .and_then(|c| c.get("text"))
            .and_then(Json::as_str)
            .unwrap();
        assert!(text.contains("--- a/a.txt"), "{text}");
        assert!(text.contains("+two"), "{text}");
        assert!(text.contains("added"), "{text}");
        match prev {
            Some(p) => std::env::set_var("BURNBOX_HOME", p),
            None => std::env::remove_var("BURNBOX_HOME"),
        }
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn encode_decode_roundtrip_of_the_envelope() {
        let id = Id::Str("req-7".into());
        let resp = success_response(id.clone(), obj(vec![("ok", Json::Bool(true))]));
        let v = Json::parse(&resp).unwrap();
        assert_eq!(v.get("id").and_then(Json::as_str), Some("req-7"));
        assert_eq!(
            Id::from_json(v.get("id").unwrap()),
            Some(Id::Str("req-7".into()))
        );
        assert_eq!(Id::from_json(&Json::Num(3)), Some(Id::Num(3)));
        assert_eq!(Id::from_json(&Json::Null), None);
        assert_eq!(
            Json::parse(&error_response(None, PARSE_ERROR, "bad"))
                .unwrap()
                .get("id"),
            Some(&Json::Null)
        );
    }
}
