//! Full `burnbox run` lifecycle orchestrator: audit → plan → (dry-run exit) →
//! boot → sync → signal-trapped wait → guard-enforced burn.

use crate::cli::{AuditArgs, RunArgs};
use crate::state;
use crate::ui;
use crate::warm;
use crate::workdirs;
use burnbox_backend::traits::{GuestTransport, HypervisorBackend, InstanceHandle};
use burnbox_backend::{select_backend, MockBackend};
use burnbox_core::types::{
    AuditReport, BackendSelection, NetMode, Profile, RunManifest, RunStatus, SandboxSpec, Tier,
};
use burnbox_core::util::{now_iso8601, parse_size};
use burnbox_core::{build_spec, resolve_route, Config};
use burnbox_net::egress::ProxyHandle;
use burnbox_net::portmap::{ForwardResult, PortBridge, PortMap};
use burnbox_net::portwatch::{PortWatcher, StreamingPortWatcher};
use burnbox_safety::audit::evaluate;
use burnbox_safety::env::filter_env;
use burnbox_safety::sanitizer::{sanitize_to_tar, SanitizeOptions};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

static INTERRUPTED: AtomicBool = AtomicBool::new(false);
static SIGNAL_RECEIVED: AtomicI32 = AtomicI32::new(0);

extern "C" fn handle_signal(sig: i32) {
    SIGNAL_RECEIVED.store(sig, Ordering::SeqCst);
    INTERRUPTED.store(true, Ordering::SeqCst);
}

#[cfg(unix)]
mod sig {
    use super::handle_signal;
    extern "C" {
        pub fn signal(sig: i32, handler: usize) -> usize;
    }
    pub const SIGHUP: i32 = 1;
    pub const SIGINT: i32 = 2;
    pub const SIGPIPE: i32 = 13;
    pub const SIGTERM: i32 = 15;
    pub const SIG_DFL: usize = 0;
    pub fn install() {
        let handler = handle_signal as *const () as usize;
        // SAFETY: `handle_signal` only touches atomics (async-signal-safe).
        unsafe {
            signal(SIGINT, handler);
            signal(SIGTERM, handler);
            signal(SIGHUP, handler);
        }
    }
    pub fn restore_sigpipe_default() {
        // SAFETY: restoring SIG_DFL makes `burnbox ... | head` exit quietly
        // instead of hitting Rust's broken-pipe panic.
        unsafe {
            signal(SIGPIPE, SIG_DFL);
        }
    }
}

#[cfg(not(unix))]
mod sig {
    pub const SIGHUP: i32 = 1;
    pub const SIGINT: i32 = 2;
    pub const SIGPIPE: i32 = 13;
    pub const SIGTERM: i32 = 15;
    pub const SIG_DFL: usize = 0;
    pub fn install() {}
    pub fn restore_sigpipe_default() {}
}

fn install_signal_handlers() {
    sig::install();
    sig::restore_sigpipe_default();
}

/// Restores the default SIGPIPE disposition for this process.
///
/// Rust's runtime ignores SIGPIPE, which turns `burnbox ls | head` (or any
/// command piped into a short-lived reader) into a "failed printing to stdout:
/// Broken pipe" panic. Every subcommand should die quietly like a normal Unix
/// tool when its reader goes away; `main` calls this once at startup.
pub fn restore_sigpipe_default() {
    sig::restore_sigpipe_default();
}

pub fn reset_signal_state() {
    INTERRUPTED.store(false, Ordering::SeqCst);
    SIGNAL_RECEIVED.store(0, Ordering::SeqCst);
}

pub fn interrupted() -> bool {
    INTERRUPTED.load(Ordering::SeqCst)
}

fn signal_name(sig: i32) -> &'static str {
    match sig {
        2 => "SIGINT",
        15 => "SIGTERM",
        1 => "SIGHUP",
        _ => "signal",
    }
}

fn host_env_pairs() -> Vec<(String, String)> {
    std::env::vars().collect()
}

fn resolve_target(target: Option<&str>) -> Result<PathBuf, String> {
    let raw = target.unwrap_or(".");
    let path = PathBuf::from(raw);
    let cwd = std::env::current_dir().map_err(|e| format!("current dir: {e}"))?;
    let abs = if path.is_absolute() {
        path
    } else {
        cwd.join(path)
    };
    if !abs.exists() {
        return Err(not_found_message(raw, &cwd));
    }
    std::fs::canonicalize(&abs).map_err(|e| format!("resolve target '{raw}': {e}"))
}

/// A missing target is almost always a wrong path (or a placeholder copied from
/// a README). Say exactly what was not found: a relative path was resolved
/// against the current directory, but an absolute path has nothing to do with
/// it, so never mention cwd there. The way forward is always a real command —
/// never an example path the reader might paste verbatim.
fn not_found_message(raw: &str, cwd: &Path) -> String {
    let mut msg = if Path::new(raw).is_absolute() {
        format!("target '{raw}' does not exist")
    } else {
        format!(
            "target '{raw}' does not exist (looked in {})",
            cwd.display()
        )
    };
    // Running from the Burnbox checkout? Point at the bundled sample app.
    let sample = cwd.join("examples").join("hello-web");
    if sample.is_dir() {
        msg.push_str("\n  try the bundled sample: burnbox run examples/hello-web --open");
        return msg;
    }
    // Anywhere else: point at the directory the reader is actually standing in.
    msg.push_str("\n  run it from inside your project directory: burnbox run . --open");
    msg
}

struct Plan {
    spec: SandboxSpec,
    sanitize: burnbox_safety::sanitizer::SanitizeReport,
    tar: Vec<u8>,
    audit: AuditReport,
    decision_signals: Vec<String>,
    backend_id: &'static str,
    backend: Arc<dyn HypervisorBackend>,
    selection: BackendSelection,
    selection_reason: String,
    prereq_hints: Vec<String>,
    /// Command launched for an interactive run (explicit `--cmd`, else detected
    /// from the target). `None` -> the sandbox stays up with no guest process.
    run_cmd: Option<String>,
    /// True when `run_cmd` came from auto-detection rather than `--cmd`.
    run_cmd_detected: bool,
}

#[allow(clippy::too_many_arguments)]
fn build_plan(
    id: &str,
    target: &std::path::Path,
    tier_override: Option<Tier>,
    profile_override: Option<Profile>,
    net_override: Option<NetMode>,
    allow: &[String],
    allow_upload: &[String],
    gpu: bool,
    clipboard: Option<bool>,
    max_mem: Option<String>,
    max_cpus: Option<u32>,
    max_disk: Option<String>,
    ports: &[u16],
    keep: bool,
    dry_run: bool,
    open_browser: bool,
    include_deps: bool,
    expose_lan: bool,
    fast: bool,
    env_extra: &[(String, String)],
    exec_cmd: Option<String>,
    cmd: Option<String>,
    backend_selection: BackendSelection,
) -> Result<Plan, String> {
    let config = Config::load().unwrap_or_else(|e| {
        ui::warn_line(&format!("config.toml invalid ({e}); using built-in defaults"));
        Config::builtin()
    });
    let decision = resolve_route(target, fast, tier_override, profile_override);
    let host_bind = if expose_lan {
        Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
    } else {
        None
    };
    let mut spec = build_spec(
        id.to_string(),
        target.to_path_buf(),
        decision.tier,
        decision.profile,
        &config,
        net_override,
        allow.to_vec(),
        allow_upload.to_vec(),
        gpu,
        clipboard,
        max_mem,
        max_cpus,
        max_disk,
        ports.to_vec(),
        keep,
        dry_run,
        open_browser,
        include_deps,
        expose_lan,
        fast,
        env_extra.to_vec(),
        exec_cmd.clone(),
        host_bind,
    );
    // Validate volume/CPU envelopes early (fail closed, before any boot).
    if parse_size(&spec.max_mem)? == 0 {
        return Err("--max-mem must be greater than 0 (e.g. 4G)".into());
    }
    if parse_size(&spec.max_disk)? == 0 {
        return Err("--max-disk must be greater than 0 (e.g. 20G)".into());
    }
    if spec.max_cpus == 0 {
        return Err("--max-cpus must be at least 1".into());
    }
    let (allowed, blocked) = filter_env(host_env_pairs(), &spec.env);
    spec.env = allowed;
    spec.backend = backend_selection;
    // A long-running web command needs localhost forwarding.  Automatic
    // selection therefore keeps Tart+Softnet; an explicit offline container
    // request is rejected below rather than silently changing engine.
    let forwarding_requested = spec.open_browser
        || !spec.ports.is_empty()
        || (spec.exec_cmd.is_none()
            && (cmd.is_some() || burnbox_core::router::detect_run_command(target).is_some()));
    let choice = select_backend(&spec, &config, !forwarding_requested)?;
    let mut backend = choice.backend;
    let mut selection_reason = choice.reason;
    if backend.id() == "container" && forwarding_requested {
        return Err(
            "Apple container offline mode cannot provide --open or port forwarding; use --backend tart, or use --exec for a one-shot command"
                .into(),
        );
    }
    if std::env::var("BURNBOX_USE_MOCK").ok().as_deref() == Some("1") {
        backend = Arc::new(MockBackend::new());
        selection_reason = format!("mock override ({selection_reason})");
    }
    if backend.id() == "container" && spec.exec_cmd.is_none() && !spec.dry_run {
        return Err(
            "Apple container offline runs require --exec 'CMD'; interactive port forwarding is only available with --backend tart"
                .into(),
        );
    }
    let (tar, sanitize) =
        sanitize_to_tar(target, SanitizeOptions { include_deps })?;
    let prereqs = backend.check_prereqs(&spec, &config);
    let backend_id = backend.id();
    let audit = evaluate(&spec, &sanitize, &backend.caps(), &prereqs, &blocked, backend_id);
    let prereq_hints = if prereqs.ok { Vec::new() } else { prereqs.hints.clone() };
    // Interactive run entry point: explicit `--cmd`, else auto-detected from the
    // target so `burnbox run ./webapp --open` has something to serve.
    let (run_cmd, run_cmd_detected) = match cmd {
        Some(c) => (Some(c), false),
        None => (burnbox_core::router::detect_run_command(target), true),
    };
    Ok(Plan {
        spec,
        sanitize,
        tar,
        audit,
        decision_signals: decision.signals,
        backend_id,
        backend: Arc::clone(&backend),
        selection: backend_selection,
        selection_reason,
        prereq_hints,
        run_cmd,
        run_cmd_detected,
    })
}

/// Renders the run plan + audit receipt to a String (shared by the terminal
/// printer and the MCP server, which returns it as the `audit` tool's text).
fn render_plan(plan: &Plan) -> String {
    use std::fmt::Write as FmtWrite;
    let spec = &plan.spec;
    let mut buf = String::new();
    let _ = writeln!(buf, "burnbox run — {}", spec.target.display());
    let _ = writeln!(
        buf,
        "  route: tier={} ({}) profile={} net={} target is {}",
        spec.tier,
        spec.tier.description(),
        spec.profile,
        spec.net_mode,
        if spec.target.is_dir() { "a directory" } else { "a file" }
    );
    if !plan.decision_signals.is_empty() {
        let _ = writeln!(buf, "  signals: {}", plan.decision_signals.join("; "));
    }
    let _ = writeln!(
        buf,
        "  envelope: {} vCPU / {} RAM / {} disk / host bind {}",
        spec.max_cpus, spec.max_mem, spec.max_disk, spec.host_bind
    );
    let _ = writeln!(
        buf,
        "  backend: {} ({}; requested={})",
        plan.backend_id,
        plan.selection_reason,
        plan.selection.as_str()
    );
    let _ = writeln!(
        buf,
        "  sync: {} files, {} bytes in sanitized tar",
        plan.sanitize.included.len(),
        plan.tar.len()
    );
    let _ = writeln!(buf);
    let _ = writeln!(buf, "{}", ui::render_audit(&plan.audit));
    let _ = writeln!(buf, "{}", ui::bold("Skipped secrets"));
    let _ = write!(buf, "{}", ui::render_skipped_secrets(&plan.sanitize));
    if !plan.prereq_hints.is_empty() {
        let _ = writeln!(buf);
        let _ = writeln!(buf, "{}", ui::bold("Backend fix"));
        for h in &plan.prereq_hints {
            let _ = writeln!(buf, "  {} {}", ui::dim("fix:"), h);
        }
    }
    buf
}

/// Prints the plan, tolerating a closed stdout pipe (`burnbox audit ... | head`).
fn print_plan_safe(plan: &Plan) -> bool {
    use std::io::Write as IoWrite;
    let buf = render_plan(plan);
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    lock.write_all(buf.as_bytes()).is_ok() && lock.flush().is_ok()
}

fn fail_closed(plan: &Plan) -> Option<i32> {
    if plan.audit.passed {
        return None;
    }
    let failures: Vec<String> = plan
        .audit
        .checks
        .iter()
        .filter(|c| c.status == burnbox_core::types::CheckStatus::Fail)
        .map(|c| format!("{}: {}", c.label, c.detail))
        .collect();
    ui::err_line("refusing to boot — isolation invariants failed (fail closed):");
    for f in &failures {
        eprintln!("    - {f}");
    }
    Some(1)
}

/// One-line description of how listening ports are watched, per backend.
/// Tier 2/3 streams frames from ONE persistent `tart exec` (250 ms cadence);
/// Tier 1 polls the shared host `/proc` directly (no child process at all).
fn watch_mode_label(backend_id: &str, poll_interval_ms: u64) -> String {
    if backend_id == "tart" {
        format!(
            "one persistent `tart exec` stream, a /proc/net/tcp snapshot every {}ms",
            burnbox_net::portwatch::STREAM_INTERVAL_MS
        )
    } else if backend_id == "container" {
        format!(
            "one persistent `container exec` stream, a /proc/net/tcp snapshot every {}ms",
            burnbox_net::portwatch::STREAM_INTERVAL_MS
        )
    } else {
        format!("poll every {poll_interval_ms}ms")
    }
}

/// Describes the start phase without promising a proxy that an offline run
/// never starts. This is shared by terminal and MCP dry-run rendering.
fn start_step_description(net: NetMode) -> String {
    if net == NetMode::None {
        "no egress proxy (offline), net=none".to_string()
    } else {
        format!("egress proxy, per-run token auth, net={net}")
    }
}

fn now_ms_epoch() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

fn check_cpu() -> i32 {
    if cfg!(target_os = "macos") {
        match std::process::Command::new("uname").arg("-m").output() {
            Ok(o) if String::from_utf8_lossy(&o.stdout).trim() == "arm64" => 0,
            _ => {
                ui::err_line("burnbox requires Apple Silicon (arm64) on macOS");
                1
            }
        }
    } else {
        0
    }
}

/// Exit code + printed error of `burnbox audit`, before the receipt.
pub fn cmd_audit(args: &AuditArgs) -> i32 {
    match audit_capture(args) {
        Ok(outcome) => {
            print!("{}", outcome.text);
            if outcome.report.passed {
                0
            } else {
                1
            }
        }
        Err(e) => {
            ui::err_line(&e);
            2
        }
    }
}

/// Captured result of an audit: the rendered receipt text plus the structured
/// report (used by the MCP server so it can return both).
pub struct AuditOutcome {
    pub text: String,
    pub report: AuditReport,
}

/// Builds the plan and renders the audit receipt without printing it.
/// `Err` carries a bad-invocation message (missing target, invalid envelope).
pub fn audit_capture(args: &AuditArgs) -> Result<AuditOutcome, String> {
    let target = resolve_target(args.target.as_deref())?;
    let id = format!("bb-audit-{}", std::process::id());
    let plan = build_plan(
        &id,
        &target,
        args.tier,
        args.profile,
        args.net,
        &args.allow,
        &args.allow_upload,
        args.gpu,
        args.clipboard,
        args.max_mem.clone(),
        args.max_cpus,
        None,
        &[],
        false,
        true,
        false,
        args.include_deps,
        false,
        args.fast,
        &[],
        None,
        None,
        args.backend,
    )?;
    Ok(AuditOutcome {
        text: render_plan(&plan),
        report: plan.audit.clone(),
    })
}

/// Per-phase wall-clock breakdown of one `burnbox run` (`--timings`).
///
/// Every field is a real `Instant::elapsed()` measurement; nothing is
/// estimated. `claim_ms` is "clone/claim": the warm-pool claim when one
/// succeeded, otherwise the `create_instance` (Tart clone) phase.
#[derive(Debug, Clone, Default)]
pub struct Timings {
    pub audit_ms: u128,
    pub claim_ms: u128,
    pub boot_ms: u128,
    pub sync_ms: u128,
    pub first_exec_ms: u128,
    /// Optional lockfile dependency restore/build time.
    pub dependency_cache_ms: u128,
    pub burn_ms: u128,
    /// Pool id of the claimed warm VM, when the fast path was taken.
    pub warm_pool_id: Option<String>,
    /// How long the warm claim itself took (subset of `claim_ms`).
    pub warm_claim_ms: u128,
}

impl Timings {
    pub fn total_ms(&self) -> u128 {
        self.audit_ms
            + self.claim_ms
            + self.boot_ms
            + self.sync_ms
            + self.first_exec_ms
            + self.dependency_cache_ms
            + self.burn_ms
    }
}

/// Renders the `--timings` block. Stable, greppable labels:
/// `audit`, `clone/claim`, `boot/ready`, `sync_in`, `first_exec`, `burn`, `total`.
pub fn render_timings(t: &Timings) -> String {
    use std::fmt::Write as FmtWrite;
    let mut out = String::new();
    let _ = writeln!(out, "timings (ms):");
    for (label, ms) in [
        ("audit", t.audit_ms),
        ("clone/claim", t.claim_ms),
        ("boot/ready", t.boot_ms),
        ("sync_in", t.sync_ms),
        ("first_exec", t.first_exec_ms),
        ("dependency_cache", t.dependency_cache_ms),
        ("burn", t.burn_ms),
        ("total", t.total_ms()),
    ] {
        let _ = writeln!(out, "  {label:<12} {ms}");
    }
    match &t.warm_pool_id {
        Some(id) => {
            let _ = writeln!(
                out,
                "  {:<12} warm {} (claimed in {}ms)",
                "path", id, t.warm_claim_ms
            );
        }
        None => {
            let _ = writeln!(out, "  {:<12} cold", "path");
        }
    }
    out
}

/// Watcher handle the cleanup guard owns: either the polling watcher or the
/// streaming one (with its polling fallback slot, filled if the stream dies
/// for good).
enum PortWatch {
    Poll(PortWatcher),
    Stream {
        stream: Option<StreamingPortWatcher>,
        fallback: Arc<Mutex<Option<PortWatcher>>>,
    },
}

impl PortWatch {
    fn stop(self) {
        match self {
            PortWatch::Poll(w) => w.stop(),
            PortWatch::Stream { stream, fallback } => {
                if let Some(s) = stream {
                    s.stop();
                }
                if let Some(p) = fallback.lock().unwrap().take() {
                    p.stop();
                }
            }
        }
    }
}

struct CleanupGuard {
    armed: Arc<AtomicBool>,
    backend: Arc<dyn HypervisorBackend>,
    handle: burnbox_backend::traits::InstanceHandle,
    proxy: Option<ProxyHandle>,
    /// Extra egress-proxy listeners (e.g. the Tart VM gateway binding).
    extra_proxies: Vec<ProxyHandle>,
    portmap: Arc<PortMap>,
    watcher: Option<PortWatch>,
    keep: bool,
    manifest: Option<RunManifest>,
    workdir: PathBuf,
    cleanup_ran: bool,
}

impl CleanupGuard {
    /// Runs the cleanup and reports it. Returns the milliseconds the actual
    /// work took (stopping services + stopping/destroying the sandbox +
    /// removing state), excluding the human-facing report line so `--timings`
    /// measures work rather than terminal I/O.
    fn run_cleanup(&mut self, reason: &str) -> u128 {
        if self.cleanup_ran {
            return 0;
        }
        self.cleanup_ran = true;
        let started = Instant::now();
        if let Some(w) = self.watcher.take() {
            w.stop();
        }
        self.portmap.stop();
        if let Some(p) = self.proxy.take() {
            p.stop();
        }
        for p in self.extra_proxies.drain(..) {
            p.stop();
        }
        // Always stop the VM; only destroy when not kept.
        let _ = self.backend.stop(&self.handle);
        let report_line = if self.keep {
            if let Some(m) = &self.manifest {
                let mut kept = m.clone();
                kept.status = RunStatus::Kept;
                kept.forwarded_ports = self.portmap.forwarded_ports();
                let _ = state::save_manifest(&kept);
            }
            format!(
                "sandbox kept ({reason}). resume with: burnbox ports {id}  |  burn: burnbox burn {id}",
                id = self.handle.id
            )
        } else {
            // If the sandbox cannot be destroyed (tart missing, delete refused,
            // I/O error) the manifest MUST survive: it is the only record of
            // which VM to delete, and `burnbox gc` / `burnbox burn` will retry.
            match self.backend.destroy(&self.handle) {
                Ok(()) => {
                    if let Some(m) = &self.manifest {
                        let mut burned = m.clone();
                        burned.status = RunStatus::Burned;
                        let _ = state::save_manifest(&burned);
                        let path = state::manifest_path(&burned.id).ok();
                        if let Some(p) = path {
                            let _ = std::fs::remove_file(p);
                        }
                    }
                    let runs_root = state::state_dir().ok();
                    if let Some(root) = runs_root {
                        if self.workdir.starts_with(&root) && self.workdir != root {
                            let _ = burnbox_safety::safefs::remove_under(&root, &self.workdir);
                        }
                    }
                    format!("burned sandbox {} ({reason})", self.handle.id)
                }
                Err(e) => {
                    // Keep the manifest; mark it so `gc` knows it is an orphan.
                    if let Some(m) = &self.manifest {
                        let mut orphaned = m.clone();
                        orphaned.status = RunStatus::Running;
                        let _ = state::save_manifest(&orphaned);
                    }
                    ui::warn_line(&format!(
                        "could not destroy sandbox {} ({e}); its manifest is kept so `burnbox gc` retries",
                        self.handle.id
                    ));
                    format!("burn FAILED for {} ({reason})", self.handle.id)
                }
            }
        };
        let ms = started.elapsed().as_millis();
        ui::ok_line(&report_line);
        ms
    }
}

impl Drop for CleanupGuard {
    fn drop(&mut self) {
        if self.armed.load(Ordering::SeqCst) {
            self.run_cleanup("guard drop");
        }
    }
}

fn try_open_browser(url: &str) {
    let (prog, args): (&str, Vec<&str>) = if cfg!(target_os = "macos") {
        ("open", vec![url])
    } else {
        ("xdg-open", vec![url])
    };
    let _ = std::process::Command::new(prog).args(args).spawn();
}

fn archive_cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn archive_octal(bytes: &[u8]) -> Result<usize, String> {
    let text = archive_cstr(bytes);
    let text = text.trim_matches(|c: char| c == ' ' || c == '\0');
    if text.is_empty() {
        return Ok(0);
    }
    usize::from_str_radix(text, 8).map_err(|_| format!("invalid tar octal field '{text}'"))
}

/// Apple exports a root filesystem, not just `/workspace`. Normalize its
/// absolute/relative spellings without ever allowing a traversal path through.
fn normalize_export_path(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') {
        return Err(format!("unsafe path in container export: '{raw}'"));
    }
    let mut path = raw;
    while let Some(rest) = path.strip_prefix('/') {
        path = rest;
    }
    while let Some(rest) = path.strip_prefix("./") {
        path = rest;
    }
    if path.is_empty() {
        return Ok(".".to_string());
    }
    if path.split('/').any(|part| part == "..") {
        return Err(format!("path traversal in container export: '{raw}'"));
    }
    Ok(path.to_string())
}

fn export_workspace_relative(path: &str) -> Result<Option<String>, String> {
    let path = normalize_export_path(path)?;
    if path == "workspace" {
        return Ok(None);
    }
    let Some(relative) = path.strip_prefix("workspace/") else {
        return Ok(None);
    };
    if relative.is_empty() {
        return Ok(None);
    }
    if relative.contains('\\')
        || relative.contains('\0')
        || relative.split('/').any(|part| part.is_empty() || part == "." || part == "..")
        || !burnbox_core::util::is_safe_relative(Path::new(relative))
    {
        return Err(format!("unsafe workspace path in container export: '{path}'"));
    }
    Ok(Some(relative.to_string()))
}

#[derive(Default)]
struct ExportOverrides {
    path: Option<String>,
    size: Option<usize>,
    long_name: Option<String>,
}

/// Parses POSIX PAX records. Record lengths count bytes, including the length
/// digits, space, key/value, and trailing newline.
fn parse_pax_records(data: &[u8]) -> Result<Vec<(String, String)>, String> {
    let mut records = Vec::new();
    let mut offset = 0usize;
    while offset < data.len() {
        let space = data[offset..]
            .iter()
            .position(|b| *b == b' ')
            .map(|relative| offset + relative)
            .ok_or("malformed PAX record: missing length separator")?;
        let length_text = std::str::from_utf8(&data[offset..space])
            .map_err(|_| "non-UTF-8 PAX record length".to_string())?;
        let length: usize = length_text
            .parse()
            .map_err(|_| format!("invalid PAX record length '{length_text}'"))?;
        let end = offset
            .checked_add(length)
            .ok_or("PAX record length overflow")?;
        if length == 0
            || end > data.len()
            || space + 1 >= end
            || data[end - 1] != b'\n'
        {
            return Err("malformed or truncated PAX record".to_string());
        }
        let record = &data[space + 1..end - 1];
        let equals = record
            .iter()
            .position(|b| *b == b'=')
            .ok_or("malformed PAX record: missing '='")?;
        let key = std::str::from_utf8(&record[..equals])
            .map_err(|_| "non-UTF-8 PAX key".to_string())?;
        let value = std::str::from_utf8(&record[equals + 1..])
            .map_err(|_| "non-UTF-8 PAX value".to_string())?;
        records.push((key.to_string(), value.to_string()));
        offset = end;
    }
    Ok(records)
}

fn apply_pax_records(
    records: Vec<(String, String)>,
    overrides: &mut ExportOverrides,
    global: bool,
) -> Result<(), String> {
    for (key, value) in records {
        match (global, key.as_str()) {
            (false, "path") => overrides.path = Some(value),
            (false, "size") => {
                overrides.size = Some(
                    value
                        .parse()
                        .map_err(|_| format!("invalid PAX size '{value}'"))?,
                );
            }
            // A global path/size would make the meaning of every following
            // header ambiguous. Refuse it rather than risking a workspace escape.
            (true, "path" | "linkpath" | "size") => {
                return Err(format!("unsupported global PAX attribute '{key}'"));
            }
            _ => {}
        }
    }
    Ok(())
}

fn gnu_long_name(data: &[u8]) -> Result<String, String> {
    let end = data.iter().position(|b| *b == 0).unwrap_or(data.len());
    let name = std::str::from_utf8(&data[..end])
        .map_err(|_| "non-UTF-8 GNU long name".to_string())?;
    if name.is_empty() {
        return Err("empty GNU long name".to_string());
    }
    Ok(name.to_string())
}

fn tar_next_offset(data_start: usize, size: usize, archive_len: usize) -> Result<usize, String> {
    let padded = size
        .checked_add(511)
        .ok_or("container export size overflow")?
        / 512
        * 512;
    let next = data_start
        .checked_add(padded)
        .ok_or("container export offset overflow")?;
    if next > archive_len {
        return Err("truncated tar payload or padding".to_string());
    }
    Ok(next)
}

/// Reads regular files below `/workspace` from Apple's rootfs tar. PAX and GNU
/// long-name records are interpreted only for the following real header;
/// entries outside the workspace are skipped, while workspace links, device
/// nodes, traversal, and malformed archives fail closed.
fn container_workspace_files(archive: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut files = Vec::new();
    let mut overrides = ExportOverrides::default();
    let mut offset = 0usize;
    while offset + 512 <= archive.len() {
        let header = &archive[offset..offset + 512];
        if header.iter().all(|b| *b == 0) {
            break;
        }
        let stored_sum = archive_octal(&header[148..156])? as u64;
        let mut check = header.to_vec();
        check[148..156].fill(b' ');
        let computed_sum: u64 = check.iter().map(|b| *b as u64).sum();
        if stored_sum != computed_sum {
            return Err("corrupt tar header in container export".to_string());
        }
        let header_size = archive_octal(&header[124..136])?;
        let data_start = offset
            .checked_add(512)
            .ok_or("container export offset overflow")?;
        let header_data_end = data_start
            .checked_add(header_size)
            .ok_or("container export size overflow")?;
        if header_data_end > archive.len() {
            return Err("truncated tar header payload".to_string());
        }
        let kind = header[156];
        if matches!(kind, b'x' | b'g' | b'L' | b'K') {
            let payload = &archive[data_start..header_data_end];
            match kind {
                b'x' => {
                    let records = parse_pax_records(payload)?;
                    apply_pax_records(records, &mut overrides, false)?;
                }
                b'g' => {
                    let records = parse_pax_records(payload)?;
                    apply_pax_records(records, &mut overrides, true)?;
                }
                b'L' => overrides.long_name = Some(gnu_long_name(payload)?),
                // A long link target is irrelevant to regular files and is
                // rejected if the following real entry is a workspace link.
                b'K' => {}
                _ => unreachable!(),
            }
            offset = tar_next_offset(data_start, header_size, archive.len())?;
            continue;
        }

        let name = archive_cstr(&header[..100]);
        let prefix = archive_cstr(&header[345..500]);
        let header_path = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let raw_path = overrides
            .path
            .clone()
            .or_else(|| overrides.long_name.clone())
            .unwrap_or(header_path);
        let size = overrides.size.unwrap_or(header_size);
        let data_end = data_start
            .checked_add(size)
            .ok_or("container export size overflow")?;
        if data_end > archive.len() {
            return Err(format!("truncated tar payload for '{raw_path}'"));
        }
        let normalized = normalize_export_path(&raw_path)?;
        let relative = export_workspace_relative(&normalized)?;
        let in_workspace = normalized == "workspace" || normalized.starts_with("workspace/");
        if in_workspace {
            match kind {
                b'0' | 0 => {
                    let relative = relative.ok_or_else(|| {
                        format!("container export workspace entry is not a file: '{raw_path}'")
                    })?;
                    files.push((relative, archive[data_start..data_end].to_vec()));
                }
                b'5' => {}
                b'1' | b'2' => {
                    return Err(format!(
                        "refusing link entry '{raw_path}' in container workspace export"
                    ))
                }
                other => {
                    return Err(format!(
                        "unsupported tar type '{}' for workspace entry '{raw_path}'",
                        other as char
                    ))
                }
            }
        }
        offset = tar_next_offset(data_start, size, archive.len())?;
        overrides = ExportOverrides::default();
    }
    if offset < archive.len() && !archive[offset..].iter().all(|b| *b == 0) {
        return Err("trailing garbage in container export".to_string());
    }
    Ok(files)
}

fn fetch_guest_archive(
    backend: &Arc<dyn HypervisorBackend>,
    handle: &burnbox_backend::traits::InstanceHandle,
    mirror: &std::path::Path,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    if burnbox_backend::is_vm_backend(handle.backend.as_str()) {
        let archive_path = mirror.with_extension("guest-export.tar");
        if let Some(parent) = archive_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let result = (|| {
            backend.export_archive(handle, &archive_path)?;
            let archive = std::fs::read(&archive_path)
                .map_err(|e| format!("read guest archive {}: {e}", archive_path.display()))?;
            if handle.backend == "container" {
                return container_workspace_files(&archive);
            }
            let entries = burnbox_core::util::read_tar(&archive)?;
            Ok(entries
                .into_iter()
                .filter(|e| e.kind == burnbox_core::util::TarKind::File)
                .map(|e| (e.path, e.data))
                .collect())
        })();
        let _ = std::fs::remove_file(&archive_path);
        return result;
    }
    // Tier 1 and mock: the sanitized workspace mirror on the host *is* the
    // sandbox workspace, so read it directly.
    let mut files = Vec::new();
    let root = mirror.to_path_buf();
    let mut stack = vec![root.clone()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for entry in rd.flatten() {
            let p = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&p) else { continue };
            if meta.is_dir() {
                stack.push(p);
            } else if meta.is_file() {
                if let Ok(rel) = p.strip_prefix(&root) {
                    let rel_s = rel.to_string_lossy().replace('\\', "/");
                    if let Ok(data) = std::fs::read(&p) {
                        files.push((rel_s, data));
                    }
                }
            }
        }
    }
    Ok(files)
}

fn materialize_snapshot(snap: &std::path::Path, files: &[(String, Vec<u8>)], max_entries: usize) -> Result<(), String> {
    if files.len() > max_entries {
        return Err(format!(
            "guest export has {} files, exceeding the {} entry limit",
            files.len(), max_entries
        ));
    }
    std::fs::create_dir_all(snap).map_err(|e| e.to_string())?;
    for (rel, data) in files {
        burnbox_safety::pull::validate_rel_path(rel)
            .map_err(|e| format!("unsafe guest export path '{rel}': {e}"))?;
        let dest = snap.join(rel);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        std::fs::write(&dest, data).map_err(|e| e.to_string())?;
    }
    Ok(())
}

struct BridgeAdapter(Arc<dyn HypervisorBackend>, burnbox_backend::traits::InstanceHandle);
impl PortBridge for BridgeAdapter {
    fn bridge(&self, guest_port: u16, host_stream: TcpStream) -> Result<(), String> {
        self.0.bridge_port(&self.1, guest_port, host_stream)
    }
}

pub fn cmd_run(args: &RunArgs) -> i32 {
    let run_started = Instant::now();
    // Install signal handlers as the very first thing: a SIGINT arriving while
    // the sandbox is being created or the manifest written must run the
    // CleanupGuard instead of killing the process with the default disposition
    // (which would orphan the run). See `interrupt_checkpoints`.
    install_signal_handlers();
    reset_signal_state();
    if check_cpu() != 0 {
        return 1;
    }
    let target = match resolve_target(args.target.as_deref()) {
        Ok(t) => t,
        Err(e) => {
            ui::err_line(&e);
            return 2;
        }
    };
    let id = if args.dry_run {
        format!("bb-dryrun-{}", std::process::id())
    } else {
        burnbox_core::types::new_run_id()
    };
    let plan = match build_plan(
        &id,
        &target,
        args.tier,
        args.profile,
        args.net,
        &args.allow,
        &args.allow_upload,
        args.gpu,
        args.clipboard,
        args.max_mem.clone(),
        args.max_cpus,
        args.max_disk.clone(),
        &args.ports,
        args.keep,
        args.dry_run,
        args.open,
        args.include_deps,
        args.expose_lan,
        args.fast,
        &args.env,
        args.exec.clone(),
        args.cmd.clone(),
        args.backend,
    ) {
        Ok(p) => p,
        Err(e) => {
            ui::err_line(&e);
            return 2;
        }
    };
    // `audit` covers everything before the plan is printed: routing, target
    // resolution, sanitize + tar, backend prereqs, and the receipt itself.
    let mut timings = Timings {
        audit_ms: run_started.elapsed().as_millis(),
        ..Default::default()
    };
    if !print_plan_safe(&plan) {
        return 0;
    }

    if args.dry_run {
        println!();
        println!("{}", ui::bold("Execution plan (dry run — no VM is booted)"));
        println!("  1. create_instance  → {}", plan.spec.workdir.display());
        println!(
            "  2. start            → {}",
            start_step_description(plan.spec.net_mode)
        );
        println!(
            "  3. sync_in          → {} sanitized bytes, one-way tar stream (no $HOME mounts)",
            plan.tar.len()
        );
        if let Some(cmd) = &plan.spec.exec_cmd {
            println!("  4. exec             → {cmd}");
        } else {
            match &plan.run_cmd {
                Some(cmd) => println!(
                    "  4. launch + watch   → {} ({}); watch listening ports ({}); auto-forward to {}",
                    cmd,
                    if plan.run_cmd_detected { "auto-detected" } else { "--cmd" },
                    watch_mode_label(plan.backend_id, plan.spec.poll_interval_ms),
                    plan.spec.host_bind
                ),
                None => println!(
                    "  4. watch ports      → watch listening ports ({}); auto-forward to {} (no run command detected — pass --cmd)",
                    watch_mode_label(plan.backend_id, plan.spec.poll_interval_ms),
                    plan.spec.host_bind
                ),
            }
        }
        println!(
            "  5. cleanup          → {}",
            if plan.spec.keep {
                "stop + keep delta overlay (--keep); `burnbox pull` / `burnbox burn <id>`"
            } else {
                "stop + destroy sandbox + remove manifest (auto-burn)"
            }
        );
        if let Some(code) = fail_closed(&plan) {
            return code;
        }
        ui::ok_line("dry run complete — plan is valid, nothing was booted");
        return 0;
    }

    if let Some(code) = fail_closed(&plan) {
        return code;
    }

    // The optional dependency cache is planned only after the normal audit and
    // sanitized source archive exist. It never changes the audit decision.
    let dependency_plan = if !args.no_cache {
        match crate::cache::CachePlan::new(&target, plan.spec.tier, &plan.tar) {
            Ok(plan) => plan,
            Err(e) => {
                ui::warn_line(&format!("dependency cache disabled: {e}"));
                None
            }
        }
    } else {
        None
    };

    // ---- Real lifecycle (mock backend in this build) ----
    let backend: Arc<dyn HypervisorBackend> = Arc::clone(&plan.backend);
    let config = Config::load().unwrap_or_else(|_| Config::builtin());

    // Workdir + egress proxy.
    if let Err(e) = std::fs::create_dir_all(&plan.spec.workdir) {
        ui::err_line(&format!("create workdir: {e}"));
        return 1;
    }
    let mut spec = plan.spec.clone();
    let mut proxy = None;
    let mut egress_policy = None;
    if spec.net_mode != NetMode::None {
        let policy = burnbox_net::egress::EgressPolicy::new(
            spec.net_mode,
            spec.read_only_domains.clone(),
            spec.allow_upload_domains.clone(),
            spec.egress_token.clone(),
            Some(spec.egress_log.clone()),
        );
        match ProxyHandle::spawn("127.0.0.1:0".parse().unwrap(), policy.clone()) {
            Ok(p) => {
                spec.proxy_addr = Some(p.addr);
                workdirs::append_log(&spec.egress_log, &format!("egress proxy listening on {}", p.addr));
                egress_policy = Some(policy);
                proxy = Some(p);
            }
            Err(e) => {
                ui::err_line(&format!("egress proxy: {e}"));
                return 1;
            }
        }
    }

    // ---- claim / create ----
    //
    // Fast path: a pre-booted warm sandbox (burnbox warm) for this tier and
    // net posture. Claiming is a filesystem CAS, so exactly one run can win.
    // The claimed VM keeps its pool name (`burnbox-warm-<hex>`); the run
    // manifest records it (`vm_name`) so burn/stop/destroy target the right
    // VM. If the claim fails for any reason we fall through to a cold boot.
    let mut warm_pool_id: Option<String> = None;
    let mut warm_vm_name: Option<String> = None;
    let claim_started = Instant::now();
    let mut handle: Option<InstanceHandle> = None;
    if !args.no_warm {
        if let Some(claimed) = warm::try_claim(
            &spec.id,
            spec.tier,
            spec.net_mode,
            backend.id(),
        ) {
            let vm = format!("burnbox-{}", claimed.pool_id);
            warm_pool_id = Some(claimed.pool_id.clone());
            warm_vm_name = Some(vm.clone());
            timings.warm_claim_ms = claimed.claim_ms;
            timings.warm_pool_id = Some(claimed.pool_id.clone());
            let mut meta = BTreeMap::new();
            meta.insert("workspace".into(), "/workspace".into());
            meta.insert("warm_pool_id".into(), claimed.pool_id.clone());
            handle = Some(InstanceHandle {
                id: spec.id.clone(),
                // The handle names the live backend: "tart" for a real VM, "mock"
                // for the deterministic in-process backend used by tests.
                backend: backend.id().into(),
                workdir: spec.workdir.clone(),
                vm_name: Some(vm),
                pid: None,
                guest_ip: claimed.guest_ip.parse().ok(),
                meta,
            });
            println!(
                "{} claimed warm VM {} in {}ms",
                ui::cyan("[fast]"),
                claimed.pool_id,
                claimed.claim_ms
            );
        }
    }
    let handle = match handle {
        Some(h) => h,
        None => {
            if warm_pool_id.is_some() {
                // Unreachable today, kept for clarity.
                warm_pool_id = None;
            }
            ui::step("create_instance");
            match backend.create_instance(&spec, &config) {
                Ok(h) => h,
                Err(e) => {
                    ui::err_line(&format!("create_instance: {e}"));
                    if let Some(p) = proxy.take() {
                        p.stop();
                    }
                    return 1;
                }
            }
        }
    };
    timings.claim_ms = claim_started.elapsed().as_millis();
    // Baseline hashes & manifest (PID-locked).
    let baseline = workdirs::baseline_map(&target).unwrap_or_default();
    let _ = workdirs::save_baseline(&spec.workdir, &baseline);

    let mut manifest = RunManifest {
        id: spec.id.clone(),
        target: target.clone(),
        tier: spec.tier,
        profile: spec.profile,
        backend: backend.id().to_string(),
        pid: std::process::id(),
        created_at: now_iso8601(),
        keep: spec.keep,
        status: RunStatus::Running,
        workdir: spec.workdir.clone(),
        host_bind: spec.host_bind,
        forwarded_ports: vec![],
        egress_token: spec.egress_token.clone(),
        parent: warm_pool_id.clone(),
        vm_name: warm_vm_name.clone(),
    };
    if let Err(e) = state::save_manifest(&manifest) {
        ui::err_line(&format!("write manifest: {e}"));
        let _ = backend.destroy(&handle);
        if let Some(pool_id) = &warm_pool_id {
            // The claim never became a run: burn the claimed VM so nothing leaks.
            // If the delete fails too, the marker stays for `burnbox gc`.
            if let Err(e) = warm::abandon_claim(&warm::Claimed {
                pool_id: pool_id.clone(),
                guest_ip: String::new(),
                claim_ms: 0,
                backend: backend.id().to_string(),
            }) {
                ui::warn_line(&format!(
                    "abandoned claim {pool_id}: {e} (kept for `burnbox gc`)"
                ));
            }
        }
        if let Some(p) = proxy.take() {
            p.stop();
        }
        return 1;
    }
    if let Some(pool_id) = &warm_pool_id {
        // The claim is now durable in the run manifest: drop the CAS marker.
        warm::finish_claim(pool_id);
    }

    if warm_pool_id.is_some() {
        // Register the claimed VM with the backend so sync_in/exec/stop/destroy
        // route to it (no-op for Tart; registers the instance for the mock).
        if let Err(e) = backend.adopt_warm(&handle) {
            ui::err_line(&format!("claim warm VM: {e}"));
            // Honest cleanup: if the claimed VM is destroyed, the run never
            // really existed — drop its manifest and workdir. If the destroy
            // fails, KEEP the manifest so `burnbox gc` can delete the VM.
            match backend.destroy(&handle) {
                Ok(()) => {
                    if let Ok(path) = state::manifest_path(&manifest.id) {
                        let _ = std::fs::remove_file(path);
                    }
                    if let Ok(root) = state::state_dir() {
                        if manifest.workdir.starts_with(&root) && manifest.workdir != root {
                            let _ = burnbox_safety::safefs::remove_under(&root, &manifest.workdir);
                        }
                    }
                }
                Err(destroy_err) => {
                    ui::warn_line(&format!(
                        "could not destroy claimed VM {} ({destroy_err}); manifest kept so `burnbox gc` retries",
                        manifest.id
                    ));
                }
            }
            if let Some(p) = proxy.take() {
                p.stop();
            }
            return 1;
        }
    }
    let armed = Arc::new(AtomicBool::new(true));
    let portmap = Arc::new(PortMap::new(spec.host_bind));
    let mut guard = CleanupGuard {
        armed: Arc::clone(&armed),
        backend: Arc::clone(&backend),
        handle: handle.clone(),
        proxy,
        extra_proxies: Vec::new(),
        portmap: Arc::clone(&portmap),
        watcher: None,
        keep: spec.keep,
        manifest: Some(manifest.clone()),
        workdir: spec.workdir.clone(),
        cleanup_ran: false,
    };

    // An interrupt that arrived between manifest creation and here: honour it
    // through the guard so the run is never orphaned.
    if interrupted() {
        let sig = SIGNAL_RECEIVED.load(Ordering::SeqCst);
        ui::warn_line(&format!("received {} — cleaning up", signal_name(sig)));
        guard.run_cleanup(signal_name(sig));
        armed.store(false, Ordering::SeqCst);
        return 130;
    }

    // A claimed warm VM is already booted (the pool builder's `tart run` owns
    // it) and its guest agent answered the readiness probe during the claim.
    // `start` still runs for the claimed path, but it ATTACHES rather than
    // booting: the mock backend registers the instance, and TartBackend waits
    // on the live VM's recorded IP + guest agent (never a second `tart run`).
    let boot_started = Instant::now();
    if warm_pool_id.is_some() {
        if let Err(e) = backend.start(&handle, &spec) {
            ui::err_line(&format!("start: {e}"));
            guard.run_cleanup("start failed");
            return 1;
        }
    } else {
        ui::step("start");
        let _transport: GuestTransport = match backend.start(&handle, &spec) {
            Ok(t) => t,
            Err(e) => {
                ui::err_line(&format!("start: {e}"));
                guard.run_cleanup("start failed");
                return 1;
            }
        };
    }
    timings.boot_ms = boot_started.elapsed().as_millis();
    // The guest cannot dial the host's 127.0.0.1, so a VM gets a second
    // capability-proxy listener on its vmnet gateway IP — the only non-global
    // address Softnet allows (and a token is still required for any request).
    let mut exec_env = spec.env.clone();
    if burnbox_backend::is_vm_backend(handle.backend.as_str()) && spec.net_mode != NetMode::None {
        let gateway = backend.gateway_addr(&handle);
        match (gateway, egress_policy.as_ref()) {
            (Some(gw), Some(policy)) => {
                match ProxyHandle::spawn(SocketAddr::new(gw, 0), policy.clone()) {
                    Ok(p) => {
                        workdirs::append_log(
                            &spec.egress_log,
                            &format!("egress proxy for guest listening on {}", p.addr),
                        );
                        exec_env.extend(proxy_env_vars(
                            &p.addr.ip().to_string(),
                            p.addr.port(),
                            &spec.egress_token,
                        ));
                        guard.extra_proxies.push(p);
                    }
                    Err(e) => {
                        ui::err_line(&format!(
                            "egress proxy on guest gateway {gw}: {e} (guest cannot reach the capability proxy)"
                        ));
                        guard.run_cleanup("egress proxy unreachable");
                        return 1;
                    }
                }
            }
            _ => {
                ui::err_line(
                    "cannot determine the Tart VM gateway IP; the guest cannot reach the capability egress proxy",
                );
                guard.run_cleanup("egress proxy unreachable");
                return 1;
            }
        }
    } else if let Some(p) = spec.proxy_addr.as_ref() {
        exec_env.extend(proxy_env_vars("127.0.0.1", p.port(), &spec.egress_token));
    }
    if interrupted() {
        let sig = SIGNAL_RECEIVED.load(Ordering::SeqCst);
        ui::warn_line(&format!("received {} — cleaning up", signal_name(sig)));
        guard.run_cleanup(signal_name(sig));
        armed.store(false, Ordering::SeqCst);
        return 130;
    }

    let sync_started = Instant::now();
    ui::step("sync_in");
    if let Err(e) = backend.sync_in(&handle, &plan.tar) {
        ui::err_line(&format!("sync_in: {e}"));
        guard.run_cleanup("sync failed");
        return 1;
    }
    timings.sync_ms = sync_started.elapsed().as_millis();
    // Stage the sanitized mirror for local diffing on non-VM tiers.
    if !burnbox_backend::is_vm_backend(handle.backend.as_str()) {
        let mirror = workdirs::mirror_dir(&spec.workdir);
        let _ = std::fs::remove_dir_all(&mirror);
        if let Err(e) = burnbox_safety::sanitizer::extract_safely(&plan.tar, &mirror) {
            ui::err_line(&format!("stage mirror: {e}"));
            guard.run_cleanup("mirror failed");
            return 1;
        }
    }

    // Optional lockfile dependency cache: restore a verified archive or build
    // one inside this same sandbox. It is deliberately after source sync so a
    // cache can never replace or suppress the sanitized project files.
    if let Some(cache_plan) = dependency_plan.as_ref() {
        let cache_started = Instant::now();
        let outcome = crate::cache::restore_or_build(cache_plan, &backend, &handle, &exec_env);
        timings.dependency_cache_ms = cache_started.elapsed().as_millis();
        match outcome {
            crate::cache::CacheOutcome::Hit => {
                ui::ok_line(&format!("dependency cache hit {}", &cache_plan.key[..12]));
            }
            crate::cache::CacheOutcome::Stored => {
                ui::ok_line(&format!("dependency cache stored {}", &cache_plan.key[..12]));
            }
            crate::cache::CacheOutcome::Unavailable(reason) => {
                ui::warn_line(&format!("dependency cache skipped: {reason}"));
            }
        }
    }

    // ---- --exec path ----
    if let Some(cmd) = &spec.exec_cmd {
        let cwd = "/workspace";
        let exec_started = Instant::now();
        let out = backend.exec(&handle, cmd, &exec_env, cwd);
        timings.first_exec_ms = exec_started.elapsed().as_millis();
        match out {
            Ok(res) => {
                use std::io::Write;
                let _ = std::io::stdout().write_all(&res.stdout);
                let _ = std::io::stderr().write_all(&res.stderr);
                if burnbox_backend::is_vm_backend(handle.backend.as_str()) {
                    export_tart_snapshot(&backend, &handle, &spec.workdir);
                }
                timings.burn_ms = guard.run_cleanup("exec finished");
                if args.timings {
                    print!("{}", render_timings(&timings));
                }
                return res.exit_code;
            }
            Err(e) => {
                ui::err_line(&format!("exec: {e}"));
                guard.run_cleanup("exec failed");
                return 1;
            }
        }
    }

    // ---- Interactive path: launch, watch ports, wait for signal ----
    let ports_to_forward: Vec<u16> = spec.ports.clone();
    let bridge: Arc<dyn PortBridge> = Arc::new(BridgeAdapter(Arc::clone(&backend), handle.clone()));
    let ports_for_watch = Arc::clone(&portmap);
    let bridge_for_watch = Arc::clone(&bridge);
    let spec_for_watch = spec.clone();
    let manifest_ports: Arc<Mutex<Vec<(u16, SocketAddr)>>> = Arc::new(Mutex::new(Vec::new()));

    // Pre-forward user-specified ports immediately.
    for guest_port in &ports_to_forward {
        let desired = spec.preferred_host_port(*guest_port);
        match portmap.forward(*guest_port, desired, Arc::clone(&bridge)) {
            Ok(f) => {
                println!("{}", ui::port_line(&f.url(), f.guest_port, &note_for(&f)));
                manifest_ports.lock().unwrap().push((f.guest_port, f.host_addr));
            }
            Err(e) => ui::warn_line(&format!("port {guest_port}: {e}")),
        }
    }

    // Launch the dev-server/serve command inside the sandbox so `--open` has
    // something to point at. `--cmd` wins; otherwise the command detected from
    // the target is used and announced as such. This is the interactive
    // counterpart of the --exec first_exec measurement above.
    let interactive_exec_started = Instant::now();
    if let Some(cmd) = plan.run_cmd.clone() {
        ui::step("launch");
        ui::ok_line(&format!(
            "running: {} ({})",
            cmd,
            if plan.run_cmd_detected { "auto-detected; override with --cmd" } else { "--cmd" }
        ));
        if let Err(e) = backend.spawn(&handle, &cmd, &exec_env, "/workspace") {
            ui::warn_line(&format!("launch: {e}"));
        }
    } else {
        ui::warn_line(
            "no run command detected — pass --cmd \"npm run dev\" (or similar); the sandbox stays up with no guest process",
        );
    }
    timings.first_exec_ms = interactive_exec_started.elapsed().as_millis();

    // Port discovery: Tier 1 reads host /proc (shared network namespace); a VM
    // reads the guest's own /proc/net/tcp{,6} over its exec channel.
    {
        let ignore = Config::load()
            .map(|c| c.proxy.ignore_ports)
            .unwrap_or_else(|_| burnbox_net::DEFAULT_IGNORE_PORTS.to_vec());
        let manifest_ports_cb = Arc::clone(&manifest_ports);
        let mut seen: Vec<u16> = manifest_ports.lock().unwrap().iter().map(|(g, _)| *g).collect();
        let on_change = move |ports: Vec<u16>| {
            for guest_port in ports {
                if seen.contains(&guest_port) {
                    continue;
                }
                seen.push(guest_port);
                let desired = spec_for_watch.preferred_host_port(guest_port);
                if let Ok(f) = ports_for_watch.forward(guest_port, desired, Arc::clone(&bridge_for_watch)) {
                    println!("{}", ui::port_line(&f.url(), f.guest_port, &note_for(&f)));
                    manifest_ports_cb.lock().unwrap().push((f.guest_port, f.host_addr));
                }
            }
        };
        let watcher: PortWatch = if burnbox_backend::is_vm_backend(handle.backend.as_str()) {
            // Streaming fast path: ONE persistent `tart exec` prints a framed
            // /proc/net/tcp{,6} snapshot every 250ms; we diff frames instead of
            // spawning a `tart exec` per poll. If the stream cannot start at
            // all (old Tart / no agent / guest reboot loops), fall back to the
            // polling watcher — no forwarded port is ever lost.
            let script = burnbox_net::portwatch::stream_ports_script(
                burnbox_net::portwatch::STREAM_INTERVAL_MS,
            );
            let first = backend.exec_stream(&handle, &script);
            match first {
                Ok(stream) => {
                    let backend_for_open = Arc::clone(&backend);
                    let handle_for_open = handle.clone();
                    let script_for_open = script.clone();
                    let fallback: Arc<Mutex<Option<PortWatcher>>> = Arc::new(Mutex::new(None));
                    let fallback_cb = Arc::clone(&fallback);
                    let poll = spec.poll_interval_ms.max(500);
                    let backend_for_poll = Arc::clone(&backend);
                    let handle_for_poll = handle.clone();
                    let ignore_for_fallback = ignore.clone();
                    // `on_change` is FnMut + Send + 'static; it only ever runs
                    // on the watcher thread. Both the stream and the fallback
                    // thread need it, so share it behind a mutex.
                    let on_change = Arc::new(Mutex::new(on_change));
                    let cb_stream = Arc::clone(&on_change);
                    let cb_fallback = Arc::clone(&on_change);
                    let stream_watcher = StreamingPortWatcher::spawn(
                        Some(stream),
                        move || {
                            backend_for_open
                                .exec_stream(&handle_for_open, &script_for_open)
                                .map_err(|e| format!("tart port stream: {e}"))
                        },
                        ignore.clone(),
                        3,
                        move |ports| (cb_stream.lock().unwrap())(ports),
                        |why| {
                            // Transient drop: the watcher reconnects on its own.
                            if !why.contains("reconnecting") {
                                ui::warn_line(&format!("port stream: {why}"));
                            }
                        },
                        move || {
                            // Gave up: fall back to polling so ports still show up.
                            let backend_probe = Arc::clone(&backend_for_poll);
                            let handle_probe = handle_for_poll.clone();
                            let cb = Arc::clone(&cb_fallback);
                            let poll_watcher = PortWatcher::spawn_with(
                                poll,
                                move || {
                                    backend_probe
                                        .listening_ports(&handle_probe)
                                        .unwrap_or_default()
                                },
                                move |ports| (cb.lock().unwrap())(ports),
                            );
                            *fallback_cb.lock().unwrap() = Some(poll_watcher);
                        },
                    );
                    let _ = ignore_for_fallback;
                    PortWatch::Stream {
                        stream: Some(stream_watcher),
                        fallback,
                    }
                }
                Err(e) => {
                    // Streaming unavailable: use the polling watcher directly.
                    ui::warn_line(&format!(
                        "port stream unavailable ({e}); polling every {}ms instead",
                        spec.poll_interval_ms.max(500)
                    ));
                    let poll = spec.poll_interval_ms.max(500);
                    let backend_for_probe = Arc::clone(&backend);
                    let handle_for_probe = handle.clone();
                    PortWatch::Poll(PortWatcher::spawn_with(
                        poll,
                        move || {
                            backend_for_probe
                                .listening_ports(&handle_for_probe)
                                .unwrap_or_default()
                        },
                        on_change,
                    ))
                }
            }
        } else if handle.backend == "mock" {
            // The in-memory mock has no network namespace to watch.
            PortWatch::Poll(PortWatcher::spawn_with(
                spec.poll_interval_ms,
                Vec::new,
                on_change,
            ))
        } else {
            PortWatch::Poll(PortWatcher::spawn(
                spec.poll_interval_ms,
                None,
                ignore,
                on_change,
            ))
        };
        guard.watcher = Some(watcher);
    }

    println!();
    ui::ok_line(&format!(
        "sandbox {} is running (backend {}, tier {}). Press Ctrl-C to burn.",
        handle.id, handle.backend, spec.tier
    ));
    if spec.open_browser {
        // Open once a preferred web port is available.
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut opened = false;
        while Instant::now() < deadline && !opened && !interrupted() {
            let ports = manifest_ports.lock().unwrap().clone();
            if let Some((g, addr)) = ports
                .iter()
                .find(|(g, _)| spec.preferred_web_ports.contains(g))
                .or_else(|| ports.first())
            {
                let url = format!("http://localhost:{}", addr.port());
                try_open_browser(&url);
                ui::ok_line(&format!("opened browser at {url} (guest :{g})"));
                opened = true;
            } else {
                std::thread::sleep(Duration::from_millis(200));
            }
        }
        if !opened {
            ui::warn_line("no web port detected within 30s; skipping --open");
        }
    }

    // Wait until interrupted. Also surface port changes to the manifest.
    let mut last_saved = now_ms_epoch();
    let mut last_export = now_ms_epoch();
    while !interrupted() {
        std::thread::sleep(Duration::from_millis(100));
        let now = now_ms_epoch();
        if burnbox_backend::is_vm_backend(handle.backend.as_str()) && now.saturating_sub(last_export) >= 3000 {
            last_export = now;
            export_tart_snapshot(&backend, &handle, &spec.workdir);
        }
        if now.saturating_sub(last_saved) >= 1000 {
            last_saved = now;
            let ports = manifest_ports.lock().unwrap().clone();
            if ports != manifest.forwarded_ports {
                manifest.forwarded_ports = ports;
                manifest.status = RunStatus::Running;
                let _ = state::save_manifest(&manifest);
                guard.manifest = Some(manifest.clone());
            }
        }
    }
    let sig = SIGNAL_RECEIVED.load(Ordering::SeqCst);
    ui::warn_line(&format!(
        "received {} — cleaning up",
        signal_name(sig)
    ));
    // One last guest export before the VM is stopped: the periodic export in
    // the loop runs every 3s, so without this the final seconds of a `--keep`
    // run would never reach `burnbox diff` / `pull`.
    if burnbox_backend::is_vm_backend(handle.backend.as_str()) {
        export_tart_snapshot(&backend, &handle, &spec.workdir);
    }
    timings.burn_ms = guard.run_cleanup(signal_name(sig));
    // Mark cleanup complete so Drop does not run it twice.
    armed.store(false, Ordering::SeqCst);
    if args.timings {
        print!("{}", render_timings(&timings));
    }
    130
}

/// MCP `run` with `dry_run: true`: renders the plan + dry-run execution plan
/// into a string instead of printing it. Returns `(text, ok)` where `ok` is
/// the audit verdict (false = would have refused to boot).
pub fn run_dry_run_capture(args: &RunArgs) -> (String, bool) {
    let target = match resolve_target(args.target.as_deref()) {
        Ok(t) => t,
        Err(e) => return (format!("error: {e}"), false),
    };
    let id = format!("bb-dryrun-{}", std::process::id());
    let plan = match build_plan(
        &id,
        &target,
        args.tier,
        args.profile,
        args.net,
        &args.allow,
        &args.allow_upload,
        args.gpu,
        args.clipboard,
        args.max_mem.clone(),
        args.max_cpus,
        args.max_disk.clone(),
        &args.ports,
        args.keep,
        true,
        args.open,
        args.include_deps,
        args.expose_lan,
        args.fast,
        &args.env,
        args.exec.clone(),
        args.cmd.clone(),
        args.backend,
    ) {
        Ok(p) => p,
        Err(e) => return (format!("error: {e}"), false),
    };
    let mut out = render_plan(&plan);
    out.push('\n');
    out.push_str("Execution plan (dry run — no VM is booted)\n");
    out.push_str(&format!(
        "  1. create_instance  → {}\n",
        plan.spec.workdir.display()
    ));
    out.push_str(&format!(
        "  2. start            → {}\n  3. sync_in          → {} sanitized bytes, one-way tar stream (no $HOME mounts)\n",
        start_step_description(plan.spec.net_mode),
        plan.tar.len()
    ));
    if let Some(cmd) = &plan.spec.exec_cmd {
        out.push_str(&format!("  4. exec             → {cmd}\n"));
    } else {
        match &plan.run_cmd {
            Some(cmd) => out.push_str(&format!(
                "  4. launch + watch   → {cmd} ({})\n",
                if plan.run_cmd_detected {
                    "auto-detected"
                } else {
                    "--cmd"
                }
            )),
            None => out.push_str("  4. watch ports      → no run command detected\n"),
        }
    }
    out.push_str(&format!(
        "  5. cleanup          → {}\n",
        if plan.spec.keep {
            "stop + keep delta overlay (--keep); `burnbox pull` / `burnbox burn <id>`"
        } else {
            "stop + destroy sandbox + remove manifest (auto-burn)"
        }
    ));
    let ok = plan.audit.passed;
    if ok {
        out.push_str("✓ dry run complete — plan is valid, nothing was booted\n");
    } else {
        out.push_str("✗ refusing to boot — isolation invariants failed (fail closed)\n");
        for c in &plan.audit.checks {
            if c.status == burnbox_core::types::CheckStatus::Fail {
                out.push_str(&format!("    - {}: {}\n", c.label, c.detail));
            }
        }
    }
    (out, ok)
}

/// MCP `run` with a real boot: shells out to this same binary with `--exec`,
/// captures stdout+stderr, and enforces the configured wall-clock timeout by
/// killing the child (the child's own SIGTERM handler runs the CleanupGuard,
/// so the sandbox is burned and nothing is orphaned — plus `burnbox gc` is the
/// backstop). Returns the combined output and the child's exit code.
pub fn run_exec_with_timeout_capture(
    args: &RunArgs,
    timeout_secs: u64,
) -> Result<(String, i32), String> {
    use std::io::Read;
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let target = resolve_target(args.target.as_deref())?;
    let mut argv: Vec<String> = vec![
        "run".into(),
        target.display().to_string(),
        "--net".into(),
        args.net.unwrap_or(NetMode::Allowlist).to_string(),
    ];
    if let Some(t) = args.tier {
        argv.push("--tier".into());
        argv.push(t.to_string());
    }
    // MCP builds RunArgs in-process, then executes a child Burnbox process.
    // Propagate the requested engine or the child silently falls back to auto.
    argv.push("--backend".into());
    argv.push(args.backend.as_str().into());
    if let Some(p) = args.profile {
        argv.push("--profile".into());
        argv.push(p.to_string());
    }
    for d in &args.allow {
        argv.push("--allow".into());
        argv.push(d.clone());
    }
    for d in &args.allow_upload {
        argv.push("--allow-upload".into());
        argv.push(d.clone());
    }
    if args.gpu {
        argv.push("--gpu".into());
    }
    if let Some(c) = args.clipboard {
        argv.push("--clipboard".into());
        argv.push(if c { "on".into() } else { "off".into() });
    }
    if let Some(m) = &args.max_mem {
        argv.push("--max-mem".into());
        argv.push(m.clone());
    }
    if let Some(c) = args.max_cpus {
        argv.push("--max-cpus".into());
        argv.push(c.to_string());
    }
    if args.keep {
        argv.push("--keep".into());
    }
    if args.dry_run {
        argv.push("--dry-run".into());
    }
    if args.include_deps {
        argv.push("--include-deps".into());
    }
    if args.fast {
        argv.push("--fast".into());
    }
    for (k, v) in &args.env {
        argv.push("--env".into());
        argv.push(format!("{k}={v}"));
    }
    let exec = args
        .exec
        .clone()
        .ok_or("the MCP run tool requires an exec command")?;
    argv.push("--exec".into());
    argv.push(exec);
    let mut cmd = std::process::Command::new(exe);
    cmd.args(&argv)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("spawn burnbox run: {e}"))?;
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    let out_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(s) = stdout.as_mut() {
            let _ = s.read_to_end(&mut buf);
        }
        buf
    });
    let err_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(s) = stderr.as_mut() {
            let _ = s.read_to_end(&mut buf);
        }
        buf
    });
    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(1));
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    // SIGTERM lets the child's signal handler run the
                    // CleanupGuard (burn the sandbox); SIGKILL is the fallback.
                    let _ = std::process::Command::new("kill")
                        .args(["-TERM", &child.id().to_string()])
                        .status();
                    let grace = Instant::now() + Duration::from_secs(10);
                    let mut exited = false;
                    while Instant::now() < grace {
                        if matches!(child.try_wait(), Ok(Some(_))) {
                            exited = true;
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    if !exited {
                        let _ = child.kill();
                        let _ = child.wait();
                    }
                    break None;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(format!("wait for burnbox run: {e}")),
        }
    };
    let stdout = out_thread.join().unwrap_or_default();
    let stderr = err_thread.join().unwrap_or_default();
    let mut combined = String::new();
    combined.push_str(&String::from_utf8_lossy(&stdout));
    let err_text = String::from_utf8_lossy(&stderr);
    if !err_text.trim().is_empty() {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(&err_text);
    }
    if timed_out {
        return Err(format!(
            "timed out after {timeout_secs}s — the sandbox was signalled and burned"
        ));
    }
    let code = status.and_then(|s| s.code()).unwrap_or(1);
    Ok((combined, code))
}

/// Environment a sandboxed tool reads to send HTTP(S) through the capability
/// proxy. The per-run token rides in the URL userinfo, which curl/npm/pip/git
/// turn into `Proxy-Authorization: Basic base64(token:)` — accepted by
/// `burnbox_net::egress::extract_token`.
fn proxy_env_vars(host: &str, port: u16, token: &str) -> Vec<(String, String)> {
    let url = format!("http://{token}@{host}:{port}");
    vec![
        ("HTTP_PROXY".into(), url.clone()),
        ("HTTPS_PROXY".into(), url.clone()),
        ("ALL_PROXY".into(), url.clone()),
        ("http_proxy".into(), url.clone()),
        ("https_proxy".into(), url.clone()),
        ("all_proxy".into(), url),
        ("NO_PROXY".into(), "localhost,127.0.0.1,::1".into()),
        ("no_proxy".into(), "localhost,127.0.0.1,::1".into()),
    ]
}

fn note_for(f: &ForwardResult) -> String {
    match f.fallback_from {
        Some(p) => format!("host :{p} busy"),
        None => String::new(),
    }
}

/// Pulls the live `/workspace` contents out of a VM and stages them under
/// `workdir/pulled` so `burnbox diff` / `burnbox pull` can review them. Export
/// and materialization failures are surfaced; they never silently reuse a
/// previous snapshot as though it were current.
fn export_tart_snapshot(
    backend: &Arc<dyn HypervisorBackend>,
    handle: &burnbox_backend::traits::InstanceHandle,
    workdir: &std::path::Path,
) {
    let mirror = workdir.join("sandbox").join("workspace");
    let files = match fetch_guest_archive(backend, handle, &mirror) {
        Ok(files) => files,
        Err(e) => {
            ui::warn_line(&format!("guest export failed for {}: {e}", handle.id));
            return;
        }
    };
    let staged = workdir.join("pulled");
    let staging = workdir.join("pulled.staging");
    let _ = std::fs::remove_dir_all(&staging);
    if let Err(e) = materialize_snapshot(&staging, &files, 50_000) {
        ui::warn_line(&format!("could not stage guest export for {}: {e}", handle.id));
        let _ = std::fs::remove_dir_all(&staging);
        return;
    }
    if let Err(e) = std::fs::remove_dir_all(&staged) {
        if staged.exists() {
            ui::warn_line(&format!("could not replace guest export for {}: {e}", handle.id));
            let _ = std::fs::remove_dir_all(&staging);
            return;
        }
    }
    if let Err(e) = std::fs::rename(&staging, &staged) {
        ui::warn_line(&format!("could not publish guest export for {}: {e}", handle.id));
        let _ = std::fs::remove_dir_all(&staging);
    }
}

/// Test hooks used by the CLI unit tests to exercise the signal path.
#[cfg(test)]
pub mod test_hooks {
    use super::*;
    pub fn raise_sigint() {
        handle_signal(2);
    }
    pub fn wait_until_interrupted(limit: Duration) -> bool {
        let start = Instant::now();
        while start.elapsed() < limit {
            if interrupted() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timings_render_every_phase_and_include_dependency_cache_in_total() {
        let timings = Timings {
            audit_ms: 1,
            claim_ms: 2,
            boot_ms: 3,
            sync_ms: 4,
            first_exec_ms: 5,
            dependency_cache_ms: 6,
            burn_ms: 7,
            ..Default::default()
        };
        let rendered = render_timings(&timings);
        for label in [
            "audit",
            "clone/claim",
            "boot/ready",
            "sync_in",
            "first_exec",
            "dependency_cache",
            "burn",
            "total",
        ] {
            assert!(rendered.contains(label), "missing {label}: {rendered}");
        }
        assert_eq!(timings.total_ms(), 28);
        assert!(rendered.contains("28"), "{rendered}");
    }

    #[test]
    fn zero_size_envelopes_are_refused_before_booting() {
        // `--max-mem 0` parsed fine and reached the boot path; a zero envelope
        // is never a valid request.
        let dir = std::env::temp_dir().join(format!("bb-zero-env-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.txt"), "x").unwrap();
        let base = || crate::cli::AuditArgs {
            target: Some(dir.display().to_string()),
            tier: Some(Tier::Lite),
            ..crate::cli::AuditArgs::default()
        };
        let err = audit_capture(&crate::cli::AuditArgs {
            max_mem: Some("0".into()),
            ..base()
        })
        .err()
        .expect("zero --max-mem must be refused");
        assert!(err.contains("--max-mem"), "{err}");
        let err = audit_capture(&crate::cli::AuditArgs {
            max_cpus: Some(0),
            ..base()
        })
        .err()
        .expect("zero --max-cpus must be refused");
        assert!(err.contains("--max-cpus"), "{err}");
        // `audit` passes no --max-disk, so check the disk branch directly.
        let err = build_plan(
            "bb-zero-disk",
            &dir,
            Some(Tier::Lite),
            None,
            None,
            &[],
            &[],
            false,
            None,
            None,
            None,
            Some("0G".into()),
            &[],
            false,
            true,
            false,
            false,
            false,
            false,
            &[],
            None,
            None,
            BackendSelection::Auto,
        )
        .err()
        .expect("zero --max-disk must be refused");
        assert!(err.contains("--max-disk"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn container_export_selects_only_safe_workspace_files() {
        use burnbox_core::util::{TarEntry, TarKind, TarWriter};

        let entry = |path: &str, kind: TarKind, data: &[u8]| TarEntry {
            path: path.into(),
            kind,
            data: data.to_vec(),
            link_name: String::new(),
            mode: 0o644,
        };
        let mut writer = TarWriter::new();
        writer
            .add(&entry("/workspace/src/app.txt", TarKind::File, b"ok"))
            .unwrap();
        writer
            .add(&entry("/etc/passwd", TarKind::File, b"not workspace"))
            .unwrap();
        writer
            .add(&entry("/bin/sh", TarKind::Symlink, b""))
            .unwrap();
        let files = container_workspace_files(&writer.finish()).unwrap();
        assert_eq!(files, vec![("src/app.txt".to_string(), b"ok".to_vec())]);

        let mut unsafe_writer = TarWriter::new();
        unsafe_writer
            .add(&entry("workspace/../escape", TarKind::File, b"bad"))
            .unwrap();
        assert!(container_workspace_files(&unsafe_writer.finish()).is_err());

        let mut link_writer = TarWriter::new();
        link_writer
            .add(&entry("/workspace/link", TarKind::Symlink, b""))
            .unwrap();
        assert!(container_workspace_files(&link_writer.finish()).is_err());
    }

    #[test]
    fn container_export_accepts_pax_and_gnu_long_names() {
        fn raw_entry(path: &str, kind: u8, payload: &[u8]) -> Vec<u8> {
            assert!(path.len() <= 100);
            let mut header = [0u8; 512];
            header[..path.len()].copy_from_slice(path.as_bytes());
            header[100..108].copy_from_slice(b"0000644\0");
            let size = format!("{:011o}\0", payload.len());
            header[124..136].copy_from_slice(size.as_bytes());
            header[148..156].fill(b' ');
            header[156] = kind;
            let sum: u64 = header.iter().map(|b| *b as u64).sum();
            let checksum = format!("{sum:06o}\0 ");
            header[148..156].copy_from_slice(checksum.as_bytes());
            let mut out = header.to_vec();
            out.extend_from_slice(payload);
            out.resize(out.len().div_ceil(512) * 512, 0);
            out
        }
        fn pax_record(key: &str, value: &str) -> Vec<u8> {
            let mut length = key.len() + value.len() + 4;
            loop {
                let record = format!("{length} {key}={value}\n");
                if record.len() == length {
                    return record.into_bytes();
                }
                length = record.len();
            }
        }

        let mut archive = raw_entry(
            "global",
            b'g',
            &pax_record("comment", "outside workspace"),
        );
        archive.extend(raw_entry(
            "pax",
            b'x',
            &pax_record("path", "workspace/long.txt"),
        ));
        archive.extend(raw_entry("ignored", b'0', b"pax"));
        archive.extend(raw_entry("gnu", b'L', b"workspace/gnu.txt\0"));
        archive.extend(raw_entry("ignored", b'0', b"gnu"));
        archive.extend([0u8; 1024]);
        assert_eq!(
            container_workspace_files(&archive).unwrap(),
            vec![
                ("long.txt".to_string(), b"pax".to_vec()),
                ("gnu.txt".to_string(), b"gnu".to_vec()),
            ]
        );
    }

    #[test]
    fn dry_run_start_step_does_not_claim_an_offline_proxy() {
        assert_eq!(
            start_step_description(NetMode::None),
            "no egress proxy (offline), net=none"
        );
        assert_eq!(
            start_step_description(NetMode::Allowlist),
            "egress proxy, per-run token auth, net=allowlist"
        );
    }

    #[test]
    fn signal_flag_and_name_mapping() {
        reset_signal_state();
        assert!(!interrupted());
        test_hooks::raise_sigint();
        assert!(interrupted());
        assert!(test_hooks::wait_until_interrupted(Duration::from_millis(100)));
        assert_eq!(signal_name(2), "SIGINT");
        assert_eq!(signal_name(15), "SIGTERM");
        assert_eq!(signal_name(1), "SIGHUP");
        reset_signal_state();
        assert!(!interrupted());
    }

    #[test]
    fn missing_target_error_is_path_aware_and_never_a_placeholder() {
        // A directory that contains the bundled sample: point at it.
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let msg = not_found_message("./webapp", &repo);
        assert!(msg.contains("does not exist"), "{msg}");
        assert!(msg.contains("looked in"), "{msg}");
        assert!(
            msg.contains("burnbox run examples/hello-web --open"),
            "must point at the bundled sample from the repo root: {msg}"
        );
        // Anywhere else: no stale sample hint, and the way forward is a real
        // command, never a placeholder path the reader might paste verbatim.
        let elsewhere = std::env::temp_dir().join("bb-no-sample-here");
        let msg = not_found_message("./nope", &elsewhere);
        assert!(msg.contains("looked in"), "relative paths name the cwd: {msg}");
        assert!(msg.contains("burnbox run . --open"), "{msg}");
        assert!(!msg.contains("examples/hello-web"), "{msg}");
        assert!(!msg.contains("/path/to"), "no placeholder paths: {msg}");
        // An absolute path has nothing to do with the cwd: never mention it.
        let abs = not_found_message("/Users/someone/app", &elsewhere);
        assert!(abs.contains("does not exist"), "{abs}");
        assert!(
            !abs.contains("looked in"),
            "absolute paths must not mention cwd: {abs}"
        );
        assert!(!abs.contains("bb-no-sample-here"), "{abs}");
        assert!(!abs.contains("/path/to"), "no placeholder paths: {abs}");
    }
}
