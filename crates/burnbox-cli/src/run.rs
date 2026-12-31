//! Full `burnbox run` lifecycle orchestrator: audit → plan → (dry-run exit) →
//! boot → sync → signal-trapped wait → guard-enforced burn.

use crate::cli::{AuditArgs, RunArgs};
use crate::state;
use crate::ui;
use crate::workdirs;
use burnbox_backend::traits::HypervisorBackend;
use burnbox_backend::{backend_for, MockBackend};
use burnbox_core::types::{
    AuditReport, NetMode, Profile, RunManifest, RunStatus, SandboxSpec, Tier,
};
use burnbox_core::util::{now_iso8601, parse_size};
use burnbox_core::{build_spec, resolve_route, Config};
use burnbox_net::egress::ProxyHandle;
use burnbox_net::portmap::{ForwardResult, PortBridge, PortMap};
use burnbox_net::portwatch::PortWatcher;
use burnbox_safety::audit::evaluate;
use burnbox_safety::env::filter_env;
use burnbox_safety::sanitizer::{sanitize_to_tar, SanitizeOptions};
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
    parse_size(&spec.max_mem)?;
    parse_size(&spec.max_disk)?;
    if spec.max_cpus == 0 {
        return Err("--max-cpus must be at least 1".into());
    }
    let (allowed, blocked) = filter_env(host_env_pairs(), &spec.env);
    spec.env = allowed;
    let (tar, sanitize) =
        sanitize_to_tar(target, SanitizeOptions { include_deps })?;
    let backend: Arc<dyn HypervisorBackend> = if std::env::var("BURNBOX_USE_MOCK").ok().as_deref() == Some("1") {
        Arc::new(MockBackend::new())
    } else {
        backend_for(spec.tier)
    };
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
        prereq_hints,
        run_cmd,
        run_cmd_detected,
    })
}

/// Prints the plan, tolerating a closed stdout pipe (`burnbox audit ... | head`).
fn print_plan_safe(plan: &Plan) -> bool {
    use std::io::{self, Write as IoWrite};
    let mut buf: Vec<u8> = Vec::new();
    {
        // Mirror print_plan into a buffer by capturing via a helper closure.
        struct Cap<'a>(&'a mut Vec<u8>);
        impl<'a> IoWrite for Cap<'a> {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                self.0.extend_from_slice(data);
                Ok(data.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        // Run the same rendering logic against the buffer.
        let spec = &plan.spec;
        let mut w = Cap(&mut buf);
        let _ = writeln!(w, "burnbox run — {}", spec.target.display());
        let _ = writeln!(
            w,
            "  route: tier={} ({}) profile={} net={} target is {}",
            spec.tier,
            spec.tier.description(),
            spec.profile,
            spec.net_mode,
            if spec.target.is_dir() { "a directory" } else { "a file" }
        );
        if !plan.decision_signals.is_empty() {
            let _ = writeln!(w, "  signals: {}", plan.decision_signals.join("; "));
        }
        let _ = writeln!(
            w,
            "  envelope: {} vCPU / {} RAM / {} disk / host bind {}",
            spec.max_cpus, spec.max_mem, spec.max_disk, spec.host_bind
        );
        let _ = writeln!(w, "  backend: backend={}", plan.backend_id);
        let _ = writeln!(
            w,
            "  sync: {} files, {} bytes in sanitized tar",
            plan.sanitize.included.len(),
            plan.tar.len()
        );
        let _ = writeln!(w);
        let _ = writeln!(w, "{}", ui::render_audit(&plan.audit));
        let _ = writeln!(w, "{}", ui::bold("Skipped secrets"));
        let _ = write!(w, "{}", ui::render_skipped_secrets(&plan.sanitize));
        if !plan.prereq_hints.is_empty() {
            let _ = writeln!(w);
            let _ = writeln!(w, "{}", ui::bold("Backend fix"));
            for h in &plan.prereq_hints {
                let _ = writeln!(w, "  {} {}", ui::dim("fix:"), h);
            }
        }
    }
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    lock.write_all(&buf).is_ok() && lock.flush().is_ok()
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

pub fn cmd_audit(args: &AuditArgs) -> i32 {
    let target = match resolve_target(args.target.as_deref()) {
        Ok(t) => t,
        Err(e) => {
            ui::err_line(&e);
            return 2;
        }
    };
    let id = format!("bb-audit-{}", std::process::id());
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
    ) {
        Ok(p) => p,
        Err(e) => {
            ui::err_line(&e);
            return 2;
        }
    };
    if !print_plan_safe(&plan) {
        return 0;
    }
    if plan.audit.passed {
        0
    } else {
        1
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
    watcher: Option<PortWatcher>,
    keep: bool,
    manifest: Option<RunManifest>,
    workdir: PathBuf,
    cleanup_ran: bool,
}

impl CleanupGuard {
    fn run_cleanup(&mut self, reason: &str) {
        if self.cleanup_ran {
            return;
        }
        self.cleanup_ran = true;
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
        if self.keep {
            if let Some(m) = &self.manifest {
                let mut kept = m.clone();
                kept.status = RunStatus::Kept;
                kept.forwarded_ports = self.portmap.forwarded_ports();
                let _ = state::save_manifest(&kept);
            }
            ui::ok_line(&format!(
                "sandbox kept ({reason}). resume with: burnbox ports {id}  |  burn: burnbox burn {id}",
                id = self.handle.id
            ));
        } else {
            let _ = self.backend.destroy(&self.handle);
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
            ui::ok_line(&format!("burned sandbox {} ({reason})", self.handle.id));
        }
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

fn fetch_guest_archive(
    backend: &Arc<dyn HypervisorBackend>,
    handle: &burnbox_backend::traits::InstanceHandle,
    mirror: &std::path::Path,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    // Preferred real-host path: ask the guest to produce a tar of /workspace
    // (the Tart driver pipes tar over `tart exec`).
    if handle.backend == "tart" {
        // cwd "/workspace" makes the tart driver `cd "$WS"` (the workspace root
        // chosen at sync time: `/workspace` or `$HOME/workspace` on macOS guests).
        let out = backend.exec(handle, "tar cf - . 2>/dev/null", &[], "/workspace")?;
        if out.exit_code == 0 && !out.stdout.is_empty() {
            let entries = burnbox_core::util::read_tar(&out.stdout)?;
            let mut files = Vec::new();
            for e in entries {
                if e.kind == burnbox_core::util::TarKind::File {
                    files.push((e.path, e.data));
                }
            }
            return Ok(files);
        }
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
    std::fs::create_dir_all(snap).map_err(|e| e.to_string())?;
    for (rel, data) in files.iter().take(max_entries) {
        if burnbox_safety::pull::validate_rel_path(rel).is_err() {
            continue;
        }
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
    ) {
        Ok(p) => p,
        Err(e) => {
            ui::err_line(&e);
            return 2;
        }
    };
    if !print_plan_safe(&plan) {
        return 0;
    }

    if args.dry_run {
        println!();
        println!("{}", ui::bold("Execution plan (dry run — no VM is booted)"));
        println!("  backend: {} ({})", plan.backend_id, plan.spec.tier.description());
        println!("  1. create_instance  → {}", plan.spec.workdir.display());
        println!(
            "  2. start            → {} (egress proxy, per-run token auth, net={})",
            plan.backend_id, plan.spec.net_mode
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
                    "  4. launch + watch   → {} ({}); poll listening ports every {}ms; auto-forward to {}",
                    cmd,
                    if plan.run_cmd_detected { "auto-detected" } else { "--cmd" },
                    plan.spec.poll_interval_ms,
                    plan.spec.host_bind
                ),
                None => println!(
                    "  4. watch ports      → poll listening ports every {}ms; auto-forward to {} (no run command detected — pass --cmd)",
                    plan.spec.poll_interval_ms, plan.spec.host_bind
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

    // ---- Real lifecycle (mock backend in this build) ----
    let backend: Arc<dyn HypervisorBackend> = if std::env::var("BURNBOX_USE_MOCK").ok().as_deref() == Some("1") {
        Arc::new(MockBackend::new())
    } else {
        backend_for(plan.spec.tier)
    };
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

    // create + start
    ui::step("create_instance");
    let handle = match backend.create_instance(&spec, &config) {
        Ok(h) => h,
        Err(e) => {
            ui::err_line(&format!("create_instance: {e}"));
            if let Some(p) = proxy.take() {
                p.stop();
            }
            return 1;
        }
    };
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
        parent: None,
    };
    if let Err(e) = state::save_manifest(&manifest) {
        ui::err_line(&format!("write manifest: {e}"));
        let _ = backend.destroy(&handle);
        if let Some(p) = proxy.take() {
            p.stop();
        }
        return 1;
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

    ui::step("start");
    let _transport = match backend.start(&handle, &spec) {
        Ok(t) => t,
        Err(e) => {
            ui::err_line(&format!("start: {e}"));
            guard.run_cleanup("start failed");
            return 1;
        }
    };
    // The guest cannot dial the host's 127.0.0.1, so a VM gets a second
    // capability-proxy listener on its vmnet gateway IP — the only non-global
    // address Softnet allows (and a token is still required for any request).
    let mut exec_env = spec.env.clone();
    if handle.backend == "tart" && spec.net_mode != NetMode::None {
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

    ui::step("sync_in");
    if let Err(e) = backend.sync_in(&handle, &plan.tar) {
        ui::err_line(&format!("sync_in: {e}"));
        guard.run_cleanup("sync failed");
        return 1;
    }
    // Stage the sanitized mirror for local diffing on non-VM tiers.
    if handle.backend != "tart" {
        let mirror = workdirs::mirror_dir(&spec.workdir);
        let _ = std::fs::remove_dir_all(&mirror);
        if let Err(e) = burnbox_safety::sanitizer::extract_safely(&plan.tar, &mirror) {
            ui::err_line(&format!("stage mirror: {e}"));
            guard.run_cleanup("mirror failed");
            return 1;
        }
    }

    // ---- --exec path ----
    if let Some(cmd) = &spec.exec_cmd {
        let cwd = "/workspace";
        let out = backend.exec(&handle, cmd, &exec_env, cwd);
        match out {
            Ok(res) => {
                use std::io::Write;
                let _ = std::io::stdout().write_all(&res.stdout);
                let _ = std::io::stderr().write_all(&res.stderr);
                if handle.backend == "tart" {
                    export_tart_snapshot(&backend, &handle, &spec.workdir);
                }
                guard.run_cleanup("exec finished");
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
    // the target is used and announced as such.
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
        let watcher = if handle.backend == "tart" {
            // Poll the guest's /proc over `tart exec`; a bit gentler than /proc.
            let poll = spec.poll_interval_ms.max(500);
            let backend_for_probe = Arc::clone(&backend);
            let handle_for_probe = handle.clone();
            PortWatcher::spawn_with(
                poll,
                move || {
                    backend_for_probe
                        .listening_ports(&handle_for_probe)
                        .unwrap_or_default()
                },
                on_change,
            )
        } else if handle.backend == "mock" {
            // The in-memory mock has no network namespace to watch.
            PortWatcher::spawn_with(spec.poll_interval_ms, Vec::new, on_change)
        } else {
            PortWatcher::spawn(spec.poll_interval_ms, None, ignore, on_change)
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
        if handle.backend == "tart" && now.saturating_sub(last_export) >= 3000 {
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
    guard.run_cleanup(signal_name(sig));
    // Mark cleanup complete so Drop does not run it twice.
    armed.store(false, Ordering::SeqCst);
    130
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

/// Pulls the live `/workspace` contents out of a Tart guest and stages them
/// under `workdir/pulled` so `burnbox diff` / `burnbox pull` can review them.
fn export_tart_snapshot(
    backend: &Arc<dyn HypervisorBackend>,
    handle: &burnbox_backend::traits::InstanceHandle,
    workdir: &std::path::Path,
) {
    let mirror = workdir.join("sandbox").join("workspace");
    let Ok(files) = fetch_guest_archive(backend, handle, &mirror) else {
        return;
    };
    let staged = workdir.join("pulled");
    let _ = std::fs::remove_dir_all(&staged);
    let _ = materialize_snapshot(&staged, &files, 50_000);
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
