//! `burnbox` — zero-trust ephemeral sandboxes for untrusted repos, build
//! scripts, and AI agents.

mod bench;
mod cache;
mod cli;
mod doctor;
mod mcp;
mod warm;
mod setup;
mod redteam;
mod run;
mod state;
mod ui;
mod workdirs;

use burnbox_core::types::{RunManifest, RunStatus};
use burnbox_core::util::{burnbox_home, format_bytes};
use burnbox_core::Config;
use burnbox_safety::pull::{compute_diff, pull_changes, render_diff, undo};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn main() -> ExitCode {
    // Dying quietly on a closed pipe (`burnbox ls | head`) is standard Unix
    // behaviour; Rust ignores SIGPIPE by default, which would panic instead.
    run::restore_sigpipe_default();
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.iter().any(|a| a == "--version" || a == "-V" || a == "version") {
        println!("burnbox {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    let command = match cli::parse(&argv) {
        Ok(c) => c,
        Err(e) => {
            ui::err_line(&e);
            return ExitCode::from(2);
        }
    };
    let code = match command {
        cli::Command::Help => {
            print!("{}", cli::HELP_TEXT);
            0
        }
        cli::Command::Run(args) => run::cmd_run(&args),
        cli::Command::Audit(args) => run::cmd_audit(&args),
        cli::Command::Init(args) => cmd_init(&args),
        cli::Command::Setup(args) => setup::cmd_setup(&args),
        cli::Command::Doctor => doctor::run(),
        cli::Command::Ls(args) => cmd_ls(&args),
        cli::Command::Ports(id) => cmd_ports(id.as_deref()),
        cli::Command::Diff(id) => cmd_diff(id.as_deref()),
        cli::Command::Pull(args) => cmd_pull(&args),
        cli::Command::Undo(id) => cmd_undo(id.as_deref()),
        cli::Command::Burn(args) => cmd_burn(&args),
        cli::Command::Gc(args) => cmd_gc(&args),
        cli::Command::Warm(args) => warm::cmd_warm(&args),
        cli::Command::Bench(args) => bench::cmd_bench(&args),
        cli::Command::Redteam(args) => redteam::cmd_redteam(&args),
        cli::Command::Mcp(args) => mcp::cmd_mcp(&args),
        cli::Command::McpHelp => {
            print!("{}", cli::MCP_HELP_TEXT);
            0
        }
    };
    ExitCode::from(code as u8)
}

fn cmd_init(args: &cli::InitArgs) -> i32 {
    let config = Config::load().unwrap_or_else(|_| Config::builtin());
    let tier = args.tier.clone().unwrap_or_else(|| "linux".into());
    let want_linux = tier == "linux" || tier == "all";
    let want_macos = tier == "macos" || tier == "all";

    println!("{}", ui::bold("burnbox init — one-time base image setup"));
    println!("  This never escalates privileges and never installs packages for you.");
    println!(
        "  For the whole host setup in one command (Tart + Softnet + base image): {}",
        ui::cyan("burnbox setup --yes")
    );
    println!();

    if want_linux {
        println!(
            "  {} base image: {}  (Ubuntu cloud image: ~3 GB download, ~5 GB on disk)",
            ui::bold("Tier 2 Linux"),
            config.images.linux_base
        );
        println!(
            "  {}",
            ui::dim("  download + clone once; `burnbox run --tier linux` reuses it")
        );
    }
    if want_macos {
        println!(
            "  {} base image: {}  (~20 GB download, ~25 GB disk)",
            ui::bold("Tier 3 macOS"),
            config.images.macos_base
        );
        println!(
            "  {}",
            ui::dim("  only downloaded because you asked for --tier macos/all")
        );
    }

    let tart_available = std::env::var("PATH")
        .unwrap_or_default()
        .split(':')
        .any(|d| Path::new(d).join("tart").is_file());
    if !tart_available {
        println!();
        println!("  {} Tart is not installed on this host.", ui::yellow("!"));
        println!("  Run this exact command yourself (Burnbox will not run brew for you):");
        println!("      {}", ui::cyan(burnbox_backend::tart::TART_INSTALL_CMD));
        println!("  Then re-run: {}", ui::cyan(&format!("burnbox init --tier {tier}")));
        // On Linux there is no Tart; Tier 1 offline works today.
        if !cfg!(target_os = "macos") {
            println!();
            println!(
                "  {} On Linux you can already run offline Tier 1: {}",
                ui::dim("hint:"),
                ui::cyan("burnbox run . --tier lite --net none")
            );
        }
        return 1;
    }

    // Softnet is what filters the VM's NIC; without it `run` fails closed at
    // audit time. Say so here rather than after the ~3 GB download.
    if cfg!(target_os = "macos") {
        if let Some((status, fix)) = burnbox_backend::tart::softnet_doctor_status() {
            println!();
            println!("  {} softnet: {status}", ui::yellow("!"));
            if let Some(fix) = fix {
                println!("  {}", ui::dim("fix:"));
                println!("      {}", ui::cyan(&fix));
            }
        }
    }

    println!();
    let mut commands: Vec<(String, Vec<String>)> = Vec::new();
    if want_linux {
        commands.push((
            "tart".into(),
            vec![
                "clone".into(),
                config.images.linux_base.clone(),
                burnbox_backend::tart::base_alias(burnbox_core::types::Tier::Linux).into(),
            ],
        ));
    }
    if want_macos {
        commands.push((
            "tart".into(),
            vec![
                "clone".into(),
                config.images.macos_base.clone(),
                burnbox_backend::tart::base_alias(burnbox_core::types::Tier::Macos).into(),
            ],
        ));
    }
    if !args.confirm {
        println!("  {} The following commands will run:", ui::bold("Plan"));
        for (prog, a) in &commands {
            println!("      {} {}", prog, a.join(" "));
        }
        println!();
        println!("  Re-run with {} to execute them.", ui::cyan("--yes"));
        return 0;
    }
    let mut rc = 0;
    for (prog, a) in &commands {
        let arg_refs: Vec<&str> = a.iter().map(String::as_str).collect();
        println!("  {} {} {}", ui::dim("$"), prog, a.join(" "));
        match std::process::Command::new(prog).args(&arg_refs).status() {
            Ok(s) if s.success() => ui::ok_line("done"),
            Ok(s) => {
                ui::err_line(&format!("{prog} exited with {s}"));
                rc = 1;
            }
            Err(e) => {
                ui::err_line(&format!("launch {prog}: {e}"));
                rc = 1;
            }
        }
    }
    rc
}

/// `burnbox ls --json`: one JSON object for scripts and agents.
///
/// Shape: `{"sandboxes":[{id,status,tier,pid,alive,disk_bytes,target,backend}],
/// "warm_pool":[{id,status,tier,net,alive,vm_name}],"state_bytes":N,
/// "backups_bytes":N,"home":"..."}`.
fn print_ls_json(manifests: &[RunManifest]) -> i32 {
    use burnbox_core::util::Json;
    use std::collections::BTreeMap;
    let mut sandboxes = Vec::new();
    for m in manifests {
        let mut o = BTreeMap::new();
        o.insert("id".into(), Json::Str(m.id.clone()));
        o.insert("status".into(), Json::Str(m.status.to_string()));
        o.insert("tier".into(), Json::Str(m.tier.as_str().into()));
        o.insert("backend".into(), Json::Str(m.backend.clone()));
        o.insert("pid".into(), Json::Num(m.pid as i64));
        o.insert(
            "alive".into(),
            Json::Bool(m.status == RunStatus::Running && state::pid_alive(m.pid)),
        );
        o.insert("disk_bytes".into(), Json::Num(dir_size(&m.workdir) as i64));
        o.insert("target".into(), Json::Str(m.target.display().to_string()));
        o.insert("keep".into(), Json::Bool(m.keep));
        if let Some(parent) = &m.parent {
            o.insert("parent".into(), Json::Str(parent.clone()));
        }
        sandboxes.push(Json::Obj(o));
    }
    let mut pool = Vec::new();
    for w in warm::list_warm() {
        let mut o = BTreeMap::new();
        o.insert("id".into(), Json::Str(w.id.clone()));
        o.insert("status".into(), Json::Str(w.status.to_string()));
        o.insert("tier".into(), Json::Str(w.tier.as_str().into()));
        o.insert("net".into(), Json::Str(w.net.as_str().into()));
        o.insert("backend".into(), Json::Str(w.backend.clone()));
        o.insert("alive".into(), Json::Bool(warm::warm_vm_alive(&w)));
        o.insert("vm_name".into(), Json::Str(w.vm_name()));
        pool.push(Json::Obj(o));
    }
    let (state_bytes, backups_bytes) = match burnbox_home() {
        Ok(home) => (
            dir_size(&home.join("state").join("runs")) as i64,
            dir_size(&home.join("backups")) as i64,
        ),
        Err(_) => (0, 0),
    };
    let mut root = BTreeMap::new();
    root.insert("sandboxes".into(), Json::Arr(sandboxes));
    root.insert("warm_pool".into(), Json::Arr(pool));
    root.insert("state_bytes".into(), Json::Num(state_bytes));
    root.insert("backups_bytes".into(), Json::Num(backups_bytes));
    if let Ok(home) = burnbox_home() {
        root.insert("home".into(), Json::Str(home.display().to_string()));
    }
    println!("{}", Json::Obj(root).to_json_string());
    0
}

fn cmd_ls(args: &cli::LsArgs) -> i32 {
    let manifests = match state::list_manifests() {
        Ok(m) => m,
        Err(e) => {
            ui::err_line(&e);
            return 1;
        }
    };
    if args.json {
        return print_ls_json(&manifests);
    }
    println!("{}", ui::bold("Sandboxes"));
    if manifests.is_empty() {
        println!("  (none) — start one with `burnbox run <target>`");
    } else {
        println!(
            "  {:<28} {:<8} {:<8} {:<6} {:<8} {:<8} TARGET",
            "RUN ID", "STATUS", "TIER", "PID", "ALIVE", "DISK"
        );
        for m in &manifests {
            let alive = m.status == RunStatus::Running && state::pid_alive(m.pid);
            let disk = dir_size(&m.workdir);
            println!(
                "  {:<28} {:<8} {:<8} {:<6} {:<8} {:<8} {}",
                m.id,
                m.status.to_string(),
                m.tier.as_str(),
                m.pid,
                if alive { "yes" } else { "no" },
                format_bytes(disk),
                m.target.display()
            );
        }
    }
    let warm_lines = warm::ls_lines();
    println!();
    println!("{}", ui::bold("Warm pool (burnbox warm)"));
    if warm_lines.is_empty() {
        println!("  (none) — pre-boot one with `burnbox warm` so `burnbox run` claims it in <1s");
    } else {
        println!(
            "  {:<28} {:<8} {:<8} {:<10} {:<8} VM",
            "WARM ID", "STATUS", "TIER", "NET", "ALIVE"
        );
        for line in &warm_lines {
            println!("{line}");
        }
    }
    println!();
    println!("{}", ui::bold("Base images & disk"));
    let config = Config::load().unwrap_or_else(|_| Config::builtin());
    println!("  linux base: {}", config.images.linux_base);
    println!("  macos base: {}", config.images.macos_base);
    if let Ok(home) = burnbox_home() {
        let runs = home.join("state").join("runs");
        let backups = home.join("backups");
        println!(
            "  state: {}   backups: {}   home: {}",
            format_bytes(dir_size(&runs)),
            format_bytes(dir_size(&backups)),
            home.display()
        );
    }
    if std::env::var("PATH")
        .unwrap_or_default()
        .split(':')
        .any(|d| Path::new(d).join("tart").is_file())
    {
        if let Ok(out) = std::process::Command::new("tart").args(["list", "-q"]).output() {
            let list = String::from_utf8_lossy(&out.stdout);
            let vms: Vec<&str> = list.lines().filter(|l| !l.trim().is_empty()).collect();
            if !vms.is_empty() {
                println!("  tart VMs: {}", vms.join(", "));
            }
        }
    }
    0
}

fn cmd_ports(id: Option<&str>) -> i32 {
    let m = match state::resolve_manifest(id) {
        Ok(m) => m,
        Err(e) => {
            ui::err_line(&e);
            return 1;
        }
    };
    println!("{} {}", ui::bold("Forwarded ports for"), m.id);
    if m.forwarded_ports.is_empty() {
        println!("  (none yet — ports appear as listeners are detected)");
        return 0;
    }
    for (guest, addr) in &m.forwarded_ports {
        let url = if addr.ip().to_string() == "127.0.0.1" || addr.ip().to_string() == "::1" {
            format!("http://localhost:{}", addr.port())
        } else {
            format!("http://{}:{}", addr.ip(), addr.port())
        };
        println!("  {}  (guest :{})", ui::cyan(&url), guest);
    }
    0
}

fn cmd_diff(id: Option<&str>) -> i32 {
    let m = match state::resolve_manifest(id) {
        Ok(m) => m,
        Err(e) => {
            ui::err_line(&e);
            return 1;
        }
    };
    // Either the guest export (`pulled/`, Tart runs) or the host-side mirror
    // (Tier 1 / mock runs) — Tart runs never stage the mirror.
    let Some(guest_root) = workdirs::guest_snapshot(&m.workdir) else {
        ui::err_line(&format!(
            "no sandbox workspace for {} ({} or {}) — was this run kept? try --keep",
            m.id,
            m.workdir.join("pulled").display(),
            workdirs::mirror_dir(&m.workdir).display()
        ));
        return 1;
    };
    match compute_diff(&m.target, &guest_root) {
        Ok(changes) => {
            print!("{}", render_diff(&changes));
            if changes.is_empty() {
                println!("(no changes inside the sandbox)");
            }
            0
        }
        Err(e) => {
            ui::err_line(&e);
            1
        }
    }
}

fn cmd_pull(args: &cli::PullArgs) -> i32 {
    let m = match state::resolve_manifest(args.run_id.as_deref()) {
        Ok(m) => m,
        Err(e) => {
            ui::err_line(&e);
            return 1;
        }
    };
    // A Tart run exports the guest workspace to `pulled/`; a Tier 1/mock run
    // leaves the host-side mirror. Accept either — requiring the mirror made
    // `pull` impossible on a real VM.
    let Some(guest_root) = workdirs::guest_snapshot(&m.workdir) else {
        ui::err_line(&format!(
            "no sandbox workspace for {} ({} or {}) — nothing to pull",
            m.id,
            m.workdir.join("pulled").display(),
            workdirs::mirror_dir(&m.workdir).display()
        ));
        return 1;
    };
    let baseline = workdirs::load_baseline(&m.workdir);
    let backups = match state::backups_dir() {
        Ok(b) => b,
        Err(e) => {
            ui::err_line(&e);
            return 1;
        }
    };
    if args.dry_run {
        // Preview only: show what would change, touch nothing on the host.
        match compute_diff(&m.target, &guest_root) {
            Ok(changes) => {
                let selected: Vec<_> = changes
                    .iter()
                    .filter(|c| match &args.subpath {
                        None => true,
                        Some(sub) => {
                            let sub = sub.trim_end_matches('/');
                            c.path == sub || c.path.starts_with(&format!("{sub}/"))
                        }
                    })
                    .collect();
                if selected.is_empty() {
                    println!("(nothing to pull)");
                } else {
                    println!(
                        "Preview — nothing written to {}. Re-run without --dry-run to apply:",
                        m.target.display()
                    );
                    for c in &selected {
                        let rel = match &c.kind {
                            burnbox_safety::pull::ChangeKind::Added(_) => "added",
                            burnbox_safety::pull::ChangeKind::Modified { .. } => "modified",
                            burnbox_safety::pull::ChangeKind::Deleted(_) => "deleted",
                        };
                        println!("  {rel:9} {}", c.path);
                    }
                }
                0
            }
            Err(e) => {
                ui::err_line(&e);
                1
            }
        }
    } else {
        match pull_changes(
            &m.target,
            &guest_root,
            &baseline,
            args.subpath.as_deref(),
            args.force,
            &backups,
            &m.id,
        ) {
            Ok(report) => {
                if report.applied.is_empty() {
                    println!("(nothing to pull)");
                } else {
                    ui::ok_line(&format!(
                        "pulled {} files into {}",
                        report.applied.len(),
                        m.target.display()
                    ));
                    for f in &report.applied {
                        println!("  + {f}");
                    }
                    if !report.backed_up.is_empty() {
                        println!(
                            "  {} overwritten host files backed up ({}); undo with `burnbox undo {}`",
                            ui::dim("backup:"),
                            report.backed_up.len(),
                            m.id
                        );
                    }
                }
                if let Some(snap) = pulled_snapshot(&m) {
                    let _ = fs::remove_dir_all(snap);
                }
                0
            }
            Err(e) => {
                ui::err_line(&e);
                1
            }
        }
    }
}

/// Checks for a newer guest-exported snapshot under `state/runs/<id>/pulled/`.
fn pulled_snapshot(m: &RunManifest) -> Option<PathBuf> {
    let dir = m.workdir.join("pulled");
    if dir.is_dir() {
        Some(dir)
    } else {
        None
    }
}

fn cmd_undo(id: Option<&str>) -> i32 {
    let m = match state::resolve_manifest(id) {
        Ok(m) => m,
        Err(e) => {
            ui::err_line(&e);
            return 1;
        }
    };
    let backups = match state::backups_dir() {
        Ok(b) => b,
        Err(e) => {
            ui::err_line(&e);
            return 1;
        }
    };
    match undo(&m.id, &backups, &m.target) {
        Ok(restored) => {
            ui::ok_line(&format!("undid last pull on {} ({} files restored, added files removed)", m.target.display(), restored.len()));
            for f in &restored {
                println!("  ↺ {f}");
            }
            0
        }
        Err(e) => {
            ui::err_line(&e);
            1
        }
    }
}

/// Result of stopping + deleting sandboxes, without any printing, so both the
/// CLI (`cmd_burn`) and the MCP server can use it.
pub struct BurnOutcome {
    pub burned: Vec<String>,
    pub warnings: Vec<String>,
    pub rc: i32,
}

/// Stops and deletes sandboxes. Never deletes base images: only the per-run
/// workdir under `state/runs` and the per-run Tart clone. `all = true` also
/// stops live runs (the CLI's `burn --all`).
pub fn burn_outcome(args: &cli::BurnArgs) -> BurnOutcome {
    let mut out = BurnOutcome {
        burned: Vec::new(),
        warnings: Vec::new(),
        rc: 0,
    };
    let targets: Vec<RunManifest> = if args.all {
        match state::list_manifests() {
            Ok(m) => m,
            Err(e) => {
                out.warnings.push(e);
                out.rc = 1;
                return out;
            }
        }
    } else if let Some(id) = &args.run_id {
        match state::resolve_manifest(Some(id)) {
            Ok(m) => vec![m],
            Err(e) => {
                out.warnings.push(e);
                out.rc = 1;
                return out;
            }
        }
    } else {
        out.warnings.push("specify a RUN_ID or --all".into());
        out.rc = 2;
        return out;
    };
    for m in &targets {
        if m.status == RunStatus::Running && state::pid_alive(m.pid) && !args.all {
            out.warnings.push(format!(
                "{} is still running (pid {}); stop it first or wait for auto-burn",
                m.id, m.pid
            ));
            out.rc = 1;
            continue;
        }
        let runs_root = match state::state_dir() {
            Ok(r) => r,
            Err(e) => {
                out.warnings.push(e);
                out.rc = 1;
                return out;
            }
        };
        match m.backend.as_str() {
            "mock" | "seatbelt" => {}
            "tart" | "container" => {
                let vm = m.vm_name();
                // Keep the manifest when the recorded driver cannot finish the
                // delete; reporting "burned" while a VM remains is a lie.
                if let Err(e) = burnbox_backend::stop_and_delete_named(
                    &m.backend,
                    &vm,
                    &Config::builtin(),
                ) {
                    out.warnings.push(format!("{vm}: {e} (manifest kept for retry)"));
                    out.rc = 1;
                    continue;
                }
            }
            other => {
                out.warnings.push(format!(
                    "unknown sandbox backend '{other}' for {}; manifest kept",
                    m.id
                ));
                out.rc = 1;
                continue;
            }
        }
        if m.workdir.starts_with(&runs_root) && m.workdir != runs_root {
            if let Err(e) = burnbox_safety::safefs::remove_under(&runs_root, &m.workdir) {
                out.warnings.push(format!("{}: {e}", m.workdir.display()));
                out.rc = 1;
            }
        }
        if let Ok(p) = state::manifest_path(&m.id) {
            let _ = fs::remove_file(p);
        }
        out.burned.push(m.id.clone());
    }
    out
}

fn cmd_burn(args: &cli::BurnArgs) -> i32 {
    let outcome = burn_outcome(args);
    if outcome.burned.is_empty() && outcome.warnings.is_empty() {
        println!("(nothing to burn)");
        return 0;
    }
    for w in &outcome.warnings {
        ui::warn_line(w);
    }
    for id in &outcome.burned {
        ui::ok_line(&format!("burned {} (base images untouched)", id));
    }
    outcome.rc
}

fn cmd_gc(args: &cli::GcArgs) -> i32 {
    let report = match state::reap(args.burn_kept) {
        Ok(r) => r,
        Err(e) => {
            ui::err_line(&e);
            return 1;
        }
    };
    let stale = state::reap_stale_dirs();
    let warm_report = warm::reap_warm();
    println!("{}", ui::bold("burnbox gc — orphan reaper"));
    for id in &report.reaped {
        println!("  {} reaped dead sandbox {}", ui::green("✓"), id);
    }
    for id in &report.skipped_live {
        println!("  {} skipped live sandbox {}", ui::dim("·"), id);
    }
    for id in &report.skipped_kept {
        println!(
            "  {} kept sandbox {} (kept on purpose — burn it with `burnbox burn {}`)",
            ui::dim("·"),
            id,
            id
        );
    }
    for id in &report.skipped_unreaped {
        println!(
            "  {} could not reap {} — manifest kept so the next gc retries",
            ui::dim("·"),
            id
        );
    }
    for id in &stale {
        println!("  {} removed stale run dir {}", ui::green("✓"), id);
    }
    for id in &warm_report.reaped {
        println!("  {} reaped dead warm sandbox {}", ui::green("✓"), id);
    }
    for id in &warm_report.orphaned_claims {
        println!("  {} reclaimed orphaned warm claim {}", ui::green("✓"), id);
    }
    for id in &warm_report.live {
        println!("  {} kept live warm sandbox {}", ui::dim("·"), id);
    }
    for e in report.errors.iter().chain(warm_report.errors.iter()) {
        ui::warn_line(e);
    }
    if report.reaped.is_empty()
        && stale.is_empty()
        && warm_report.reaped.is_empty()
        && warm_report.orphaned_claims.is_empty()
    {
        println!("  (no orphaned sandboxes)");
    }
    0
}

fn dir_size(path: &Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if let Ok(meta) = fs::symlink_metadata(&p) {
                if meta.is_dir() {
                    stack.push(p);
                } else if meta.is_file() {
                    total += meta.len();
                }
            }
        }
    }
    total
}

/// Crate-wide lock for tests that mutate process-global environment variables
/// (`BURNBOX_HOME`, `BURNBOX_USE_MOCK`, …). Rust runs all unit tests of a
/// binary in ONE process on many threads, so a per-module mutex does not stop
/// a `warm` test from observing an `mcp` test's temp home (or vice versa).
/// Every such test takes this single lock.
#[cfg(test)]
pub(crate) mod test_env {
    pub(crate) fn lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }
}
