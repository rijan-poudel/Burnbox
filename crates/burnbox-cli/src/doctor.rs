//! `burnbox doctor`: hardware, backends, disk, and permission diagnostics.

use crate::ui;
use burnbox_backend::traits::HypervisorBackend;
use burnbox_backend::{ContainerBackend, SeatbeltBackend, TartBackend};
use burnbox_core::profiles::domain_matches;
use burnbox_core::types::{BackendSelection, NetMode, Tier};
use burnbox_core::util::{burnbox_home, format_bytes};
use burnbox_core::{Config, SandboxSpec};
use std::path::Path;
use std::process::Command;

fn hw_model() -> String {
    if cfg!(target_os = "macos") {
        Command::new("sysctl")
            .args(["-n", "hw.model"])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Apple Silicon Mac".into())
    } else if let Ok(s) = std::fs::read_to_string("/proc/cpuinfo") {
        s.lines()
            .find(|l| l.starts_with("model name"))
            .and_then(|l| l.split(':').nth(1))
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|| "unknown CPU".into())
    } else {
        "unknown host".into()
    }
}

fn binary_exists(name: &str) -> bool {
    std::env::var("PATH")
        .unwrap_or_default()
        .split(':')
        .any(|dir| Path::new(dir).join(name).is_file())
}

/// First `name` found on PATH, the way a shell resolves it.
fn binary_on_path(name: &str) -> Option<std::path::PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
}

/// True when the `burnbox` a shell would run (first on PATH) is a different
/// file from the running executable — the classic "installed 0.2.1 but
/// `burnbox --version` still reports 0.1.0" trap when an older copy sits
/// earlier on PATH (Homebrew's `/opt/homebrew/bin` before `~/.local/bin`).
fn is_shadowed(me: &Path, resolved: Option<&Path>) -> bool {
    let Some(other) = resolved else {
        return false;
    };
    match (me.canonicalize(), other.canonicalize()) {
        (Ok(a), Ok(b)) => a != b,
        _ => me != other,
    }
}

/// The `--version` line of another burnbox binary, for the shadow warning.
fn other_version(path: &Path) -> String {
    Command::new(path)
        .arg("--version")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown version".into())
}

fn docker_has_network_none() -> Option<bool> {
    let out = Command::new("docker")
        .args(["info", "--format", "{{json .}}"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout).to_lowercase();
    Some(text.contains("network") || !text.is_empty())
}

fn line(label: &str, value: &str) {
    println!("  {} {:<26} {}", ui::dim("•"), label, value);
}

pub fn run() -> i32 {
    println!("{}", ui::bold("burnbox doctor"));
    let os = if cfg!(target_os = "macos") {
        "macOS"
    } else {
        "Linux"
    };
    let arch = std::env::consts::ARCH;
    line("OS / arch", &format!("{os} / {arch}"));
    line("Host", &hw_model());
    // Which binary is actually answering. If another `burnbox` comes first on
    // PATH, say so with the fix — otherwise a fresh install can look like it
    // "did not take" (`burnbox --version` keeps printing the old version).
    let me = std::env::current_exe().ok();
    if let Some(me) = &me {
        line("Binary", &me.display().to_string());
    }
    if cfg!(target_os = "macos") {
        line(
            "Apple Silicon",
            "Virtualization.framework available for Tier 2/3 microVMs",
        );
    } else {
        line(
            "Apple Silicon",
            "n/a (Tier 1 bwrap offline works; Tier 2/3 need macOS Tart in Phase 1)",
        );
    }

    println!("\n{}", ui::bold("Backends"));
    let config = Config::load().unwrap_or_else(|e| {
        ui::warn_line(&format!("config.toml invalid ({e}); using built-in defaults"));
        Config::builtin()
    });
    let dummy = |tier: Tier| SandboxSpec {
        id: "doctor".into(),
        target: ".".into(),
        tier,
        backend: burnbox_core::types::BackendSelection::Auto,
        profile: burnbox_core::types::Profile::Web,
        net_mode: NetMode::None,
        allow_domains: vec![],
        allow_upload_domains: vec![],
        read_only_domains: vec![],
        gpu: false,
        clipboard: false,
        auto_burn: true,
        max_mem: "4G".into(),
        max_cpus: 4,
        max_disk: "20G".into(),
        ports: vec![],
        preferred_web_ports: vec![],
        poll_interval_ms: 300,
        keep: false,
        dry_run: true,
        open_browser: false,
        include_deps: false,
        expose_lan: false,
        fast: false,
        env: vec![],
        exec_cmd: None,
        host_bind: "127.0.0.1".parse().unwrap(),
        egress_token: String::new(),
        workdir: std::env::temp_dir().join("burnbox-doctor"),
        egress_log: std::env::temp_dir().join("burnbox-doctor-egress.log"),
        proxy_addr: None,
    };

    let seatbelt: Box<dyn HypervisorBackend> = Box::new(SeatbeltBackend::new());
    let tart: Box<dyn HypervisorBackend> = Box::new(TartBackend::new());
    let container: Box<dyn HypervisorBackend> = Box::new(ContainerBackend::new());
    for (label, backend, tier, selection) in [
        ("tier lite (seatbelt/bwrap)", &seatbelt, Tier::Lite, BackendSelection::Auto),
        ("tier linux (tart + Linux VM)", &tart, Tier::Linux, BackendSelection::Auto),
        ("tier macos (tart + macOS VM)", &tart, Tier::Macos, BackendSelection::Auto),
        ("tier linux (apple container, offline)", &container, Tier::Linux, BackendSelection::Container),
    ] {
        let mut backend_spec = dummy(tier);
        backend_spec.backend = selection;
        let report = backend.check_prereqs(&backend_spec, &config);
        let caps = backend.caps().describe();
        if report.ok {
            println!("  {} {:<30} {}", ui::green("✓"), label, ui::dim(&caps));
            for w in &report.warnings {
                println!("      {} {}", ui::yellow("warn:"), w);
            }
        } else {
            println!("  {} {:<30} {}", ui::red("✗"), label, report.missing.join(", "));
            for h in &report.hints {
                println!("      {} {}", ui::dim("fix:"), h);
            }
        }
    }

    println!("\n{}", ui::bold("Tools"));
    for (name, why) in [
        ("tart", "Tier 2/3 microVM driver (macOS)"),
        ("container", "Apple container CLI/service (offline Linux)"),
        ("softnet", "Tart packet filter: blocks LAN/metadata egress (macOS 26+)"),
        ("bwrap", "Tier 1 offline sandbox driver (Linux)"),
        ("sandbox-exec", "Tier 1 deny-first sandbox driver (macOS)"),
    ] {
        let found = binary_exists(name);
        // Softnet also needs root (SUID bit or passwordless sudo) to create
        // its vmnet interface — spell that out instead of a bare "found".
        let (state, fix) = if name == "container" {
            if !found {
                ("not found".to_string(), None)
            } else {
                match burnbox_backend::container::container_health() {
                    Ok(()) => ("found; service healthy".to_string(), None),
                    Err(e) => ("found; service not healthy".to_string(), Some(e)),
                }
            }
        } else if name == "softnet" && cfg!(target_os = "macos") {
            match burnbox_backend::tart::softnet_doctor_status() {
                None => ("found (ready)".to_string(), None),
                Some((status, fix)) => (status, fix),
            }
        } else {
            (if found { "found" } else { "not found" }.to_string(), None)
        };
        // A tool that is present but unusable (Softnet without root) is a
        // warning, not a check mark.
        let mark = if fix.is_some() {
            ui::yellow("!")
        } else if found {
            ui::green("✓")
        } else {
            ui::dim("·")
        };
        println!("  {} {:<14} {} {}", mark, name, state, ui::dim(why));
        if let Some(fix) = fix {
            println!("      {} {}", ui::dim("fix:"), fix);
        }
    }
    match docker_has_network_none() {
        Some(_) => line("docker", "present (optional; not used for isolation)"),
        None if binary_exists("docker") => line(
            "docker",
            "CLI found, daemon unreachable (optional; start Docker Desktop)",
        ),
        None => line("docker", "not installed (optional)"),
    }

    println!("\n{}", ui::bold("Storage & permissions"));
    match burnbox_home() {
        Ok(home) => {
            let runs = home.join("state").join("runs");
            let backups = home.join("backups");
            let writable = std::fs::create_dir_all(&runs).is_ok();
            line(
                "Burnbox home",
                &format!(
                    "{} ({})",
                    home.display(),
                    if writable { "writable" } else { "NOT writable" }
                ),
            );
            let usage = dir_size(&runs);
            line("Run state", &format!("{} in {}", format_bytes(usage), runs.display()));
            line(
                "Pull backups",
                &format!("{} in {}", format_bytes(dir_size(&backups)), backups.display()),
            );
        }
        Err(e) => {
            ui::warn_line(&format!("cannot determine Burnbox home: {e}"));
        }
    }
    // Warm pool: how many pre-booted clones are ready for the fast path.
    let pool = crate::warm::list_warm();
    let alive = pool
        .iter()
        .filter(|m| crate::warm::warm_vm_alive(m))
        .count();
    if pool.is_empty() {
        line(
            "Warm pool",
            "empty — `burnbox warm` pre-boots one so `burnbox run` starts in <1s",
        );
    } else {
        line(
            "Warm pool",
            &format!(
                "{alive} live of {} pooled ({})",
                pool.len(),
                pool.iter()
                    .map(|m| m.id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
    }
    let cfg_path = Config::config_path().ok();
    line(
        "Config file",
        &match &cfg_path {
            Some(p) if p.exists() => p.display().to_string(),
            Some(p) => format!("{} (absent — built-in defaults)", p.display()),
            None => "unavailable".into(),
        },
    );

    println!("\n{}", ui::bold("Allowlist sanity"));
    let bad = config
        .allowlist
        .agent
        .iter()
        .chain(config.allowlist.web.iter())
        .find(|d| domain_matches(d, "127.0.0.1") || d.contains("localhost"))
        .cloned();
    match bad {
        Some(d) => ui::warn_line(&format!(
            "allowlist entry '{d}' looks like loopback; loopback is always blocked at dial time"
        )),
        None => println!("  {} startswith/loopback never allowlisted", ui::green("✓")),
    }

    if let Some(me) = &me {
        let on_path = binary_on_path("burnbox");
        if is_shadowed(me, on_path.as_deref()) {
            let other = on_path.expect("is_shadowed implies Some");
            println!(
                "\n{} another burnbox earlier on your PATH: {} ({})",
                ui::yellow("!"),
                other.display(),
                other_version(&other)
            );
            if let Some(dir) = me.parent() {
                println!(
                    "      {} put the binary you are running first: export PATH=\"{}:$PATH\" && hash -r",
                    ui::dim("fix:"),
                    dir.display()
                );
            }
            println!(
                "      {} or remove the other copy: rm \"{}\"",
                ui::dim("fix:"),
                other.display()
            );
        }
    }

    println!(
        "\n{}",
        ui::dim("Note: run/audit/doctor never install anything and never escalate — the only sudo call is `sudo -n true`, a probe for passwordless sudo (Softnet). `burnbox setup --yes` is the one explicit command that runs Homebrew, sudo and tart clone; without --yes it just prints the plan.")
    );
    0
}

fn dir_size(path: &Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if let Ok(meta) = std::fs::symlink_metadata(&p) {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("bb-doctor-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn a_shadowing_burnbox_earlier_on_path_is_detected() {
        let dir = tmpdir("shadow");
        let a = dir.join("a");
        let b = dir.join("b");
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        let me = a.join("burnbox");
        let old = b.join("burnbox");
        std::fs::write(&me, b"new").unwrap();
        std::fs::write(&old, b"old").unwrap();
        assert!(is_shadowed(&me, Some(&old)), "a different file must count as shadowing");
        assert!(!is_shadowed(&me, Some(&me)), "the same file is not shadowing");
        assert!(!is_shadowed(&me, None), "nothing on PATH is not shadowing");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_first_path_entry_wins_like_a_shell() {
        let dir = tmpdir("path");
        let first = dir.join("first");
        let second = dir.join("second");
        std::fs::create_dir_all(&first).unwrap();
        std::fs::create_dir_all(&second).unwrap();
        std::fs::write(first.join("burnbox-probe"), b"1").unwrap();
        std::fs::write(second.join("burnbox-probe"), b"2").unwrap();
        let guard = crate::test_env::lock();
        let prev = std::env::var_os("PATH");
        std::env::set_var(
            "PATH",
            format!("{}:{}", second.display(), first.display()),
        );
        let got = binary_on_path("burnbox-probe").unwrap();
        match prev {
            Some(p) => std::env::set_var("PATH", p),
            None => std::env::remove_var("PATH"),
        }
        drop(guard);
        assert_eq!(got, second.join("burnbox-probe"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
