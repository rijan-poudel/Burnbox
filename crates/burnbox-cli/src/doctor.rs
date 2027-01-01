//! `burnbox doctor`: hardware, backends, disk, and permission diagnostics.

use crate::ui;
use burnbox_backend::traits::HypervisorBackend;
use burnbox_backend::{SeatbeltBackend, TartBackend};
use burnbox_core::profiles::domain_matches;
use burnbox_core::types::{NetMode, Tier};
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
    for (label, backend, tier) in [
        ("tier lite (seatbelt/bwrap)", &seatbelt, Tier::Lite),
        ("tier linux (tart + Linux VM)", &tart, Tier::Linux),
        ("tier macos (tart + macOS VM)", &tart, Tier::Macos),
    ] {
        let report = backend.check_prereqs(&dummy(tier), &config);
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
        ("softnet", "Tart packet filter: blocks LAN/metadata egress (macOS 26+)"),
        ("bwrap", "Tier 1 offline sandbox driver (Linux)"),
        ("sandbox-exec", "Tier 1 deny-first sandbox driver (macOS)"),
    ] {
        let found = binary_exists(name);
        // Softnet also needs root (SUID bit or passwordless sudo) to create
        // its vmnet interface — spell that out instead of a bare "found".
        let (state, fix) = if name == "softnet" && cfg!(target_os = "macos") {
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
