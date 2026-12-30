//! Tier 2/3 Tart CLI driver: real microVM/desktop VM isolation via
//! `tart clone`, `tart run`, `tart ip`, `tart exec`, `tart stop`, `tart delete`.
//!
//! Zero host `--dir` mounts by default, clipboard off by default, base images
//! protected from deletion.

use crate::seatbelt::state_root;
use crate::traits::{GuestTransport, HypervisorBackend, InstanceHandle, SnapshotMeta};
use burnbox_core::types::{BackendCaps, PrereqReport, SandboxSpec, Tier};
use burnbox_core::util::{now_iso8601, write_atomic, Json};
use burnbox_core::Config;
use burnbox_safety::safefs::remove_under;
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

pub fn is_protected_base(name: &str, config: &Config) -> bool {
    let protected = [config.images.linux_base.as_str(), config.images.macos_base.as_str()];
    protected.contains(&name)
        || name.starts_with("ghcr.io/cirruslabs/")
        || name.starts_with("burnbox-base-")
}

fn run_cmd(program: &str, args: &[&str], stdin: Option<&[u8]>) -> Result<String, String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("launch '{program}': {e}"))?;
    if let (Some(data), Some(mut pipe)) = (stdin, child.stdin.take()) {
        pipe.write_all(data)
            .map_err(|e| format!("pipe stdin to '{program}': {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("wait for '{program}': {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(format!(
            "'{program} {}' failed ({}): {}",
            args.join(" "),
            out.status,
            if stderr.is_empty() {
                String::from_utf8_lossy(&out.stdout).trim().to_string()
            } else {
                stderr
            }
        ))
    }
}

fn find_in_path(bin: &str) -> bool {
    let path = std::env::var("PATH").unwrap_or_default();
    path.split(':')
        .any(|dir| Path::new(dir).join(bin).is_file())
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// The remote base image configured for a tier.
fn base_image<'a>(spec: &SandboxSpec, config: &'a Config) -> &'a str {
    match spec.tier {
        Tier::Macos => &config.images.macos_base,
        Tier::Lite | Tier::Linux => &config.images.linux_base,
    }
}

/// The local alias `burnbox init` clones the base image to. Kept in sync with
/// `crates/burnbox-cli/src/main.rs` (`cmd_init`).
pub fn base_alias(tier: Tier) -> &'static str {
    match tier {
        Tier::Macos => "burnbox-base-macos",
        Tier::Lite | Tier::Linux => "burnbox-base-linux",
    }
}

/// Tier-specific `burnbox init` invocation used in hints.
fn init_cmd_for(tier: Tier) -> &'static str {
    match tier {
        Tier::Macos => "burnbox init --tier macos",
        Tier::Lite | Tier::Linux => "burnbox init --tier linux",
    }
}

/// Canonical Tart install command for the user to run themselves.
/// `cirruslabs/cli/tart` no longer exists: `tap_migrations.json` moved `tart`
/// to `openai/tools`, so hints must never print the old tap.
pub const TART_INSTALL_CMD: &str = "brew install openai/tools/tart";

/// Local VM names reported by `tart list -q` (empty when the command fails).
fn local_vms() -> Vec<String> {
    match run_cmd("tart", &["list", "-q"], None) {
        Ok(list) => list
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// Resolves the local VM name to clone from: prefers the configured remote name
/// when present, then the `burnbox init` alias (`burnbox-base-linux` /
/// `burnbox-base-macos`). Returns None when neither exists locally.
fn resolve_local_base(spec: &SandboxSpec, config: &Config, local: &[String]) -> Option<String> {
    let remote = base_image(spec, config);
    if local.iter().any(|v| v == remote) {
        return Some(remote.to_string());
    }
    let alias = base_alias(spec.tier);
    if local.iter().any(|v| v == alias) {
        return Some(alias.to_string());
    }
    None
}

#[derive(Debug, Default)]
pub struct TartBackend;

impl TartBackend {
    pub fn new() -> Self {
        Self
    }

    fn vm_name(&self, id: &str) -> String {
        format!("burnbox-{id}")
    }
}

impl HypervisorBackend for TartBackend {
    fn id(&self) -> &'static str {
        "tart"
    }

    fn caps(&self) -> BackendCaps {
        BackendCaps {
            gpu: true, // virtio-gpu/Venus when the host/base image supports it
            balloon: false,
            snapshots: true, // APFS CoW clones via `tart clone`
            nested_virt: cfg!(target_os = "macos"),
            gui: cfg!(target_os = "macos"),
            clipboard: false,
            auto_localhost: true,
            kernel_isolation: true,
        }
    }

    fn check_prereqs(&self, spec: &SandboxSpec, config: &Config) -> PrereqReport {
        if !cfg!(target_os = "macos") {
            return PrereqReport::fail(
                "tart (macOS Virtualization.framework)",
                "Tart requires macOS. On Linux, use --tier lite --net none (bwrap), or install QEMU/libkrun in Phase 2.",
            );
        }
        if !find_in_path("tart") {
            return PrereqReport::fail(
                "tart CLI",
                format!("install Tart: {TART_INSTALL_CMD} (then: {})", init_cmd_for(spec.tier)),
            );
        }
        let base = base_image(spec, config);
        let alias = base_alias(spec.tier);
        let local = local_vms();
        if resolve_local_base(spec, config, &local).is_some() {
            let mut r = PrereqReport::ready();
            if spec.gpu {
                r.warnings.push(
                    "GPU acceleration requires a Venus-capable Tart/libkrun image; verify with `burnbox doctor`"
                        .into(),
                );
            }
            r
        } else {
            PrereqReport::fail(
                format!("base image '{base}' not installed"),
                format!(
                    "download once with explicit confirmation: {} (clones {base} -> {alias})",
                    init_cmd_for(spec.tier)
                ),
            )
        }
    }

    fn create_instance(&self, spec: &SandboxSpec, config: &Config) -> Result<InstanceHandle, String> {
        let vm = self.vm_name(&spec.id);
        if is_protected_base(&vm, config) {
            return Err("refusing to create instance with protected base-image name".into());
        }
        // Clone from whichever local name `burnbox init` created (remote name or alias).
        let local = local_vms();
        let base = resolve_local_base(spec, config, &local).ok_or_else(|| {
            format!(
                "base image '{}' not installed; run: {} (clones it to {})",
                base_image(spec, config),
                init_cmd_for(spec.tier),
                base_alias(spec.tier)
            )
        })?;
        fs::create_dir_all(&spec.workdir).map_err(|e| e.to_string())?;
        run_cmd("tart", &["clone", &base, &vm], None)?;
        let mut meta = BTreeMap::new();
        meta.insert("base_image".into(), base.to_string());
        meta.insert("workspace".into(), "/workspace".into());
        Ok(InstanceHandle {
            id: spec.id.clone(),
            backend: self.id().into(),
            workdir: spec.workdir.clone(),
            vm_name: Some(vm),
            pid: None,
            guest_ip: None,
            meta,
        })
    }

    fn start(&self, handle: &InstanceHandle, spec: &SandboxSpec) -> Result<GuestTransport, String> {
        let vm = handle.vm_name.as_deref().ok_or("missing Tart VM name")?;
        let mut args = vec!["run"];
        if spec.tier == Tier::Linux {
            args.push("--no-graphics");
        }
        args.push(vm);
        // Launch detached; tart run holds the foreground until the VM stops.
        Command::new("tart")
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("start tart VM '{vm}': {e}"))?;

        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Ok(ip_str) = run_cmd("tart", &["ip", vm], None) {
                let ip_str = ip_str.lines().next().unwrap_or("").trim();
                if let Ok(ip) = ip_str.parse::<IpAddr>() {
                    return Ok(GuestTransport {
                        kind: "tart-vm".into(),
                        endpoint: ip.to_string(),
                    });
                }
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "timed out waiting for Tart VM '{vm}' IP (try `tart ip {vm}`)"
                ));
            }
            thread::sleep(Duration::from_millis(250));
        }
    }

    fn sync_in(&self, handle: &InstanceHandle, tar_bytes: &[u8]) -> Result<(), String> {
        let vm = handle.vm_name.as_deref().ok_or("missing Tart VM name")?;
        let script = "mkdir -p /workspace && tar xf - -C /workspace";
        let out = Command::new("tart")
            .args(["exec", vm, "--", "/bin/sh", "-c", script])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("tart exec '{vm}': {e}"))?;
        let mut child = out;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(tar_bytes)
                .map_err(|e| format!("stream sanitized tar to '{vm}': {e}"))?;
        }
        let result = child
            .wait_with_output()
            .map_err(|e| format!("wait for tar extract in '{vm}': {e}"))?;
        if !result.status.success() {
            return Err(format!(
                "tar extract in '{vm}' failed: {}",
                String::from_utf8_lossy(&result.stderr)
            ));
        }
        Ok(())
    }

    fn exec(
        &self,
        handle: &InstanceHandle,
        cmd: &str,
        env: &[(String, String)],
        cwd: &str,
    ) -> Result<crate::traits::ExecResult, String> {
        use crate::traits::ExecResult;
        let vm = handle.vm_name.as_deref().ok_or("missing Tart VM name")?;
        let mut script = format!("cd {} && ", shell_quote(&format!("/workspace/{cwd}")));
        for (k, v) in env {
            script.push_str(&format!("export {k}={} && ", shell_quote(v)));
        }
        script.push_str(&format!("exec /bin/sh -c {}", shell_quote(cmd)));
        let out = Command::new("tart")
            .args(["exec", vm, "--", "/bin/sh", "-c", &script])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| format!("tart exec '{vm}': {e}"))?;
        Ok(ExecResult {
            exit_code: out.status.code().unwrap_or(1),
            stdout: out.stdout,
            stderr: out.stderr,
        })
    }

    /// Bridges a host `127.0.0.1` connection into guest `127.0.0.1:<port>` via
    /// `tart exec ... nc`, so guest apps binding loopback work without a LAN IP.
    fn bridge_port(
        &self,
        handle: &InstanceHandle,
        guest_port: u16,
        mut host_stream: std::net::TcpStream,
    ) -> Result<(), String> {
        let vm = handle.vm_name.as_deref().ok_or("missing Tart VM name")?;
        let script = format!("nc 127.0.0.1 {guest_port}");
        let mut child = Command::new("tart")
            .args(["exec", vm, "--", "/bin/sh", "-c", &script])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("tart port bridge '{vm}': {e}"))?;
        let mut to_guest = child.stdin.take().ok_or("no guest stdin pipe")?;
        let mut from_guest = child.stdout.take().ok_or("no guest stdout pipe")?;
        let mut host_read = host_stream
            .try_clone()
            .map_err(|e| e.to_string())?;
        let t1 = thread::spawn(move || {
            let mut buf = [0u8; 32 * 1024];
            while let Ok(n) = host_read.read(&mut buf) {
                if n == 0 || to_guest.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            let _ = to_guest.flush();
        });
        let t2 = thread::spawn(move || {
            let mut buf = [0u8; 32 * 1024];
            while let Ok(n) = from_guest.read(&mut buf) {
                if n == 0 || host_stream.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            let _ = host_stream.flush();
        });
        let _ = t1.join();
        let _ = t2.join();
        let _ = child.wait();
        Ok(())
    }

    fn pause_snapshot(&self, handle: &InstanceHandle, path: &Path) -> Result<SnapshotMeta, String> {
        let vm = handle.vm_name.as_deref().ok_or("missing Tart VM name")?;
        run_cmd("tart", &["stop", vm], None).ok();
        let meta = SnapshotMeta {
            id: format!("{}-snap", handle.id),
            path: path.to_path_buf(),
            created_at: now_iso8601(),
            parent: None,
            source_vm: vm.to_string(),
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let mut obj = BTreeMap::new();
        obj.insert("source_vm".into(), Json::Str(vm.to_string()));
        obj.insert("created_at".into(), Json::Str(meta.created_at.clone()));
        write_atomic(path, Json::Obj(obj).to_json_string().as_bytes())?;
        Ok(meta)
    }

    fn restore_snapshot(&self, snap: &SnapshotMeta, new_id: &str) -> Result<InstanceHandle, String> {
        if is_protected_base(&snap.source_vm, &Config::builtin()) {
            return Err("refusing to branch from a protected base image".into());
        }
        let new_vm = format!("burnbox-{new_id}");
        // Tart clones are APFS CoW: instant branch sharing the delta layer.
        run_cmd("tart", &["clone", &snap.source_vm, &new_vm], None)?;
        let workdir = state_root()?.join(new_id);
        fs::create_dir_all(&workdir).map_err(|e| e.to_string())?;
        let mut meta = BTreeMap::new();
        meta.insert("workspace".into(), "/workspace".into());
        meta.insert("parent".into(), snap.id.clone());
        Ok(InstanceHandle {
            id: new_id.to_string(),
            backend: self.id().into(),
            workdir,
            vm_name: Some(new_vm),
            pid: None,
            guest_ip: None,
            meta,
        })
    }

    fn stop(&self, handle: &InstanceHandle) -> Result<(), String> {
        if let Some(vm) = &handle.vm_name {
            let _ = run_cmd("tart", &["stop", vm], None);
        }
        Ok(())
    }

    fn destroy(&self, handle: &InstanceHandle) -> Result<(), String> {
        if let Some(vm) = &handle.vm_name {
            if is_protected_base(vm, &Config::builtin()) {
                return Err(format!("refusing to delete protected base image '{vm}'"));
            }
            let _ = run_cmd("tart", &["stop", vm], None);
            run_cmd("tart", &["delete", vm], None)?;
        }
        let root = state_root()?;
        if handle.workdir.starts_with(&root) && handle.workdir != root {
            remove_under(&root, &handle.workdir)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use burnbox_core::types::{NetMode, Profile};

    fn spec(tier: Tier) -> SandboxSpec {
        SandboxSpec {
            id: "bb-test".into(),
            target: ".".into(),
            tier,
            profile: Profile::Web,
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
            workdir: std::env::temp_dir().join("bb-tart-test"),
            egress_log: std::env::temp_dir().join("bb-tart-test-egress.log"),
            proxy_addr: None,
        }
    }

    #[test]
    fn base_alias_matches_init_output_and_is_protected() {
        let cfg = Config::builtin();
        for tier in [Tier::Linux, Tier::Macos] {
            let alias = base_alias(tier);
            assert!(
                is_protected_base(alias, &cfg),
                "init alias '{alias}' must be protected from burn/destroy"
            );
            assert!(
                init_cmd_for(tier).contains(tier.as_str()),
                "init hint for tier {tier} must name that tier"
            );
        }
        assert_eq!(base_alias(Tier::Linux), "burnbox-base-linux");
        assert_eq!(base_alias(Tier::Macos), "burnbox-base-macos");
    }

    #[test]
    fn install_hint_names_the_live_tap_not_the_migrated_one() {
        assert_eq!(TART_INSTALL_CMD, "brew install openai/tools/tart");
        assert!(!TART_INSTALL_CMD.contains("cirruslabs/cli"));
    }

    #[test]
    fn resolve_local_base_accepts_remote_or_init_alias() {
        let cfg = Config::builtin();
        let linux = spec(Tier::Linux);
        // Nothing installed: None, so prereqs fail closed.
        assert_eq!(resolve_local_base(&linux, &cfg, &[]), None);
        // `burnbox init --tier linux` clones to the alias: must resolve.
        assert_eq!(
            resolve_local_base(&linux, &cfg, &["burnbox-base-linux".to_string()]),
            Some("burnbox-base-linux".to_string())
        );
        // A user who cloned the remote name directly must also work.
        assert_eq!(
            resolve_local_base(&linux, &cfg, std::slice::from_ref(&cfg.images.linux_base)),
            Some(cfg.images.linux_base.clone())
        );
        // Remote name wins when both exist.
        assert_eq!(
            resolve_local_base(
                &linux,
                &cfg,
                &[cfg.images.linux_base.clone(), "burnbox-base-linux".to_string()]
            ),
            Some(cfg.images.linux_base.clone())
        );
        // macOS tier resolves its own alias, not the Linux one.
        let macos = spec(Tier::Macos);
        assert_eq!(resolve_local_base(&macos, &cfg, &[]), None);
        assert_eq!(
            resolve_local_base(
                &macos,
                &cfg,
                &["burnbox-base-linux".to_string(), "burnbox-base-macos".to_string()]
            ),
            Some("burnbox-base-macos".to_string())
        );
        assert_eq!(
            resolve_local_base(&macos, &cfg, &["burnbox-base-linux".to_string()]),
            None
        );
    }
}
