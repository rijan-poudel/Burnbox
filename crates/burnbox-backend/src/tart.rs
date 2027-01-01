//! Tier 2/3 Tart CLI driver: real microVM/desktop VM isolation via
//! `tart clone`, `tart run`, `tart ip`, `tart exec`, `tart stop`, `tart delete`.
//!
//! Zero host `--dir` mounts by default, clipboard off by default, base images
//! protected from deletion.

use crate::seatbelt::state_root;
use crate::traits::{GuestTransport, HypervisorBackend, InstanceHandle, SnapshotMeta};
use burnbox_core::procstream::ExecStream;
use burnbox_core::types::{BackendCaps, PrereqReport, SandboxSpec, Tier};
use burnbox_core::util::{now_iso8601, write_atomic, Json};
use burnbox_core::Config;
use burnbox_safety::safefs::remove_under;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// How long a bridged connection may sit with the host side closed and the
/// guest side silent before the exec stream is torn down. Long enough for a
/// slow response to finish, short enough that closed browser tabs do not pile
/// up `tart exec` children on a keep-alive dev server.
const BRIDGE_DRAIN_GRACE: Duration = Duration::from_secs(10);

pub fn is_protected_base(name: &str, config: &Config) -> bool {
    let protected = [config.images.linux_base.as_str(), config.images.macos_base.as_str()];
    protected.contains(&name)
        || name.starts_with("ghcr.io/cirruslabs/")
        || name.starts_with("burnbox-base-")
}

/// Stops and deletes exactly one Tart VM, without ever deleting a base image.
/// Missing VMs are idempotent; other failures are returned so the caller can
/// retain its manifest and retry later.
pub fn stop_and_delete_vm(vm: &str, config: &Config) -> Result<(), String> {
    if is_protected_base(vm, config) {
        return Err(format!("refusing to delete protected base image '{vm}'"));
    }
    if !find_in_path("tart") {
        return Err(format!("tart not on PATH: cannot stop/delete '{vm}' yet"));
    }
    // Stop is best-effort: a VM that is already stopped still needs delete.
    let _ = run_cmd("tart", &["stop", vm], None);
    match run_cmd("tart", &["delete", vm], None) {
        Ok(_) => Ok(()),
        Err(e) => {
            let lower = e.to_ascii_lowercase();
            if lower.contains("not found")
                || lower.contains("does not exist")
                || lower.contains("no such")
            {
                Ok(())
            } else {
                Err(e)
            }
        }
    }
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

/// Builds the argv for `tart exec <vm> ...`.
///
/// Tart declares its command argument as
/// `@Argument(parsing: .captureForPassthrough)`, and swift-argument-parser
/// captures a `--` terminator into that array (so `tart exec vm -- /bin/sh`
/// makes `command[0] == "--"`). The guest agent then tries to exec `--`,
/// `cmd.Start()` fails, and it reports exit code 125 with **no stderr**.
/// Therefore the separator must be omitted entirely.
///
/// Tart only forwards stdin to the guest when `-i` is passed
/// (`Exec.swift`: `if interactive { ... standardInput ... }`); without it the
/// guest agent ignores `StandardInput` and never creates a stdin pipe.
fn tart_exec_args(vm: &str, argv: &[&str], interactive: bool) -> Vec<String> {
    let mut args: Vec<String> = vec!["exec".into()];
    if interactive {
        args.push("-i".into());
    }
    args.push(vm.to_string());
    args.extend(argv.iter().map(|a| a.to_string()));
    args
}

/// `tart exec` argv running `script` under `/bin/sh -c`.
fn tart_exec_sh(vm: &str, script: &str, interactive: bool) -> Vec<String> {
    tart_exec_args(vm, &["/bin/sh", "-c", script], interactive)
}

/// Shell script (run by `tart exec -i`) that relays one host connection to
/// `127.0.0.1:<port>` inside the guest.
///
/// Two independent pumps share the one socket: the writer (`cat >&3`) forwards
/// host stdin to the guest connection and the reader (`cat <&3`) forwards guest
/// bytes back to stdout. The writer is started in the background with stdin
/// explicitly attached to fd 0 (`<&0` — bash redirects a background job's
/// stdin to /dev/null otherwise) and the reader runs in the foreground.
///
/// The reader is never killed early. The previous script ran the reader in the
/// background and ended with `kill $r` as soon as the writer saw EOF on host
/// stdin. `tart exec` signals stdin EOF with an empty chunk and the guest
/// agent then closes the command's stdin, so whenever the host's write side
/// finished before the response arrived (a browser that sends `GET /` and waits
/// is exactly that), the reader was killed and fd 3 closed while the guest
/// server was still writing the response — every request ended in the guest's
/// `BrokenPipeError` and the browser got an empty reply. Letting the reader own
/// the exit means the guest connection stays open until the server closes it.
///
/// `nc` is not guaranteed on minimal cloud images, and `/bin/sh` is dash on
/// Ubuntu (which has no `/dev/tcp`), so prefer bash's `/dev/tcp` and fall back.
fn guest_bridge_script(guest_port: u16) -> String {
    let bash_script = format!(
        "exec 3<>/dev/tcp/127.0.0.1/{guest_port} || exit 1; \
         cat >&3 <&0 & r=$!; cat <&3; kill $r 2>/dev/null; exit 0"
    );
    format!(
        "if [ -x /bin/bash ]; then exec /bin/bash -c '{bash_script}'; fi; exec nc 127.0.0.1 {guest_port}"
    )
}

/// Shell snippet that picks the guest workspace root and exports it as `$WS`.
///
/// The Tart Guest Agent runs as the image's unprivileged user (`admin`), which
/// cannot write to `/`. On Linux guests `/workspace` is created with passwordless
/// `sudo -n` (Cirrus images ship `admin ALL=(ALL) NOPASSWD:ALL`). On macOS guests
/// `/` is read-only (SIP), so the root falls back to `$HOME/workspace`.
/// The choice is recorded in `$HOME/.burnbox-workspace-root` so every later
/// `tart exec` resolves the same directory.
fn guest_ws_resolve() -> &'static str {
    r#"WS=/workspace
[ -w "$WS" ] || mkdir -p "$WS" 2>/dev/null || sudo -n mkdir -p "$WS" 2>/dev/null || true
[ -w "$WS" ] || sudo -n chown "$(id -u):$(id -g)" "$WS" 2>/dev/null || true
if [ ! -w "$WS" ]; then WS="$HOME/workspace"; mkdir -p "$WS" || exit 1; fi
printf '%s\n' "$WS" > "$HOME/.burnbox-workspace-root" 2>/dev/null || true"#
}

/// Shell prefix that loads the workspace root chosen by `guest_ws_resolve`
/// on the first successful `sync_in` (defaulting to `/workspace`).
fn guest_ws_load() -> &'static str {
    r#"WS=$(cat "$HOME/.burnbox-workspace-root" 2>/dev/null)
if [ -z "$WS" ] || [ ! -d "$WS" ]; then WS=/workspace; fi"#
}

/// Normalizes a `cwd` argument from the caller into an absolute guest path.
/// Callers pass `/workspace` (the guest workspace root); a relative path is
/// resolved under `/workspace`.
fn guest_cwd(cwd: &str) -> String {
    let cwd = cwd.trim();
    if cwd.is_empty() || cwd == "." {
        return "/workspace".to_string();
    }
    if cwd == "/" {
        return "/".to_string();
    }
    if let Some(rest) = cwd.strip_prefix('/') {
        return format!("/{rest}");
    }
    format!("/workspace/{cwd}")
}

/// Turns a failed `tart exec` exit status into a human-readable suffix.
///
/// `tart exec` exits with the *guest command's* exit code and prints nothing on
/// stdout/stderr when the guest agent could not start the process: the agent
/// reports exit code 125 with no message (`sendStartFailure`). Mentioning that
/// explicitly avoids the baffling `failed: ` with empty text.
fn describe_tart_exec_failure(status: &std::process::ExitStatus, stdout: &[u8], stderr: &[u8]) -> String {
    let err = String::from_utf8_lossy(stderr).trim().to_string();
    let out = String::from_utf8_lossy(stdout).trim().to_string();
    let code = status.code().unwrap_or(-1);
    if !err.is_empty() {
        return format!(": {err}");
    }
    if code == 125 {
        return ": exit code 125 from the Tart Guest Agent — the guest could not start the command \
                (is the Tart Guest Agent running in this image? a vanilla image has no agent)"
            .to_string();
    }
    if !out.is_empty() {
        return format!(": exit code {code} (stderr empty; stdout: {out})");
    }
    format!(": exit code {code} (no output)")
}

/// Waits until the Tart Guest Agent answers inside `vm`.
///
/// The DHCP lease (`tart ip`) can appear before the agent has finished booting,
/// which would make the first `sync_in` hang or fail. `tart ip --resolver agent
/// --wait N` polls the agent with its own internal deadline, so it is the safe
/// readiness probe before any `tart exec` (a bare `tart exec` probe could block
/// indefinitely when the agent is absent).
fn wait_for_guest_agent(vm: &str, timeout: Duration) -> Result<(), String> {
    let secs = timeout.as_secs().clamp(1, u16::MAX as u64).to_string();
    match run_cmd(
        "tart",
        &["ip", vm, "--resolver", "agent", "--wait", &secs],
        None,
    ) {
        Ok(_) => Ok(()),
        Err(e) => Err(format!(
            "Tart Guest Agent in '{vm}' did not answer within {}s ({e}). \
             `tart exec` requires the guest agent — non-vanilla `ghcr.io/cirruslabs/*` images ship it",
            timeout.as_secs()
        )),
    }
}

/// vmnet shared mode hands out a /24 per VM network whose gateway is the first
/// host address (e.g. guest `192.168.64.7` -> gateway `192.168.64.1`).
fn gateway_from_guest_ip(ip: IpAddr) -> Option<IpAddr> {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            Some(IpAddr::V4(std::net::Ipv4Addr::new(o[0], o[1], o[2], 1)))
        }
        IpAddr::V6(_) => None,
    }
}

/// Reads the last `n` non-empty lines of a log file (best-effort).
fn read_log_tail(path: &Path, n: usize) -> String {
    let Ok(text) = fs::read_to_string(path) else {
        return String::new();
    };
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    let start = lines.len().saturating_sub(n);
    lines[start..].join(" | ")
}

/// Softnet needs root (SUID bit or passwordless sudo). When `tart run` reports
/// that, tell the user exactly how to fix it instead of leaving a bare error.
fn softnet_privilege_hint(log_tail: &str) -> String {
    let lower = log_tail.to_ascii_lowercase();
    if lower.contains("root privileges") || lower.contains("passwordless sudo") {
        " — Softnet needs root: set its SUID bit (`sudo chown root:wheel $(which softnet) && sudo chmod u+s $(which softnet)`) or configure passwordless sudo".to_string()
    } else {
        String::new()
    }
}

/// The remote base image configured for a tier.
fn base_image<'a>(spec: &SandboxSpec, config: &'a Config) -> &'a str {
    match spec.tier {
        Tier::Macos => &config.images.macos_base,
        Tier::Lite | Tier::Linux => &config.images.linux_base,
    }
}

/// The remote base image configured for `tier`.
pub fn base_image_for(tier: Tier, config: &Config) -> &str {
    match tier {
        Tier::Macos => &config.images.macos_base,
        Tier::Lite | Tier::Linux => &config.images.linux_base,
    }
}

/// True when a local base image for `tier` already exists (the configured
/// remote name or the `burnbox init` alias).
pub fn base_installed(tier: Tier, config: &Config) -> bool {
    let local = local_vms();
    let remote = base_image_for(tier, config);
    local
        .iter()
        .any(|v| v == remote || v == base_alias(tier))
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

/// Exact command that installs Softnet, the Tart packet filter used to block
/// every non-global IPv4 destination (LAN, loopback-to-host, metadata, CGNAT).
/// Softnet requires macOS 26 (Tahoe).
pub const SOFTNET_INSTALL_CMD: &str = "brew install openai/tools/softnet";

/// Full path of a binary on `PATH`, if present.
pub fn which_path(bin: &str) -> Option<std::path::PathBuf> {
    std::env::var("PATH").ok().and_then(|path| {
        path.split(':')
            .map(|dir| Path::new(dir).join(bin))
            .find(|p| p.is_file())
    })
}

/// The privilege setup Softnet needs (its README: a SUID bit on the binary
/// **or** passwordless sudo — it creates a vmnet interface and tweaks DHCP).
///
/// Burnbox never mutates permissions; this only reports what is missing so the
/// audit/doctor can print the exact fix instead of failing mid-boot.
#[cfg(unix)]
fn softnet_privilege_state() -> SoftnetPriv {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let Some(path) = which_path("softnet") else {
        return SoftnetPriv::NotInstalled;
    };
    let (setuid_root, sudo_ok) = match fs::metadata(&path) {
        Ok(meta) => {
            // Setuid root: the set-uid bit is 0o4000 and the owner is root (0).
            let suid = meta.permissions().mode() & 0o4000 != 0 && meta.uid() == 0;
            (suid, !suid && sudo_is_passwordless())
        }
        Err(_) => (false, sudo_is_passwordless()),
    };
    classify_softnet_priv(path, setuid_root, sudo_ok)
}

/// Pure classification so the privilege rules can be unit-tested without
/// touching the host (`setuid_root` = binary is setuid-root, `sudo_ok` =
/// passwordless sudo works).
fn classify_softnet_priv(
    path: std::path::PathBuf,
    setuid_root: bool,
    sudo_ok: bool,
) -> SoftnetPriv {
    if setuid_root {
        SoftnetPriv::Setuid
    } else if sudo_ok {
        SoftnetPriv::PasswordlessSudo
    } else {
        SoftnetPriv::NeedsRoot { path }
    }
}

#[cfg(not(unix))]
fn softnet_privilege_state() -> SoftnetPriv {
    match which_path("softnet") {
        Some(path) => SoftnetPriv::Setuid,
        None => SoftnetPriv::NotInstalled,
    }
}

#[cfg(unix)]
fn sudo_is_passwordless() -> bool {
    let status = Command::new("sudo")
        .args(["-n", "true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    matches!(status, Ok(s) if s.success())
}

/// One-line Softnet readiness for `burnbox doctor`:
/// `None` when it is installed and can get root, else `(status, fix)`.
pub fn softnet_doctor_status() -> Option<(String, Option<String>)> {
    match softnet_privilege_state() {
        SoftnetPriv::Setuid => None,
        SoftnetPriv::PasswordlessSudo => None,
        SoftnetPriv::NotInstalled => Some((
            "not found".to_string(),
            Some(format!(
                "run `burnbox setup --yes` (installs it, macOS 26+: {SOFTNET_INSTALL_CMD})"
            )),
        )),
        SoftnetPriv::NeedsRoot { path } => Some((
            format!("found, but cannot get root ({})", path.display()),
            Some(format!(
                "run `burnbox setup --yes` (or: {}, or configure passwordless sudo)",
                softnet_fix_cmd(&path)
            )),
        )),
    }
}

/// Softnet is installed *and* can get the root it needs to filter the VM NIC.
fn softnet_ready() -> bool {
    matches!(
        softnet_privilege_state(),
        SoftnetPriv::Setuid | SoftnetPriv::PasswordlessSudo
    )
}

/// Whether Softnet can actually be started by the current user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SoftnetPriv {
    /// Not on `PATH`.
    NotInstalled,
    /// Installed with the SUID bit owned by root.
    Setuid,
    /// Installed and `sudo -n true` succeeds (passwordless sudo available).
    PasswordlessSudo,
    /// Installed but cannot get root: needs the SUID bit or passwordless sudo.
    NeedsRoot { path: std::path::PathBuf },
}

/// Public snapshot of Softnet's install + privilege state (for `burnbox setup`
/// and `burnbox doctor`).
pub fn softnet_status() -> SoftnetPriv {
    softnet_privilege_state()
}

/// Exact one-liner that gives Softnet the root it needs (run by the user, or by
/// the explicit `burnbox setup` command): the SUID bit on the installed binary.
pub fn softnet_fix_cmd(path: &Path) -> String {
    format!(
        "sudo chown root:wheel {} && sudo chmod u+s {}",
        shell_quote(&path.display().to_string()),
        shell_quote(&path.display().to_string())
    )
}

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
pub struct TartBackend {
    /// Children spawned by `spawn` (long-running guest commands). They are
    /// reaped here on `stop`/`destroy`.
    spawned: Arc<Mutex<HashMap<String, u32>>>,
}

impl TartBackend {
    pub fn new() -> Self {
        Self::default()
    }

    fn vm_name(&self, id: &str) -> String {
        format!("burnbox-{id}")
    }

    /// Kills any long-running `tart exec` child started for `handle.id`.
    fn kill_spawned(&self, id: &str) {
        if let Some(pid) = self.spawned.lock().unwrap().remove(id) {
            let _ = Command::new("kill")
                .args(["-TERM", &pid.to_string()])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }

}

/// Builds the `tart run` argv for a sandbox.
///
/// `spec.net_mode` decides the network device:
/// * `None`     → `--net-softnet --net-softnet-block=0.0.0.0/0` (default-deny)
/// * otherwise  → `--net-softnet` (Softnet's default: only globally routable
///   IPv4 + the bridge gateway; LAN, loopback-to-host, link-local/metadata and
///   CGNAT are dropped)
///
/// Softnet is mandatory: without it the VM gets Tart's shared NAT with no
/// filter, which would let sandboxed code reach the LAN and `169.254.169.254`.
fn tart_run_args(vm: &str, spec: &SandboxSpec) -> Vec<String> {
    let mut args: Vec<String> = vec!["run".into()];
    if spec.tier == Tier::Linux {
        args.push("--no-graphics".into());
    }
    args.push("--net-softnet".into());
    if spec.net_mode == burnbox_core::types::NetMode::None {
        args.push("--net-softnet-block=0.0.0.0/0".into());
    }
    args.push(vm.to_string());
    args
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
            // Softnet (the Tart packet filter) is what makes the CIDR/offline
            // claims true; without it the VM NIC is unfiltered NAT. It also has
            // to be able to get root (SUID or passwordless sudo) or it cannot
            // create its vmnet interface at all.
            egress_filter: cfg!(target_os = "macos") && softnet_ready(),
            offline_filter: cfg!(target_os = "macos") && softnet_ready(),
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
                format!(
                    "run `burnbox setup --yes` (or install Tart: {TART_INSTALL_CMD}, then: {})",
                    init_cmd_for(spec.tier)
                ),
            );
        }
        let base = base_image(spec, config);
        let alias = base_alias(spec.tier);
        let local = local_vms();
        if resolve_local_base(spec, config, &local).is_none() {
            return PrereqReport::fail(
                format!("base image '{base}' not installed"),
                format!(
                    "run `burnbox setup --yes` (or download once: {}, clones {base} -> {alias})",
                    init_cmd_for(spec.tier)
                ),
            );
        }
        match softnet_privilege_state() {
            SoftnetPriv::NotInstalled => {
                return PrereqReport::fail(
                    "softnet (Tart packet filter for LAN/metadata blocking)",
                    format!(
                        "run `burnbox setup --yes` (installs Softnet, requires macOS 26+: {SOFTNET_INSTALL_CMD}) — or use `--tier lite` for Seatbelt-isolated runs"
                    ),
                );
            }
            SoftnetPriv::NeedsRoot { path } => {
                return PrereqReport::fail(
                    "softnet (Tart packet filter for LAN/metadata blocking)",
                    format!(
                        "Softnet needs root to create its vmnet interface: run `burnbox setup --yes`, or give it the SUID bit with `{}` (or configure passwordless sudo) — or use `--tier lite` for Seatbelt-isolated runs",
                        softnet_fix_cmd(&path)
                    ),
                );
            }
            SoftnetPriv::Setuid | SoftnetPriv::PasswordlessSudo => {}
        }
        let mut r = PrereqReport::ready();
        if spec.gpu {
            r.warnings.push(
                "GPU acceleration requires a Venus-capable Tart/libkrun image; verify with `burnbox doctor`"
                    .into(),
            );
        }
        r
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
        // A CLAIMED warm VM (burnbox warm) is already running under its own
        // `tart run`, spawned by the pool builder. Spawning a second `tart run`
        // on a running VM fails, so attach to the live one instead: wait for
        // its IP and guest agent exactly like the cold path waits after boot.
        if handle.meta.contains_key("warm_pool_id") {
            let deadline = Instant::now() + Duration::from_secs(30);
            // The pool builder already recorded the VM's IP; ask `tart ip` only
            // when the handle does not carry one (re-checking is one cheap call
            // but the recorded address is the one the readiness probe used).
            let mut ip: Option<IpAddr> = handle.guest_ip;
            while ip.is_none() && Instant::now() < deadline {
                if let Ok(out) = run_cmd("tart", &["ip", vm], None) {
                    if let Ok(parsed) = out.lines().next().unwrap_or("").trim().parse::<IpAddr>() {
                        ip = Some(parsed);
                        break;
                    }
                }
                thread::sleep(Duration::from_millis(250));
            }
            let ip = ip.ok_or_else(|| {
                format!(
                    "claimed warm VM '{vm}' is not answering (no IP). It may have stopped; \
                     rebuild the pool with `burnbox warm --stop && burnbox warm`"
                )
            })?;
            wait_for_guest_agent(vm, Duration::from_secs(30))?;
            return Ok(GuestTransport {
                kind: "tart-vm".into(),
                endpoint: ip.to_string(),
            });
        }
        match softnet_privilege_state() {
            SoftnetPriv::NotInstalled => {
                return Err(format!(
                    "Softnet is required to isolate Tart VM networking (LAN/metadata blocking); run `burnbox setup --yes` or install it: {SOFTNET_INSTALL_CMD} (requires macOS 26+)"
                ));
            }
            SoftnetPriv::NeedsRoot { path } => {
                return Err(format!(
                    "Softnet needs root to create its vmnet interface; run: {}",
                    softnet_fix_cmd(&path)
                ));
            }
            SoftnetPriv::Setuid | SoftnetPriv::PasswordlessSudo => {}
        }
        let args = tart_run_args(vm, spec);
        // `tart run` holds the foreground until the VM stops. Its output goes to
        // a log in the run workdir instead of /dev/null so a Softnet privilege
        // failure (or any other early exit) is reported verbatim, not as a
        // mysterious timeout.
        let log_path = handle.workdir.join("tart-run.log");
        let log = fs::File::create(&log_path)
            .map_err(|e| format!("create {}: {e}", log_path.display()))?;
        let log_err = log.try_clone().map_err(|e| e.to_string())?;
        let mut child = Command::new("tart")
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(log_err))
            .spawn()
            .map_err(|e| format!("start tart VM '{vm}': {e}"))?;

        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            // A dead `tart run` can never produce an IP: surface why.
            if let Ok(Some(status)) = child.try_wait() {
                let tail = read_log_tail(&log_path, 20);
                return Err(format!(
                    "`tart run {vm}` exited before the VM got an IP ({status}): {}{}",
                    if tail.is_empty() { "(no output)" } else { &tail },
                    softnet_privilege_hint(&tail)
                ));
            }
            if let Ok(ip_str) = run_cmd("tart", &["ip", vm], None) {
                let ip_str = ip_str.lines().next().unwrap_or("").trim();
                if let Ok(ip) = ip_str.parse::<IpAddr>() {
                    // The DHCP lease can appear before the guest agent is ready;
                    // wait for the agent so `sync_in` does not race it.
                    wait_for_guest_agent(vm, Duration::from_secs(60))?;
                    return Ok(GuestTransport {
                        kind: "tart-vm".into(),
                        endpoint: ip.to_string(),
                    });
                }
            }
            if Instant::now() >= deadline {
                let tail = read_log_tail(&log_path, 20);
                return Err(format!(
                    "timed out waiting for Tart VM '{vm}' IP (try `tart ip {vm}`){}",
                    if tail.is_empty() {
                        String::new()
                    } else {
                        format!("; `tart run` log: {tail}")
                    }
                ));
            }
            thread::sleep(Duration::from_millis(250));
        }
    }

    fn sync_in(&self, handle: &InstanceHandle, tar_bytes: &[u8]) -> Result<(), String> {
        let vm = handle.vm_name.as_deref().ok_or("missing Tart VM name")?;
        let script = format!("{}; tar xf - -C \"$WS\"", guest_ws_resolve());
        let args = tart_exec_sh(vm, &script, true);
        let mut child = Command::new("tart")
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("tart exec '{vm}': {e}"))?;
        // Feed the tar stream from a thread so we keep draining the child's
        // stdout/stderr concurrently: writing and waiting on the same thread
        // could deadlock if the guest emits enough output to fill a pipe.
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| format!("no stdin pipe for tart exec '{vm}'"))?;
        let payload = tar_bytes.to_vec();
        let writer = thread::spawn(move || {
            // `stdin` drops at the end of this closure, closing the pipe: that
            // is the EOF `tar xf -` waits for.
            stdin.write_all(&payload).and_then(|_| stdin.flush())
        });
        let result = child
            .wait_with_output()
            .map_err(|e| format!("wait for tar extract in '{vm}': {e}"))?;
        let write_res = writer
            .join()
            .map_err(|_| format!("tar stdin writer for '{vm}' panicked"))?;
        if !result.status.success() {
            return Err(format!(
                "tar extract in '{vm}' failed{}",
                describe_tart_exec_failure(&result.status, &result.stdout, &result.stderr)
            ));
        }
        if let Err(e) = write_res {
            return Err(format!("stream sanitized tar to '{vm}': {e}"));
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
        let dir = guest_cwd(cwd);
        let mut script = String::from(guest_ws_load());
        script.push_str("; ");
        if dir == "/workspace" {
            script.push_str("cd \"$WS\" && ");
        } else if let Some(rest) = dir.strip_prefix("/workspace/") {
            script.push_str(&format!("cd \"$WS\" && cd {} && ", shell_quote(rest)));
        } else {
            script.push_str(&format!("cd {} && ", shell_quote(&dir)));
        }
        for (k, v) in env {
            script.push_str(&format!("export {k}={} && ", shell_quote(v)));
        }
        script.push_str(&format!("exec /bin/sh -c {}", shell_quote(cmd)));
        let args = tart_exec_sh(vm, &script, false);
        let out = Command::new("tart")
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| format!("tart exec '{vm}': {e}"))?;
        let mut stderr = out.stderr;
        let exit_code = out.status.code().unwrap_or(1);
        // A silent exit 125 from `tart exec` means the guest agent could not
        // start the command (see `describe_tart_exec_failure`); say so instead
        // of handing the user an empty error.
        if exit_code == 125 && stderr.trim_ascii().is_empty() {
            stderr.extend_from_slice(
                b"burnbox: tart guest agent could not start the command (exit 125, no output captured)\n",
            );
        }
        Ok(ExecResult {
            exit_code,
            stdout: out.stdout,
            stderr,
        })
    }

    /// Launches a long-running guest command whose stdout/stderr stream
    /// straight to this terminal. `-i` is NOT needed (Tart forwards the child's
    /// stdout/stderr regardless of interactive mode); stdin stays closed.
    fn spawn(
        &self,
        handle: &InstanceHandle,
        cmd: &str,
        env: &[(String, String)],
        cwd: &str,
    ) -> Result<(), String> {
        let vm = handle.vm_name.as_deref().ok_or("missing Tart VM name")?;
        let dir = guest_cwd(cwd);
        let mut script = String::from(guest_ws_load());
        script.push_str("; ");
        if dir == "/workspace" {
            script.push_str("cd \"$WS\" && ");
        } else if let Some(rest) = dir.strip_prefix("/workspace/") {
            script.push_str(&format!("cd \"$WS\" && cd {} && ", shell_quote(rest)));
        } else {
            script.push_str(&format!("cd {} && ", shell_quote(&dir)));
        }
        for (k, v) in env {
            script.push_str(&format!("export {k}={} && ", shell_quote(v)));
        }
        script.push_str(&format!("exec /bin/sh -c {}", shell_quote(cmd)));
        let args = tart_exec_sh(vm, &script, false);
        let child = Command::new("tart")
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("tart exec '{vm}': {e}"))?;
        self.spawned
            .lock()
            .unwrap()
            .insert(handle.id.clone(), child.id());
        let id = handle.id.clone();
        let spawned = Arc::clone(&self.spawned);
        // Reap the child when it exits (or when the VM stops).
        thread::spawn(move || {
            let mut child = child;
            let _ = child.wait();
            spawned.lock().unwrap().remove(&id);
        });
        Ok(())
    }

    /// Starts a **persistent** `tart exec` that prints a framed
    /// `/proc/net/tcp{,6}` snapshot every 250 ms. The caller feeds its lines to
    /// `portwatch::StreamParser` — one long-lived stream instead of a fresh
    /// `tart exec` per poll.
    ///
    /// The guest script is a `while :; do ...; done` loop: nothing on the guest
    /// needs cleanup, and killing the host-side child (dropping the stream)
    /// ends it. Exit 125 from the agent (the CLI banner's `tart exec` can't
    /// start the script) surfaces as an `Err` from the first read — the
    /// watcher then gives up and the caller falls back to polling.
    fn exec_stream(&self, handle: &InstanceHandle, cmd: &str) -> Result<ExecStream, String> {
        let vm = handle.vm_name.as_deref().ok_or("missing Tart VM name")?;
        let args = tart_exec_sh(vm, cmd, false);
        let arg_refs: Vec<String> = args;
        ExecStream::spawn("tart", &arg_refs, false)
            .map_err(|e| format!("tart exec '{vm}' (stream): {e}"))
    }

    /// Reads the guest's own `/proc/net/tcp{,6}` so listening ports inside the
    /// VM show up in `PortMap` without any guest-side agent.
    fn listening_ports(&self, handle: &InstanceHandle) -> Result<Vec<u16>, String> {
        let vm = handle.vm_name.as_deref().ok_or("missing Tart VM name")?;
        let script = "cat /proc/net/tcp /proc/net/tcp6 2>/dev/null";
        let args = tart_exec_sh(vm, script, false);
        let out = Command::new("tart")
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .map_err(|e| format!("tart exec '{vm}': {e}"))?;
        if !out.status.success() {
            return Ok(Vec::new());
        }
        let text = String::from_utf8_lossy(&out.stdout);
        Ok(burnbox_net::portwatch::parse_proc_net_tcp(
            &text,
            burnbox_net::DEFAULT_IGNORE_PORTS,
        ))
    }

    /// The VM's default gateway = the host side of the vmnet bridge, where the
    /// capability egress proxy listens so the guest can dial it.
    fn gateway_addr(&self, handle: &InstanceHandle) -> Option<IpAddr> {
        let vm = handle.vm_name.as_deref()?;
        let script = "ip -4 route show default 2>/dev/null | awk '{print $3; exit}'";
        if let Ok(out) = run_cmd("tart", &["exec", vm, "/bin/sh", "-c", script], None) {
            if let Ok(ip) = out.trim().parse::<IpAddr>() {
                return Some(ip);
            }
        }
        // Fallback: vmnet shared mode is a /24 whose gateway is the first host.
        let ip_str = run_cmd("tart", &["ip", vm], None).ok()?;
        let ip: IpAddr = ip_str.lines().next()?.trim().parse().ok()?;
        gateway_from_guest_ip(ip)
    }

    /// Bridges a host `127.0.0.1` connection into guest `127.0.0.1:<port>` via
    /// `tart exec`, so guest apps binding loopback work without a LAN IP.
    fn bridge_port(
        &self,
        handle: &InstanceHandle,
        guest_port: u16,
        mut host_stream: std::net::TcpStream,
    ) -> Result<(), String> {
        let vm = handle.vm_name.as_deref().ok_or("missing Tart VM name")?;
        // The socket must be blocking: the listener in `PortMap` is non-blocking
        // for its accept loop, and macOS/BSD `accept()` inherits O_NONBLOCK onto
        // the accepted socket (Linux clears it). A non-blocking stream makes the
        // pumps below exit on the first `WouldBlock` and cuts the response off.
        host_stream
            .set_nonblocking(false)
            .map_err(|e| format!("bridge socket: {e}"))?;
        // `-i` is required so stdin (the host side of the bridge) reaches the guest.
        let script = guest_bridge_script(guest_port);
        let args = tart_exec_sh(vm, &script, true);
        let mut child = Command::new("tart")
            .args(&args)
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
        let host_ctl = host_stream.try_clone().map_err(|e| e.to_string())?;
        let (tx, rx) = mpsc::channel::<u8>();
        let relayed = Arc::new(AtomicU64::new(0));
        let tx1 = tx.clone();
        let t1 = thread::spawn(move || {
            // host -> guest. On EOF, close the guest's stdin; the guest writer
            // exits, which lets the shell/reader finish the response cleanly.
            let mut buf = [0u8; 32 * 1024];
            loop {
                match host_read.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if to_guest.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            let _ = to_guest.flush();
            let _ = tx1.send(1);
        });
        let tx2 = tx.clone();
        let relayed_t2 = Arc::clone(&relayed);
        let t2 = thread::spawn(move || {
            // guest -> host. When the guest closes, half-close the browser side
            // so it sees a clean end of response instead of a reset.
            let mut buf = [0u8; 32 * 1024];
            loop {
                match from_guest.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if host_stream.write_all(&buf[..n]).is_err() {
                            break;
                        }
                        relayed_t2.fetch_add(n as u64, Ordering::Relaxed);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            let _ = host_stream.flush();
            let _ = host_stream.shutdown(std::net::Shutdown::Write);
            let _ = tx2.send(2);
        });
        drop(tx);

        // Reap both pumps, but never hang on a guest that keeps a keep-alive
        // connection open after the browser closed its tab: the guest reader
        // only exits when the app closes the socket, so bound the wait.
        let mut t1_done = false;
        let mut t2_done = false;
        let mut idle_since: Option<(Instant, u64)> = None;
        let mut t2_done_at: Option<Instant> = None;
        while !(t1_done && t2_done) {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(1) => t1_done = true,
                Ok(2) => {
                    t2_done = true;
                    t2_done_at = Some(Instant::now());
                }
                Ok(_) => {}
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
            if t1_done && !t2_done {
                // Host write side is closed. Keep draining while response bytes
                // still flow; only give up once the guest has been silent.
                let now_bytes = relayed.load(Ordering::Relaxed);
                match idle_since {
                    Some((since, seen)) if seen == now_bytes => {
                        if since.elapsed() > BRIDGE_DRAIN_GRACE {
                            break;
                        }
                    }
                    _ => idle_since = Some((Instant::now(), now_bytes)),
                }
            } else if t2_done
                && !t1_done
                && t2_done_at.is_some_and(|at| at.elapsed() > BRIDGE_DRAIN_GRACE)
            {
                break;
            }
        }
        if !(t1_done && t2_done) {
            // One side is still wedged: tearing down the exec stream makes the
            // guest agent kill the bridge's process group, and the shutdown
            // unblocks whichever pump is still parked on the host socket.
            let _ = child.kill();
            let _ = host_ctl.shutdown(std::net::Shutdown::Both);
        }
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
        self.kill_spawned(&handle.id);
        if let Some(vm) = &handle.vm_name {
            let _ = run_cmd("tart", &["stop", vm], None);
        }
        Ok(())
    }

    fn destroy(&self, handle: &InstanceHandle) -> Result<(), String> {
        self.kill_spawned(&handle.id);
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
            backend: burnbox_core::types::BackendSelection::Auto,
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
    #[test]
    fn tart_exec_argv_never_contains_the_captured_double_dash() {
        // `tart exec` declares @Argument(parsing: .captureForPassthrough), so a
        // literal `--` would become command[0] and the guest agent would fail
        // to exec it (exit 125, empty stderr). Regression guard.
        for interactive in [false, true] {
            let args = tart_exec_sh("vm", "echo hi", interactive);
            assert!(
                !args.iter().any(|a| a == "--"),
                "tart exec argv must not contain the passthrough `--`: {args:?}"
            );
            // `tart exec [ -i ] <vm> /bin/sh -c <script>`
            let exec_at = args.iter().position(|a| a == "exec").expect("exec subcommand");
            let vm_at = args.iter().position(|a| a == "vm").expect("vm name");
            assert_eq!(args[exec_at + 1], if interactive { "-i" } else { "vm" });
            assert_eq!(vm_at + 1, {
                let sh = args.iter().position(|a| a == "/bin/sh").expect("/bin/sh");
                assert_eq!(args[sh + 1], "-c");
                assert_eq!(args[sh + 2], "echo hi");
                sh
            });
        }
        let plain = tart_exec_sh("vm", "true", false);
        assert_eq!(plain, vec!["exec", "vm", "/bin/sh", "-c", "true"]);
        let with_stdin = tart_exec_sh("vm", "true", true);
        assert_eq!(with_stdin, vec!["exec", "-i", "vm", "/bin/sh", "-c", "true"]);
    }

    #[test]
    fn guest_cwd_does_not_double_the_workspace_prefix() {
        // run.rs passes "/workspace"; previously this produced "/workspace//workspace".
        assert_eq!(guest_cwd("/workspace"), "/workspace");
        assert_eq!(guest_cwd("/workspace/app"), "/workspace/app");
        assert_eq!(guest_cwd("."), "/workspace");
        assert_eq!(guest_cwd(""), "/workspace");
        assert_eq!(guest_cwd("app"), "/workspace/app");
        assert_eq!(guest_cwd("/"), "/");
        assert_eq!(guest_cwd("  /workspace  "), "/workspace");
    }

    #[test]
    fn describe_failure_explains_silent_exit_125() {
        use std::os::unix::process::ExitStatusExt;
        let status_125 = std::process::ExitStatus::from_raw(125 << 8);
        let msg = describe_tart_exec_failure(&status_125, b"", b"");
        assert!(msg.contains("125"), "{msg}");
        assert!(msg.contains("Tart Guest Agent"), "{msg}");
        let status_2 = std::process::ExitStatus::from_raw(2 << 8);
        let with_err = describe_tart_exec_failure(&status_2, b"", b"tar: error exit delayed");
        assert!(with_err.contains("tar: error"), "{with_err}");
        let silent = describe_tart_exec_failure(&status_2, b"", b"");
        assert!(silent.contains("exit code 2"), "{silent}");
        assert!(silent.contains("no output"), "{silent}");
    }

    #[test]
    fn start_attaches_to_an_already_running_warm_vm_instead_of_spawning_tart_run() {
        let _env_guard = crate::TEST_ENV_LOCK.lock().unwrap();
        // A claimed warm VM already has its own `tart run` (started by the pool
        // builder). `start` must attach to it: asking for its IP and waiting on
        // the guest agent, and NEVER spawning a second `tart run` (which fails
        // on a running VM).
        let dir = std::env::temp_dir().join(format!("bb-warm-attach-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let bin = dir.join("bin");
        fs::create_dir_all(&bin).unwrap();
        let argv_log = dir.join("tart-argv.log");
        let shim = bin.join("tart");
        fs::write(
            &shim,
            format!(
                "#!/bin/sh\necho \"$@\" >> '{log}'\nif [ \"$1\" = ip ]; then echo 203.0.113.7; exit 0; fi\nexit 0\n",
                log = argv_log.display()
            ),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).unwrap();

        let old_path = std::env::var_os("PATH");
        // The test binary's other threads don't call `tart`, so swapping PATH for
        // the duration of this call is safe enough for a unit test.
        let new_path = format!(
            "{}:{}",
            bin.display(),
            old_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default()
        );
        std::env::set_var("PATH", &new_path);

        let mut meta = BTreeMap::new();
        meta.insert("warm_pool_id".to_string(), "warm-abc123".to_string());
        let handle = InstanceHandle {
            id: "bb-warm".into(),
            backend: "tart".into(),
            workdir: dir.clone(),
            vm_name: Some("burnbox-warm-abc123".into()),
            pid: None,
            guest_ip: None,
            meta,
        };
        let s = spec(Tier::Linux);
        let backend = TartBackend::new();
        let res = backend.start(&handle, &s);

        if let Some(p) = old_path {
            std::env::set_var("PATH", p);
        }
        let argv = fs::read_to_string(&argv_log).unwrap_or_default();
        let _ = fs::remove_dir_all(&dir);

        let t = res.expect("start must attach to the running warm VM");
        assert_eq!(t.endpoint, "203.0.113.7", "must report the warm VM's IP");
        assert!(
            !argv.lines().any(|l| l.starts_with("run")),
            "a claimed warm VM must NOT get a second `tart run`: {argv:?}"
        );
        assert!(argv.lines().any(|l| l == "ip burnbox-warm-abc123"), "{argv:?}");
        assert!(
            argv.lines().any(|l| l.starts_with("ip burnbox-warm-abc123 --resolver agent")),
            "must wait for the guest agent: {argv:?}"
        );
        // With a recorded guest_ip on the handle, no `tart ip` lookup is needed.
        let dir2 = std::env::temp_dir().join(format!("bb-warm-attach2-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir2);
        fs::create_dir_all(dir2.join("bin")).unwrap();
        let log2 = dir2.join("tart-argv.log");
        let shim2 = dir2.join("bin").join("tart");
        fs::write(
            &shim2,
            format!(
                "#!/bin/sh\necho \"$@\" >> '{log}'\nexit 0\n",
                log = log2.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&shim2, fs::Permissions::from_mode(0o755)).unwrap();
        let old_path2 = std::env::var_os("PATH");
        std::env::set_var(
            "PATH",
            format!(
                "{}:{}",
                dir2.join("bin").display(),
                old_path2
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default()
            ),
        );
        let mut meta2 = BTreeMap::new();
        meta2.insert("warm_pool_id".to_string(), "warm-def456".to_string());
        let handle2 = InstanceHandle {
            id: "bb-warm2".into(),
            backend: "tart".into(),
            workdir: dir2.clone(),
            vm_name: Some("burnbox-warm-def456".into()),
            pid: None,
            guest_ip: Some("198.51.100.9".parse().unwrap()),
            meta: meta2,
        };
        let res2 = TartBackend::new().start(&handle2, &spec(Tier::Linux));
        if let Some(p) = old_path2 {
            std::env::set_var("PATH", p);
        }
        let argv2 = fs::read_to_string(&log2).unwrap_or_default();
        let _ = fs::remove_dir_all(&dir2);
        let t2 = res2.expect("start must attach with the recorded guest_ip");
        assert_eq!(t2.endpoint, "198.51.100.9", "{argv2:?}");
        assert!(
            !argv2.lines().any(|l| l == "ip burnbox-warm-def456"),
            "recorded guest_ip should skip the tart ip lookup: {argv2:?}"
        );
        assert!(!argv2.lines().any(|l| l.starts_with("run")), "{argv2:?}");
    }

    #[test]
    fn tart_run_always_uses_softnet_and_offline_blocks_everything() {
        // net none -> default-deny packet filter
        let mut s = spec(Tier::Linux);
        s.net_mode = burnbox_core::types::NetMode::None;
        let args = tart_run_args("vm1", &s);
        assert_eq!(args[0], "run");
        assert!(args.contains(&"--no-graphics".to_string()), "{args:?}");
        assert!(args.contains(&"--net-softnet".to_string()), "{args:?}");
        assert!(args.contains(&"--net-softnet-block=0.0.0.0/0".to_string()), "{args:?}");
        assert_eq!(args.last().unwrap(), "vm1");
        // allowlist/nat -> softnet default (globally-routable IPv4 + gateway only)
        for mode in [
            burnbox_core::types::NetMode::Allowlist,
            burnbox_core::types::NetMode::Nat,
        ] {
            s.net_mode = mode;
            let args = tart_run_args("vm1", &s);
            assert!(args.contains(&"--net-softnet".to_string()), "{args:?}");
            assert!(
                !args.iter().any(|a| a.starts_with("--net-softnet-block")),
                "allowlist/nat must keep Softnet's LAN/metadata defaults: {args:?}"
            );
            // No unfiltered network modes are ever selected.
            assert!(!args.iter().any(|a| a == "--net-bridged" || a == "--net-host"), "{args:?}");
        }
    }

    #[test]
    fn softnet_install_hint_is_the_live_tap() {
        assert_eq!(SOFTNET_INSTALL_CMD, "brew install openai/tools/softnet");
    }

    #[test]
    fn softnet_priv_classification_prefers_setuid_then_sudo_then_fix() {
        let path = std::path::PathBuf::from("/opt/homebrew/bin/softnet");
        assert_eq!(
            classify_softnet_priv(path.clone(), true, false),
            SoftnetPriv::Setuid
        );
        assert_eq!(
            classify_softnet_priv(path.clone(), false, true),
            SoftnetPriv::PasswordlessSudo
        );
        assert_eq!(
            classify_softnet_priv(path.clone(), false, false),
            SoftnetPriv::NeedsRoot { path }
        );
    }

    #[test]
    fn softnet_fix_cmd_is_a_paste_safe_absolute_command() {
        let cmd = softnet_fix_cmd(Path::new("/opt/homebrew/bin/softnet"));
        assert_eq!(
            cmd,
            "sudo chown root:wheel '/opt/homebrew/bin/softnet' && sudo chmod u+s '/opt/homebrew/bin/softnet'"
        );
        // A path with a space must stay one shell word.
        let spaced = softnet_fix_cmd(Path::new("/Users/me/My Tools/softnet"));
        assert!(spaced.contains("'/Users/me/My Tools/softnet'"), "{spaced}");
        // Never a comment, glob, or placeholder — paste-safe in interactive zsh.
        assert!(!cmd.contains('#'), "{cmd}");
    }

    #[test]
    fn privilege_hint_only_fires_for_softnet_root_errors() {
        let root_err = "root privileges are required to run and passwordless sudo was not available";
        let hint = softnet_privilege_hint(root_err);
        assert!(hint.contains("chmod u+s"), "{hint}");
        assert!(hint.contains("sudo chown root:wheel"), "{hint}");
        // Unrelated errors must not get the Softnet advice.
        assert!(softnet_privilege_hint("tart: image not found").is_empty());
        assert!(softnet_privilege_hint("").is_empty());
    }

    #[test]
    fn gateway_falls_back_to_first_host_of_the_guest_slash24() {
        let ip: IpAddr = "192.168.64.7".parse().unwrap();
        assert_eq!(
            gateway_from_guest_ip(ip),
            Some("192.168.64.1".parse::<IpAddr>().unwrap())
        );
        // IPv6 has no implied /24 gateway.
        assert_eq!(gateway_from_guest_ip("fd00::1".parse().unwrap()), None);
    }

    #[test]
    fn log_tail_reads_last_non_empty_lines_only() {
        let dir = std::env::temp_dir().join(format!("bb-tart-log-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("tart-run.log");
        fs::write(&p, "line1\n\nline2\nline3\n").unwrap();
        assert_eq!(read_log_tail(&p, 2), "line2 | line3");
        assert_eq!(read_log_tail(&p, 99), "line1 | line2 | line3");
        assert_eq!(read_log_tail(&dir.join("missing.log"), 5), "");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn guest_bridge_script_keeps_reader_alive_past_host_stdin_eof() {
        let script = guest_bridge_script(8000);
        assert!(script.contains("/dev/tcp/127.0.0.1/8000"), "{script}");
        assert!(script.contains("nc 127.0.0.1 8000"), "{script}");
        // The writer takes stdin explicitly (bash would otherwise point a
        // background job at /dev/null) and the reader owns the exit.
        assert!(script.contains("cat >&3 <&0 &"), "{script}");
        assert!(script.contains("cat <&3"), "{script}");
        // The reader must run in the foreground, never backgrounded and killed
        // when the writer sees host stdin EOF: the old script was
        // `cat <&3 & r=$!; cat >&3; kill $r`, which closed the guest socket
        // mid-response and made every request a BrokenPipeError.
        assert!(
            !script.contains("cat <&3 &"),
            "the reader must not be a background job that gets killed: {script}"
        );
        assert!(
            script.find("cat <&3").unwrap() < script.rfind("kill $r").unwrap(),
            "the reader finishes before anything is killed: {script}"
        );
    }

    /// Runs the real guest bridge script against a local TCP server that stalls
    /// before replying, and closes the host's write side right after the
    /// request — the exact shape of a browser that sends `GET /` and waits.
    /// The response must still arrive in full; the old script returned nothing
    /// and made the server raise BrokenPipeError.
    #[test]
    fn guest_bridge_delivers_response_after_host_half_close() {
        use std::io::Write;
        use std::net::TcpListener;
        let Ok(bash) = which("bash") else {
            return; // no bash: script cannot run here (Linux/macOS CI has it)
        };
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            thread::sleep(Duration::from_millis(200));
            let body = "the response body that must not be truncated";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            // The old bridge closed the guest socket before this write.
            let _ = s.write_all(resp.as_bytes());
            body.len()
        });
        let script = guest_bridge_script(port);
        let mut child = Command::new(&bash)
            .args(["-c", &script])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut to_guest = child.stdin.take().unwrap();
        let mut from_guest = child.stdout.take().unwrap();
        to_guest
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .unwrap();
        to_guest.flush().unwrap();
        drop(to_guest); // host half-close: stdin EOF reaches the guest writer
        let mut out = Vec::new();
        from_guest.read_to_end(&mut out).unwrap();
        let _ = child.wait();
        let expected = server.join().unwrap();
        let text = String::from_utf8_lossy(&out);
        assert!(
            text.contains("the response body that must not be truncated"),
            "response was truncated after host half-close: {text:?}"
        );
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        assert!(
            text.ends_with(&"the response body that must not be truncated"[..expected]),
            "{text}"
        );
    }

    fn which(bin: &str) -> Result<std::path::PathBuf, ()> {
        let path = std::env::var_os("PATH").ok_or(())?;
        std::env::split_paths(&path)
            .map(|d| d.join(bin))
            .find(|p| p.is_file())
            .ok_or(())
    }
}
