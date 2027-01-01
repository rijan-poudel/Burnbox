//! Strict hypervisor-neutral boundary (inspired by NOFire AI/hvi).
//!
//! Every backend implements the exact same lifecycle; no VMM state machine is
//! duplicated per host OS. `caps()` forces honest feature discovery so the
//! router degrades gracefully with one clear sentence instead of cryptic errors.

use burnbox_core::types::{BackendCaps, PrereqReport, SandboxSpec};
use burnbox_core::Config;
use burnbox_net::egress::bridge_streams;
use burnbox_core::procstream::ExecStream;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, TcpStream};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct InstanceHandle {
    pub id: String,
    pub backend: String,
    pub workdir: PathBuf,
    pub vm_name: Option<String>,
    pub pid: Option<u32>,
    pub guest_ip: Option<IpAddr>,
    pub meta: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestTransport {
    pub kind: String,
    pub endpoint: String,
}

#[derive(Debug, Clone, Default)]
pub struct ExecResult {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct SnapshotMeta {
    pub id: String,
    pub path: PathBuf,
    pub created_at: String,
    pub parent: Option<String>,
    pub source_vm: String,
}

pub trait HypervisorBackend: Send + Sync {
    fn id(&self) -> &'static str;
    fn caps(&self) -> BackendCaps;
    fn check_prereqs(&self, spec: &SandboxSpec, config: &Config) -> PrereqReport;
    fn create_instance(&self, spec: &SandboxSpec, config: &Config) -> Result<InstanceHandle, String>;
    fn start(&self, handle: &InstanceHandle, spec: &SandboxSpec) -> Result<GuestTransport, String>;
    fn sync_in(&self, handle: &InstanceHandle, tar_bytes: &[u8]) -> Result<(), String>;
    fn exec(
        &self,
        handle: &InstanceHandle,
        cmd: &str,
        env: &[(String, String)],
        cwd: &str,
    ) -> Result<ExecResult, String>;

    /// Exports a guest filesystem archive to a host path. The default is the
    /// Tart-compatible `/workspace` tar stream. Backends with a native export
    /// command (notably Apple container) override it so callers do not have to
    /// depend on a guest `tar` binary or silently reuse a stale host mirror.
    fn export_archive(&self, handle: &InstanceHandle, destination: &Path) -> Result<(), String> {
        let out = self.exec(handle, "tar cf - . 2>/dev/null", &[], "/workspace")?;
        if out.exit_code != 0 {
            return Err(format!(
                "guest archive failed (exit {}): {}",
                out.exit_code,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        if out.stdout.is_empty() {
            return Err("guest archive was empty".to_string());
        }
        if let Some(parent) = destination.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create archive parent {}: {e}", parent.display()))?;
        }
        std::fs::write(destination, out.stdout)
            .map_err(|e| format!("write guest archive {}: {e}", destination.display()))
    }

    /// Launches a long-running command inside the sandbox whose output streams
    /// to the caller's terminal (used by the interactive `run` path). Returns
    /// as soon as the process is started; `stop`/`destroy` tears it down.
    ///
    /// Backends without an interactive entry point return an error and the
    /// caller keeps the sandbox alive without a guest process.
    fn spawn(
        &self,
        _handle: &InstanceHandle,
        _cmd: &str,
        _env: &[(String, String)],
        _cwd: &str,
    ) -> Result<(), String> {
        Err(format!(
            "backend '{}' cannot spawn a long-running guest command",
            self.id()
        ))
    }

    /// Returns the TCP ports listening inside the guest/sandbox, for
    /// zero-config localhost auto-forwarding.
    ///
    /// The default implementation reads the host `/proc/net/tcp{,6}` (Tier 1:
    /// the sandboxed process shares the host network namespace). VM backends
    /// read the guest's own table.
    fn listening_ports(&self, _handle: &InstanceHandle) -> Result<Vec<u16>, String> {
        Ok(burnbox_net::portwatch::read_listening_ports(
            None,
            burnbox_net::DEFAULT_IGNORE_PORTS,
        ))
    }

    /// Starts a long-running command whose stdout is streamed to the caller
    /// line by line. Default: no streaming support (callers fall back to
    /// polling `listening_ports`).
    fn exec_stream(
        &self,
        _handle: &InstanceHandle,
        _cmd: &str,
    ) -> Result<ExecStream, String> {
        Err(format!(
            "backend '{}' cannot stream exec output",
            self.id()
        ))
    }

    /// Tells the backend that a pre-booted warm sandbox (claimed from the
    /// `burnbox warm` pool) is now this run's sandbox. Real backends need
    /// nothing — the VM is already running under its own `tart run` and is
    /// addressed by name. The deterministic mock backend registers the
    /// instance so `sync_in`/`exec`/`destroy` behave like a created one.
    fn adopt_warm(&self, _handle: &InstanceHandle) -> Result<(), String> {
        Ok(())
    }

    /// Host-side address a guest can dial to reach a listener on this host
    /// (used to bind the capability egress proxy where a VM can reach it).
    /// `None` for Tier 1 where the sandbox shares host loopback.
    fn gateway_addr(&self, _handle: &InstanceHandle) -> Option<IpAddr> {
        None
    }

    fn bridge_port(
        &self,
        _handle: &InstanceHandle,
        guest_port: u16,
        host_stream: TcpStream,
    ) -> Result<(), String> {
        let guest = TcpStream::connect((Ipv4Addr::LOCALHOST, guest_port))
            .map_err(|e| format!("guest :{guest_port}: {e}"))?;
        bridge_streams(host_stream, guest);
        Ok(())
    }
    fn pause_snapshot(&self, handle: &InstanceHandle, path: &Path) -> Result<SnapshotMeta, String>;
    fn restore_snapshot(&self, snap: &SnapshotMeta, new_id: &str) -> Result<InstanceHandle, String>;
    fn stop(&self, handle: &InstanceHandle) -> Result<(), String>;
    fn destroy(&self, handle: &InstanceHandle) -> Result<(), String>;
}
