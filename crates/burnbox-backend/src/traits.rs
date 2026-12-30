//! Strict hypervisor-neutral boundary (inspired by NOFire AI/hvi).
//!
//! Every backend implements the exact same lifecycle; no VMM state machine is
//! duplicated per host OS. `caps()` forces honest feature discovery so the
//! router degrades gracefully with one clear sentence instead of cryptic errors.

use burnbox_core::types::{BackendCaps, PrereqReport, SandboxSpec};
use burnbox_core::Config;
use burnbox_net::egress::bridge_streams;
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
