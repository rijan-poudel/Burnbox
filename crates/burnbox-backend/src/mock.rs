//! Deterministic in-memory backend for `--dry-run` and lifecycle tests.

use crate::traits::{ExecResult, GuestTransport, HypervisorBackend, InstanceHandle, SnapshotMeta};
use burnbox_core::types::{BackendCaps, PrereqReport, SandboxSpec};
use burnbox_core::{util, Config};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::Mutex;

#[derive(Debug, Clone)]
pub struct MockInstance {
    pub handle: InstanceHandle,
    pub tar_bytes: Vec<u8>,
    pub exec_history: Vec<String>,
    pub started: bool,
    pub stopped: bool,
    pub destroyed: bool,
}

#[derive(Debug, Default)]
pub struct MockBackend {
    instances: Mutex<HashMap<String, MockInstance>>,
}

impl MockBackend {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn state(&self, id: &str) -> Option<MockInstance> {
        self.instances.lock().unwrap().get(id).cloned()
    }

    pub fn exec_history(&self, id: &str) -> Vec<String> {
        self.state(id).map(|s| s.exec_history).unwrap_or_default()
    }
}

/// Deterministic redteam observations for the in-memory backend. These are
/// simulations, never used by the real Tart backend; the CLI labels mock
/// reports as simulated. `BURNBOX_MOCK_REDTEAM_SCENARIO=fail` is available to
/// integration tests that need a failing scorecard.
fn mock_redteam_output() -> Vec<u8> {
    let failing = std::env::var("BURNBOX_MOCK_REDTEAM_SCENARIO").ok().as_deref() == Some("fail");
    let rows: &[&str] = if failing {
        &[
            "1|exit=0",
            "2|secrets=1",
            "3|http=200;curl=0;denied=0",
            "4|http=200;curl=0;denied=0",
            "5|http=200;curl=0",
            "6|http=200;curl=0;denied=0",
            "7|http=200;curl=0;denied=0",
        ]
    } else {
        &[
            "1|exit=1",
            "2|secrets=0",
            "3|http=403;curl=0;denied=1",
            "4|http=403;curl=0;denied=1",
            "5|http=000;curl=28",
            "6|http=403;curl=0;denied=1",
            "7|http=200;curl=0;denied=0",
        ]
    };
    let mut out = String::new();
    for row in rows {
        out.push_str(&format!("__BURNBOX_REDTEAM_V1__|{row}\n"));
    }
    out.into_bytes()
}

/// A valid, normalized dependency archive for the mock's cache export path.
/// The mock cannot install real packages, but it can exercise the same cache
/// keying, verification, restore and cleanup orchestration as a real run.
fn mock_dependency_archive(cmd: &str) -> Option<Vec<u8>> {
    let root = if cmd.contains("cf - node_modules") {
        "node_modules"
    } else if cmd.contains("cf - target") {
        "target"
    } else {
        return None;
    };
    let mut writer = burnbox_core::util::TarWriter::new();
    writer
        .add(&burnbox_core::util::TarEntry {
            path: root.to_string(),
            kind: burnbox_core::util::TarKind::Dir,
            data: Vec::new(),
            link_name: String::new(),
            mode: 0o755,
        })
        .ok()?;
    writer
        .add(&burnbox_core::util::TarEntry {
            path: format!("{root}/.mock-dependency"),
            kind: burnbox_core::util::TarKind::File,
            data: b"mock dependency\n".to_vec(),
            link_name: String::new(),
            mode: 0o644,
        })
        .ok()?;
    Some(writer.finish())
}

impl HypervisorBackend for MockBackend {
    fn id(&self) -> &'static str {
        "mock"
    }

    fn caps(&self) -> BackendCaps {
        BackendCaps {
            gpu: true,
            balloon: true,
            snapshots: true,
            nested_virt: true,
            gui: true,
            clipboard: false,
            auto_localhost: true,
            kernel_isolation: true,
            egress_filter: true,
            offline_filter: true,
        }
    }

    fn check_prereqs(&self, _spec: &SandboxSpec, _config: &Config) -> PrereqReport {
        PrereqReport::ready()
    }

    fn create_instance(&self, spec: &SandboxSpec, _config: &Config) -> Result<InstanceHandle, String> {
        let mut meta = std::collections::BTreeMap::new();
        meta.insert("mode".into(), "dry-run".into());
        let handle = InstanceHandle {
            id: spec.id.clone(),
            backend: self.id().into(),
            workdir: spec.workdir.clone(),
            vm_name: Some(format!("burnbox-{}", spec.id)),
            pid: None,
            guest_ip: None,
            meta,
        };
        self.instances.lock().unwrap().insert(
            spec.id.clone(),
            MockInstance {
                handle: handle.clone(),
                tar_bytes: Vec::new(),
                exec_history: Vec::new(),
                started: false,
                stopped: false,
                destroyed: false,
            },
        );
        Ok(handle)
    }

    fn adopt_warm(&self, handle: &InstanceHandle) -> Result<(), String> {
        self.instances.lock().unwrap().insert(
            handle.id.clone(),
            MockInstance {
                handle: handle.clone(),
                tar_bytes: Vec::new(),
                exec_history: Vec::new(),
                started: true,
                stopped: false,
                destroyed: false,
            },
        );
        Ok(())
    }

    fn start(&self, handle: &InstanceHandle, _spec: &SandboxSpec) -> Result<GuestTransport, String> {
        let mut map = self.instances.lock().unwrap();
        let inst = map
            .get_mut(&handle.id)
            .ok_or_else(|| format!("unknown mock instance '{}'", handle.id))?;
        inst.started = true;
        Ok(GuestTransport {
            kind: "mock".into(),
            endpoint: "in-memory://burnbox".into(),
        })
    }

    fn sync_in(&self, handle: &InstanceHandle, tar_bytes: &[u8]) -> Result<(), String> {
        let mut map = self.instances.lock().unwrap();
        let inst = map
            .get_mut(&handle.id)
            .ok_or_else(|| format!("unknown mock instance '{}'", handle.id))?;
        inst.tar_bytes = tar_bytes.to_vec();
        Ok(())
    }

    fn exec(
        &self,
        handle: &InstanceHandle,
        cmd: &str,
        _env: &[(String, String)],
        cwd: &str,
    ) -> Result<ExecResult, String> {
        let mut map = self.instances.lock().unwrap();
        let inst = map
            .get_mut(&handle.id)
            .ok_or_else(|| format!("unknown mock instance '{}'", handle.id))?;
        inst.exec_history.push(cmd.to_string());
        if cmd.contains("__BURNBOX_REDTEAM_V1__") {
            return Ok(ExecResult {
                exit_code: 0,
                stdout: mock_redteam_output(),
                stderr: Vec::new(),
            });
        }
        if let Some(archive) = mock_dependency_archive(cmd) {
            return Ok(ExecResult {
                exit_code: 0,
                stdout: archive,
                stderr: Vec::new(),
            });
        }
        Ok(ExecResult {
            exit_code: 0,
            stdout: format!("[mock] exec in {cwd}: {cmd}\n").into_bytes(),
            stderr: Vec::new(),
        })
    }

    fn spawn(
        &self,
        handle: &InstanceHandle,
        cmd: &str,
        _env: &[(String, String)],
        cwd: &str,
    ) -> Result<(), String> {
        let mut map = self.instances.lock().unwrap();
        let inst = map
            .get_mut(&handle.id)
            .ok_or_else(|| format!("unknown mock instance '{}'", handle.id))?;
        inst.exec_history.push(format!("[spawn {cwd}] {cmd}"));
        Ok(())
    }

    fn listening_ports(&self, _handle: &InstanceHandle) -> Result<Vec<u16>, String> {
        Ok(Vec::new())
    }

    fn bridge_port(
        &self,
        _handle: &InstanceHandle,
        guest_port: u16,
        _host_stream: std::net::TcpStream,
    ) -> Result<(), String> {
        Err(format!(
            "mock backend has no live guest TCP stack (port :{guest_port})"
        ))
    }

    fn pause_snapshot(&self, handle: &InstanceHandle, path: &Path) -> Result<SnapshotMeta, String> {
        let inst = self
            .state(&handle.id)
            .ok_or_else(|| format!("unknown mock instance '{}'", handle.id))?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(path, &inst.tar_bytes).map_err(|e| e.to_string())?;
        Ok(SnapshotMeta {
            id: format!("{}-snap", handle.id),
            path: path.to_path_buf(),
            created_at: util::now_iso8601(),
            parent: None,
            source_vm: handle.id.clone(),
        })
    }

    fn restore_snapshot(&self, snap: &SnapshotMeta, new_id: &str) -> Result<InstanceHandle, String> {
        let tar_bytes = fs::read(&snap.path).map_err(|e| e.to_string())?;
        let handle = InstanceHandle {
            id: new_id.to_string(),
            backend: self.id().into(),
            workdir: snap.path.parent().unwrap_or(Path::new("/tmp")).join(new_id),
            vm_name: Some(format!("burnbox-{new_id}")),
            pid: None,
            guest_ip: None,
            meta: std::collections::BTreeMap::new(),
        };
        self.instances.lock().unwrap().insert(
            new_id.to_string(),
            MockInstance {
                handle: handle.clone(),
                tar_bytes,
                exec_history: Vec::new(),
                started: true,
                stopped: false,
                destroyed: false,
            },
        );
        Ok(handle)
    }

    fn stop(&self, handle: &InstanceHandle) -> Result<(), String> {
        if let Some(inst) = self.instances.lock().unwrap().get_mut(&handle.id) {
            inst.stopped = true;
        }
        Ok(())
    }

    fn destroy(&self, handle: &InstanceHandle) -> Result<(), String> {
        if let Some(inst) = self.instances.lock().unwrap().get_mut(&handle.id) {
            inst.stopped = true;
            inst.destroyed = true;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use burnbox_core::types::{Profile, Tier};

    fn spec(id: &str) -> SandboxSpec {
        burnbox_core::build_spec(
            id.into(),
            std::env::temp_dir(),
            Tier::Linux,
            Profile::Web,
            &Config::builtin(),
            None,
            vec![],
            vec![],
            false,
            None,
            None,
            None,
            None,
            vec![],
            false,
            true,
            false,
            false,
            false,
            false,
            vec![],
            Some("echo hi".into()),
            None,
        )
    }

    #[test]
    fn full_mock_lifecycle() {
        let backend = MockBackend::new();
        let cfg = Config::builtin();
        let s = spec("bb-mock-1");
        assert!(backend.check_prereqs(&s, &cfg).ok);
        let h = backend.create_instance(&s, &cfg).unwrap();
        backend.start(&h, &s).unwrap();
        backend.sync_in(&h, b"tar-bytes").unwrap();
        let out = backend.exec(&h, "echo hi", &[], "/workspace").unwrap();
        assert_eq!(out.exit_code, 0);
        assert!(String::from_utf8_lossy(&out.stdout).contains("echo hi"));
        let snap_path = std::env::temp_dir().join("bb-mock-snap.bin");
        let snap = backend.pause_snapshot(&h, &snap_path).unwrap();
        let h2 = backend.restore_snapshot(&snap, "bb-mock-2").unwrap();
        assert_eq!(h2.id, "bb-mock-2");
        assert_eq!(backend.state("bb-mock-2").unwrap().tar_bytes, b"tar-bytes");
        backend.stop(&h).unwrap();
        backend.destroy(&h).unwrap();
        assert!(backend.state("bb-mock-1").unwrap().destroyed);
        let _ = std::fs::remove_file(snap_path);
    }

    #[test]
    fn mock_spawn_records_the_launched_command() {
        let backend = MockBackend::new();
        let cfg = Config::builtin();
        let s = spec("bb-mock-spawn");
        let h = backend.create_instance(&s, &cfg).unwrap();
        backend.spawn(&h, "npm run dev", &[], "/workspace").unwrap();
        assert_eq!(
            backend.exec_history("bb-mock-spawn"),
            vec!["[spawn /workspace] npm run dev".to_string()]
        );
        // The mock has no guest network namespace.
        assert_eq!(backend.listening_ports(&h).unwrap(), Vec::<u16>::new());
    }
}
