//! PID-locked run manifests under `~/.burnbox/state/runs/` and the orphan reaper.

use burnbox_core::types::{RunManifest, RunStatus};
#[cfg(test)]
use burnbox_core::types::Tier;
use burnbox_core::util::{burnbox_home, write_atomic};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReapReport {
    pub reaped: Vec<String>,
    /// Running sandboxes whose owning process is still alive.
    pub skipped_live: Vec<String>,
    /// Deliberately kept sandboxes (`--keep`): never reaped by plain `gc`.
    pub skipped_kept: Vec<String>,
    /// Orphans whose VM could not be deleted (e.g. tart missing): manifest kept.
    pub skipped_unreaped: Vec<String>,
    pub errors: Vec<String>,
}

/// Returns true if a process with `pid` currently exists (shared with the
/// warm-pool reaper in `burnbox_core::util`).
pub fn pid_alive(pid: u32) -> bool {
    burnbox_core::util::pid_alive(pid)
}

pub fn state_dir() -> Result<PathBuf, String> {
    Ok(burnbox_home()?.join("state").join("runs"))
}

pub fn backups_dir() -> Result<PathBuf, String> {
    Ok(burnbox_home()?.join("backups"))
}

pub fn manifest_path(id: &str) -> Result<PathBuf, String> {
    if !burnbox_core::util::is_safe_relative(Path::new(id)) || id.contains('/') {
        return Err(format!("invalid run id '{id}'"));
    }
    Ok(state_dir()?.join(format!("{id}.json")))
}

/// Writes a manifest atomically. The manifest file itself doubles as the
/// per-run lock (created only by the owning process, merged on update).
pub fn save_manifest(manifest: &RunManifest) -> Result<PathBuf, String> {
    let path = manifest_path(&manifest.id)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    write_atomic(&path, manifest.to_json().as_bytes())?;
    Ok(path)
}

pub fn load_manifest(id: &str) -> Result<RunManifest, String> {
    let path = manifest_path(id)?;
    let text = fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    RunManifest::from_json(&text).map_err(|e| format!("parse {}: {e}", path.display()))
}

pub fn list_manifests() -> Result<Vec<RunManifest>, String> {
    let dir = state_dir()?;
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(&dir) else {
        return Ok(out);
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if let Ok(text) = fs::read_to_string(&path) {
            if let Ok(m) = RunManifest::from_json(&text) {
                out.push(m);
            }
        }
    }
    out.sort_by(|a, b| a.created_at.cmp(&b.created_at));
    Ok(out)
}

/// Picks a manifest: explicit id, else the latest matching predicate.
pub fn resolve_manifest(id: Option<&str>) -> Result<RunManifest, String> {
    if let Some(id) = id {
        return load_manifest(id);
    }
    let all = list_manifests()?;
    all.into_iter()
        .max_by(|a, b| a.created_at.cmp(&b.created_at))
        .ok_or_else(|| "no sandbox runs found (run `burnbox run <target>` first)".to_string())
}

/// Removes manifests whose owning PID is gone (crashed CLI) without touching
/// base images. Live runs and deliberately kept sandboxes are left alone;
/// `include_kept` also burns kept sandboxes (`burnbox gc --burn-kept`).
pub fn reap(include_kept: bool) -> Result<ReapReport, String> {
    let mut report = ReapReport {
        reaped: Vec::new(),
        skipped_live: Vec::new(),
        skipped_kept: Vec::new(),
        skipped_unreaped: Vec::new(),
        errors: Vec::new(),
    };
    let dir = state_dir()?;
    let Ok(entries) = fs::read_dir(&dir) else {
        return Ok(report);
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(m) = RunManifest::from_json(&text) else {
            // Corrupt manifest: remove only the manifest, never any image.
            if let Err(e) = fs::remove_file(&path) {
                report.errors.push(format!("{}: {e}", path.display()));
            }
            continue;
        };
        if m.status == RunStatus::Running && pid_alive(m.pid) {
            report.skipped_live.push(m.id);
            continue;
        }
        // A KEPT sandbox is deliberate user state (`--keep`): its VM, disk and
        // workdir stay until the user burns it (`burnbox burn <id>`) or asks
        // gc to burn everything (`burnbox gc --burn-kept`). Never reap it here.
        if m.status == RunStatus::Kept && !include_kept {
            report.skipped_kept.push(m.id);
            continue;
        }
        // Dead/crashed run (`Running` with a gone pid): its sandbox is a true
        // orphan. Stop it immediately, then destroy it when tart is present —
        // by the recorded name (a claimed warm VM keeps `burnbox-warm-<hex>`),
        // never a base image. If tart is missing or the stop/delete fails, the
        // manifest is RETAINED so a later `burnbox gc` (with tart) can retry.
        match m.backend.as_str() {
            "mock" | "seatbelt" => {}
            "tart" | "container" => {
                let vm = m.vm_name();
                if let Err(e) = burnbox_backend::stop_and_delete_named(
                    &m.backend,
                    &vm,
                    &burnbox_core::Config::builtin(),
                ) {
                    // Already-gone VMs are idempotent; all other failures keep
                    // the manifest so a later gc can retry.
                    if !crate::warm::vm_already_gone(&e) {
                        report.errors.push(format!("{vm}: {e}"));
                        report.skipped_unreaped.push(m.id.clone());
                        continue;
                    }
                }
            }
            other => {
                report.errors.push(format!(
                    "unknown sandbox backend '{other}' for {}; manifest kept",
                    m.id
                ));
                report.skipped_unreaped.push(m.id.clone());
                continue;
            }
        }
        // Remove its runtime directory if it is under state/runs.
        let runs_root = state_dir()?;
        if m.workdir.starts_with(&runs_root) && m.workdir != runs_root {
            if let Err(e) = burnbox_safety::safefs::remove_under(&runs_root, &m.workdir) {
                report.errors.push(format!("{}: {e}", m.workdir.display()));
            }
        }
        if let Err(e) = fs::remove_file(&path) {
            report.errors.push(format!("{}: {e}", path.display()));
        }
        report.reaped.push(m.id);
    }
    Ok(report)
}

/// Cleans stale per-run directories under `state/runs/` that have no manifest.
pub fn reap_stale_dirs() -> Vec<String> {
    let mut removed = Vec::new();
    let Ok(runs_root) = state_dir() else {
        return removed;
    };
    let Ok(entries) = fs::read_dir(&runs_root) else {
        return removed;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let id = entry.file_name().to_string_lossy().into_owned();
        if manifest_path(&id).map(|p| !p.exists()).unwrap_or(false)
            && burnbox_safety::safefs::remove_under(&runs_root, &path).is_ok()
        {
            removed.push(id);
        }
    }
    removed
}

/// Shared unit-test helper: makes a manifest with the given tier/backend.
#[cfg(test)]
pub fn test_manifest(id: &str, pid: u32, status: RunStatus) -> RunManifest {
    RunManifest {
        id: id.to_string(),
        target: PathBuf::from("/tmp/target"),
        tier: Tier::Linux,
        profile: burnbox_core::types::Profile::Web,
        backend: "mock".into(),
        pid,
        created_at: burnbox_core::util::now_iso8601(),
        keep: status == RunStatus::Kept,
        status,
        workdir: state_dir().unwrap().join(id),
        host_bind: "127.0.0.1".parse().unwrap(),
        forwarded_ports: vec![],
        egress_token: "tok".into(),
        parent: None,
        vm_name: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_home(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("burnbox-state-test-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    // NOTE: tests in this module mutate process-global env; the CLI crate runs
    // them single-threaded via `--test-threads=1` in the Makefile, and the
    // integration suite covers env isolation separately. Here we only exercise
    // pure helpers that do not depend on BURNBOX_HOME.
    #[test]
    fn manifest_path_rejects_traversal() {
        assert!(manifest_path("../evil").is_err());
        assert!(manifest_path("a/b").is_err());
        assert!(manifest_path("bb-123").is_ok());
    }

    #[test]
    fn pid_alive_detects_self_and_pid_one() {
        assert!(pid_alive(std::process::id()));
        assert!(!pid_alive(0));
        #[cfg(target_os = "linux")]
        assert!(pid_alive(1));
    }

    #[test]
    fn test_manifest_helper_roundtrips() {
        let m = test_manifest("bb-x", 42, RunStatus::Kept);
        let parsed = RunManifest::from_json(&m.to_json()).unwrap();
        assert_eq!(parsed.id, "bb-x");
        assert_eq!(parsed.status, RunStatus::Kept);
        let _ = temp_home("unused");
    }
}
