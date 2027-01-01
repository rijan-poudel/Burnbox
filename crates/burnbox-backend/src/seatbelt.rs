//! Tier 1 "lite" fast lane: deny-first macOS Seatbelt (`sandbox-exec`) profile
//! generator, with an unprivileged Linux `bwrap` driver enforcing `--unshare-net`.

use crate::traits::{ExecResult, GuestTransport, HypervisorBackend, InstanceHandle, SnapshotMeta};
use burnbox_core::types::{BackendCaps, NetMode, PrereqReport, SandboxSpec};
use burnbox_core::util::{home_dir, now_iso8601, TarEntry, TarKind, TarWriter};
use burnbox_core::Config;
use burnbox_net::egress::bridge_streams;
use burnbox_safety::safefs::remove_under;
use burnbox_safety::sanitizer::extract_safely;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::{Ipv4Addr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::thread;

#[derive(Debug, Default)]
pub struct SeatbeltBackend {
    pids: Mutex<HashMap<String, u32>>,
}

impl SeatbeltBackend {
    pub fn new() -> Self {
        Self::default()
    }

    /// Generates a deny-first macOS Seatbelt profile with explicit credential
    /// denies and writes only inside `sandbox_dir`.
    pub fn generate_profile(
        sandbox_dir: &Path,
        home: &Path,
        proxy_port: Option<u16>,
        net_mode: NetMode,
    ) -> String {
        let sb = sandbox_dir.display().to_string();
        let h = home.display().to_string();
        let mut out = String::new();
        out.push_str("(version 1)\n(deny default)\n\n");
        out.push_str("; System binaries and libraries (read/execute only)\n");
        out.push_str("(allow process*)\n");
        out.push_str(
            "(allow file-read* (subpath \"/usr\") (subpath \"/bin\") (subpath \"/sbin\") \
             (subpath \"/lib\") (subpath \"/System\") (subpath \"/Library/Frameworks\") \
             (subpath \"/Library/Python\") (subpath \"/dev\"))\n",
        );
        out.push_str(&format!("(allow file-read* (subpath \"{sb}\"))\n"));
        out.push_str(&format!("(allow file-write* (subpath \"{sb}\"))\n\n"));
        out.push_str("; Explicit credential denies (defense in depth)\n");
        for rel in [
            ".ssh", ".aws", ".gnupg", ".kube", ".azure", ".gcloud", ".docker", ".npmrc",
            ".pypirc", ".netrc", "Library/Keychains", "Library/Application Support/Google/Chrome",
            "Library/Application Support/Arc", "Library/Application Support/Chromium",
            "Library/Safari",
        ] {
            out.push_str(&format!(
                "(deny file-read* (subpath \"{}/{rel}\"))\n",
                h.trim_end_matches('/')
            ));
        }
        out.push_str(&format!("(deny file-write* (subpath \"{}\"))\n\n", h.trim_end_matches('/')));
        out.push_str("(allow sysctl-read)\n");
        out.push_str("(allow mach-lookup (global-name \"com.apple.system.opendirectoryd.api\"))\n");
        out.push_str("(allow file-read* (literal \"/dev/urandom\") (literal \"/dev/null\"))\n\n");
        out.push_str("; Network: deny by default; only the capability egress proxy is reachable\n");
        out.push_str("(deny network-outbound)\n");
        if net_mode != NetMode::None {
            if let Some(port) = proxy_port {
                out.push_str(&format!(
                    "(allow network-outbound (remote tcp \"127.0.0.1:{port}\"))\n"
                ));
            }
        }
        out
    }
}

fn find_in_path(bin: &str) -> Option<PathBuf> {
    let path = std::env::var("PATH").unwrap_or_default();
    for dir in path.split(':') {
        let candidate = Path::new(dir).join(bin);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn archive_dir(dir: &Path) -> Result<Vec<u8>, String> {
    let mut w = TarWriter::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        for entry in fs::read_dir(&current).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            let rel = path
                .strip_prefix(dir)
                .map_err(|e| e.to_string())?
                .to_string_lossy()
                .replace('\\', "/");
            let meta = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
            if meta.is_dir() {
                w.add(&TarEntry {
                    path: rel,
                    kind: TarKind::Dir,
                    data: Vec::new(),
                    link_name: String::new(),
                    mode: 0o755,
                })?;
                stack.push(path);
            } else if meta.is_file() {
                w.add(&TarEntry {
                    path: rel,
                    kind: TarKind::File,
                    data: fs::read(&path).map_err(|e| e.to_string())?,
                    link_name: String::new(),
                    mode: 0o644,
                })?;
            }
        }
    }
    Ok(w.finish())
}

pub fn state_root() -> Result<PathBuf, String> {
    Ok(burnbox_core::util::burnbox_home()?.join("state").join("runs"))
}

/// Resolves a sandbox `cwd` argument against the host-side workspace directory.
///
/// Callers pass `/workspace` to mean "the sandbox workspace root" (and may pass
/// `/workspace/sub/dir`). Using `Path::join` directly with such an absolute
/// path would discard the workspace and point at the host's `/workspace`, which
/// does not exist. Anything outside the workspace is re-rooted inside it.
fn sandbox_cwd(workspace: &Path, cwd: &str) -> PathBuf {
    let cwd = cwd.trim();
    if cwd.is_empty() || cwd == "." || cwd == "/workspace" {
        return workspace.to_path_buf();
    }
    if let Some(rest) = cwd.strip_prefix("/workspace/") {
        return workspace.join(rest);
    }
    if cwd == "/" {
        return workspace.to_path_buf();
    }
    workspace.join(cwd.trim_start_matches('/'))
}

/// Builds the sandboxed `Command` for a Tier 1 handler: macOS uses
/// `sandbox-exec -f profile`; Linux uses `bwrap --unshare-all` with the
/// workspace bound and a tmpfs home so host `$HOME` is never visible.
/// Shared by `exec` and `spawn` so the isolation flags can never diverge.
#[cfg(unix)]
fn build_sandbox_command(
    handle: &InstanceHandle,
    cmd: &str,
    env: &[(String, String)],
    cwd: &str,
) -> Result<(Command, PathBuf, PathBuf), String> {
    let workspace = PathBuf::from(
        handle
            .meta
            .get("workspace")
            .ok_or("missing workspace path")?,
    );
    let profile = handle
        .meta
        .get("profile")
        .ok_or("missing seatbelt profile path")?;
    let tmp = handle.workdir.join("tmp");
    let script = format!(
        "cd {} && exec /bin/sh -c {}",
        shell_quote(&sandbox_cwd(&workspace, cwd).display().to_string()),
        shell_quote(cmd)
    );
    let mut command = if cfg!(target_os = "macos") {
        let mut c = Command::new("sandbox-exec");
        c.args(["-f", profile, "/bin/sh", "-c", &script]);
        c
    } else {
        let mut c = Command::new("bwrap");
        let home = home_dir().unwrap_or_else(|_| PathBuf::from("/tmp"));
        c.args([
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--clearenv",
            "--ro-bind",
            "/",
            "/",
        ]);
        if home != Path::new("/") && home.exists() {
            c.args(["--tmpfs", home.to_str().unwrap_or("/tmp/home")]);
        }
        c.args([
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--bind",
            workspace.to_str().unwrap_or("/workspace"),
            workspace.to_str().unwrap_or("/workspace"),
            "--bind",
            tmp.to_str().unwrap_or("/tmp"),
            tmp.to_str().unwrap_or("/tmp"),
            "--chdir",
            workspace.to_str().unwrap_or("/workspace"),
            "--",
            "/bin/sh",
            "-c",
            &script,
        ]);
        c
    };
    command.env_clear();
    command.env("PATH", "/usr/local/bin:/usr/bin:/bin");
    command.env("HOME", &workspace);
    command.env("TMPDIR", &tmp);
    command.env("PWD", &workspace);
    for (k, v) in env {
        command.env(k, v);
    }
    Ok((command, workspace, tmp))
}

impl HypervisorBackend for SeatbeltBackend {
    fn id(&self) -> &'static str {
        "seatbelt"
    }

    fn caps(&self) -> BackendCaps {
        BackendCaps {
            gpu: false,
            balloon: false,
            snapshots: true,
            nested_virt: false,
            gui: false,
            clipboard: false,
            auto_localhost: cfg!(target_os = "macos"),
            kernel_isolation: false,
            // Seatbelt denies all outbound except the capability proxy port;
            // bwrap adds --unshare-all (no NIC at all). Either way the sandbox
            // cannot bypass the egress boundary.
            egress_filter: true,
            offline_filter: true,
        }
    }

    fn check_prereqs(&self, spec: &SandboxSpec, _config: &Config) -> PrereqReport {
        if cfg!(target_os = "macos") {
            if find_in_path("sandbox-exec").is_some() {
                let mut r = PrereqReport::ready();
                r.warnings.push(
                    "Tier 1 lite is process-level isolation (shares host kernel)".into(),
                );
                r
            } else {
                PrereqReport::fail("sandbox-exec", "Tier 1 requires macOS sandbox-exec")
            }
        } else if cfg!(target_os = "linux") {
            if find_in_path("bwrap").is_none() {
                return PrereqReport::fail(
                    "bwrap (bubblewrap)",
                    "install bubblewrap (e.g. sudo apt install bubblewrap) then re-run; or on macOS use --tier linux with Tart",
                );
            }
            if spec.net_mode != NetMode::None {
                return PrereqReport::fail(
                    "Tier 1 Linux network isolation",
                    "bwrap Tier 1 enforces --unshare-net (offline). Use `--net none` for offline Tier 1, or `--tier linux` (Tart microVM) for filtered egress.",
                );
            }
            let mut r = PrereqReport::ready();
            r.warnings.push(
                "Tier 1 lite on Linux uses bwrap with --unshare-net (process-level isolation)".into(),
            );
            r
        } else {
            PrereqReport::fail("Tier 1 backend", "unsupported host OS for lite tier")
        }
    }

    fn create_instance(&self, spec: &SandboxSpec, _config: &Config) -> Result<InstanceHandle, String> {
        let root = spec.workdir.join("sandbox");
        let workspace = root.join("workspace");
        let tmp = spec.workdir.join("tmp");
        fs::create_dir_all(&workspace)
            .map_err(|e| format!("create {}: {e}", workspace.display()))?;
        fs::create_dir_all(&tmp).map_err(|e| format!("create {}: {e}", tmp.display()))?;
        let home = home_dir().unwrap_or_else(|_| PathBuf::from("/tmp"));
        let profile_path = spec.workdir.join("sandbox.sb");
        let profile = Self::generate_profile(&root, &home, spec.proxy_addr.map(|a| a.port()), spec.net_mode);
        fs::write(&profile_path, profile)
            .map_err(|e| format!("write {}: {e}", profile_path.display()))?;
        let mut meta = BTreeMap::new();
        meta.insert("workspace".into(), workspace.display().to_string());
        meta.insert("profile".into(), profile_path.display().to_string());
        meta.insert("root".into(), root.display().to_string());
        Ok(InstanceHandle {
            id: spec.id.clone(),
            backend: self.id().into(),
            workdir: spec.workdir.clone(),
            vm_name: None,
            pid: None,
            guest_ip: None,
            meta,
        })
    }

    fn start(&self, handle: &InstanceHandle, _spec: &SandboxSpec) -> Result<GuestTransport, String> {
        let profile = handle
            .meta
            .get("profile")
            .ok_or("missing seatbelt profile path")?;
        if !Path::new(profile).exists() {
            return Err(format!("seatbelt profile missing: {profile}"));
        }
        Ok(GuestTransport {
            kind: "seatbelt-exec".into(),
            endpoint: profile.clone(),
        })
    }

    fn sync_in(&self, handle: &InstanceHandle, tar_bytes: &[u8]) -> Result<(), String> {
        let workspace = PathBuf::from(
            handle
                .meta
                .get("workspace")
                .ok_or("missing workspace path")?,
        );
        let files = extract_safely(tar_bytes, &workspace)?;
        eprintln!("[sync] staged {} sanitized files", files.len());
        Ok(())
    }

    /// Launches a long-running command inside the Tier 1 sandbox, streaming its
    /// output straight to the terminal (used by the interactive `run` path).
    #[cfg(unix)]
    fn spawn(
        &self,
        handle: &InstanceHandle,
        cmd: &str,
        env: &[(String, String)],
        cwd: &str,
    ) -> Result<(), String> {
        use std::os::unix::process::CommandExt;
        let (mut command, _workspace, _tmp) = build_sandbox_command(handle, cmd, env, cwd)?;
        // Inherit stdio so the guest command's logs stream to the terminal.
        command
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .process_group(0);
        let mut child = command
            .spawn()
            .map_err(|e| format!("launch Tier 1 sandbox ({}): {e}", self.id()))?;
        let pid = child.id();
        self.pids.lock().unwrap().insert(handle.id.clone(), pid);
        // Reap in the background; `stop` still kills the process group by pid.
        thread::spawn(move || {
            let _ = child.wait();
        });
        Ok(())
    }

    #[cfg(unix)]
    fn exec(
        &self,
        handle: &InstanceHandle,
        cmd: &str,
        env: &[(String, String)],
        cwd: &str,
    ) -> Result<ExecResult, String> {
        use std::os::unix::process::CommandExt;
        let (mut command, _workspace, _tmp) = build_sandbox_command(handle, cmd, env, cwd)?;
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);
        let child = command
            .spawn()
            .map_err(|e| format!("launch Tier 1 sandbox ({}): {e}", self.id()))?;
        self.pids
            .lock()
            .unwrap()
            .insert(handle.id.clone(), child.id());
        let output = child
            .wait_with_output()
            .map_err(|e| format!("wait for Tier 1 sandbox ({}): {e}", self.id()))?;
        self.pids.lock().unwrap().remove(&handle.id);
        Ok(ExecResult {
            exit_code: output.status.code().unwrap_or(1),
            stdout: output.stdout,
            stderr: output.stderr,
        })
    }

    #[cfg(not(unix))]
    fn exec(
        &self,
        _handle: &InstanceHandle,
        _cmd: &str,
        _env: &[(String, String)],
        _cwd: &str,
    ) -> Result<ExecResult, String> {
        Err("Tier 1 lite backend requires a Unix host".into())
    }

    fn bridge_port(
        &self,
        _handle: &InstanceHandle,
        guest_port: u16,
        host_stream: TcpStream,
    ) -> Result<(), String> {
        if cfg!(target_os = "linux") {
            return Err(
                "Tier 1 bwrap on Linux runs with --unshare-net (offline); port forwarding requires --tier linux".into(),
            );
        }
        let guest = TcpStream::connect((Ipv4Addr::LOCALHOST, guest_port))
            .map_err(|e| format!("connect guest :{guest_port}: {e}"))?;
        bridge_streams(host_stream, guest);
        Ok(())
    }

    fn pause_snapshot(&self, handle: &InstanceHandle, path: &Path) -> Result<SnapshotMeta, String> {
        let workspace = PathBuf::from(
            handle
                .meta
                .get("workspace")
                .ok_or("missing workspace path")?,
        );
        let archive = archive_dir(&workspace)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(path, archive).map_err(|e| e.to_string())?;
        Ok(SnapshotMeta {
            id: format!("{}-snap", handle.id),
            path: path.to_path_buf(),
            created_at: now_iso8601(),
            parent: None,
            source_vm: handle.id.clone(),
        })
    }

    fn restore_snapshot(&self, snap: &SnapshotMeta, new_id: &str) -> Result<InstanceHandle, String> {
        let archive = fs::read(&snap.path).map_err(|e| e.to_string())?;
        let workdir = state_root()?.join(new_id);
        let root = workdir.join("sandbox");
        let workspace = root.join("workspace");
        fs::create_dir_all(&workspace).map_err(|e| e.to_string())?;
        let files = extract_safely(&archive, &workspace)?;
        let home = home_dir().unwrap_or_else(|_| PathBuf::from("/tmp"));
        let profile_path = workdir.join("sandbox.sb");
        fs::write(
            &profile_path,
            Self::generate_profile(&root, &home, None, NetMode::None),
        )
        .map_err(|e| e.to_string())?;
        let mut meta = BTreeMap::new();
        meta.insert("workspace".into(), workspace.display().to_string());
        meta.insert("profile".into(), profile_path.display().to_string());
        meta.insert("restored_from".into(), snap.id.clone());
        let _ = files.len();
        Ok(InstanceHandle {
            id: new_id.to_string(),
            backend: self.id().into(),
            workdir,
            vm_name: None,
            pid: None,
            guest_ip: None,
            meta,
        })
    }

    fn stop(&self, handle: &InstanceHandle) -> Result<(), String> {
        if let Some(pid) = self.pids.lock().unwrap().remove(&handle.id) {
            #[cfg(unix)]
            {
                let _ = Command::new("kill")
                    .args(["-TERM", &format!("-{pid}")])
                    .status();
            }
        }
        Ok(())
    }

    fn destroy(&self, handle: &InstanceHandle) -> Result<(), String> {
        self.stop(handle)?;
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

    #[test]
    fn seatbelt_profile_denies_credentials_and_allows_only_proxy() {
        let dir = std::env::temp_dir().join("bb-sb-profile-test");
        let profile = SeatbeltBackend::generate_profile(
            &dir,
            Path::new("/Users/alice"),
            Some(43210),
            NetMode::Allowlist,
        );
        assert!(profile.starts_with("(version 1)\n(deny default)"));
        assert!(profile.contains("(deny file-read* (subpath \"/Users/alice/.ssh\"))"));
        assert!(profile.contains("(deny file-read* (subpath \"/Users/alice/.aws\"))"));
        assert!(profile.contains("(deny network-outbound)"));
        assert!(profile.contains("127.0.0.1:43210"));
        let offline = SeatbeltBackend::generate_profile(
            &dir,
            Path::new("/Users/alice"),
            Some(43210),
            NetMode::None,
        );
        assert!(!offline.contains("127.0.0.1:43210"));
    }
    #[test]
    fn sandbox_cwd_keeps_paths_inside_the_workspace() {
        let ws = Path::new("/tmp/burnbox-run/sandbox/workspace");
        assert_eq!(sandbox_cwd(ws, "/workspace"), ws);
        assert_eq!(sandbox_cwd(ws, "/workspace/app"), ws.join("app"));
        assert_eq!(sandbox_cwd(ws, "."), ws);
        assert_eq!(sandbox_cwd(ws, ""), ws);
        assert_eq!(sandbox_cwd(ws, "app"), ws.join("app"));
        // A caller-supplied absolute path must never escape the workspace.
        assert_eq!(sandbox_cwd(ws, "/etc"), ws.join("etc"));
        assert_eq!(sandbox_cwd(ws, "/"), ws);
    }
}
