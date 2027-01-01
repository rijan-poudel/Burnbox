//! Apple `container` CLI driver for offline Linux VMs.
//!
//! Apple container runs each OCI container in its own lightweight VM on
//! Apple Silicon macOS 26+.  Burnbox uses `--network none`: Apple's default
//! vmnet network is not a Softnet-equivalent egress boundary, and its
//! `--internal` network must not be used to claim LAN/metadata isolation.
//! Consequently this driver deliberately supports offline, one-way-sync,
//! exec-only workloads.  Use the Tart backend for allowlist/NAT egress and
//! localhost port forwarding.
//!
//! No command in this module installs software, starts the system service, or
//! invokes sudo.  `burnbox setup --yes` is the only place that may mutate the
//! host; read-only run/audit/doctor paths only probe the CLI.

use crate::seatbelt::state_root;
use crate::traits::{ExecResult, GuestTransport, HypervisorBackend, InstanceHandle, SnapshotMeta};
use burnbox_core::procstream::ExecStream;
use burnbox_core::types::{
    BackendCaps, NetMode, PrereqReport, SandboxSpec, Tier,
};
use burnbox_core::util::{now_iso8601, Json};
use burnbox_core::Config;
use burnbox_safety::safefs::remove_under;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Write;
use std::net::{IpAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub const CONTAINER_INSTALL_CMD: &str =
    "install Apple container from https://github.com/apple/container/releases, then run `burnbox setup --backend container --yes` while online";

const KEEP_ALIVE: &str = "while :; do sleep 3600; done";
const GUEST_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

fn which_path(bin: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path)
            .map(|dir| dir.join(bin))
            .find(|candidate| candidate.is_file())
    })
}

/// Parses the major component of a `sw_vers` product version.
pub fn macos_major(version: &str) -> Option<u32> {
    version
        .trim()
        .split('.')
        .next()?
        .parse::<u32>()
        .ok()
}

fn host_macos_version() -> Option<String> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    let out = Command::new("sw_vers")
        .args(["-productVersion"])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let version = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!version.is_empty()).then_some(version)
}

/// True only on the platform Apple container supports.
pub fn host_supports_container() -> bool {
    cfg!(target_os = "macos")
        && matches!(std::env::consts::ARCH, "aarch64" | "arm64")
        && host_macos_version()
            .as_deref()
            .and_then(macos_major)
            .is_some_and(|major| major >= 26)
}

fn output_error(program: &str, args: &[String], out: &Output) -> String {
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    format!(
        "'{} {}' failed ({}): {}",
        program,
        args.join(" "),
        out.status,
        if stderr.is_empty() {
            if stdout.is_empty() {
                "no output".to_string()
            } else {
                stdout
            }
        } else {
            stderr
        }
    )
}

fn spawn_output(program: &str, args: &[String], stdin: Option<&[u8]>) -> Result<Output, String> {
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|e| format!("launch '{program}': {e}"))?;
    if let (Some(data), Some(mut pipe)) = (stdin, child.stdin.take()) {
        pipe.write_all(data)
            .map_err(|e| format!("pipe stdin to '{program}': {e}"))?;
    }
    child
        .wait_with_output()
        .map_err(|e| format!("wait for '{program}': {e}"))
}

fn run_cmd(args: &[String]) -> Result<String, String> {
    let out = spawn_output("container", args, None)?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        Err(output_error("container", args, &out))
    }
}

fn args(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

fn is_missing_error(error: &str) -> bool {
    let lower = error.to_ascii_lowercase();
    lower.contains("not found")
        || lower.contains("does not exist")
        || lower.contains("no such")
        || lower.contains("unknown container")
}

/// Probe without starting the service.  A stopped service is not healthy and
/// `auto` must fall back to Tart rather than silently changing the requested
/// backend to process-level Seatbelt.
pub fn container_health() -> Result<(), String> {
    if !host_supports_container() {
        return Err(
            "Apple container requires Apple Silicon macOS 26 or later".to_string(),
        );
    }
    if which_path("container").is_none() {
        return Err(format!("container CLI not found; {CONTAINER_INSTALL_CMD}"));
    }
    let out = spawn_output("container", &args(&["system", "status"]), None)?;
    if !out.status.success() {
        return Err(format!(
            "Apple container service is not healthy; run `burnbox setup --backend container --yes` while online: {}",
            output_error("container", &args(&["system", "status"]), &out)
        ));
    }
    Ok(())
}

pub fn container_ready() -> bool {
    container_health().is_ok()
}

/// The subset of Apple's read-only system status that is needed for an
/// offline preflight. In particular, use the daemon's reported app root rather
/// than reconstructing it: `CONTAINER_APP_ROOT` may have moved the kernels and
/// configuration away from the usual per-user directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerSystemInfo {
    pub app_root: PathBuf,
    pub install_root: PathBuf,
    pub architecture: String,
}

/// Local dependencies which Apple container needs before `create` can be
/// guaranteed not to fetch anything. Image inspection is used only as a local
/// lookup by exact reference; its JSON output is deliberately not used because
/// Apple hides infrastructure images from that output. The command's exit
/// status remains the presence oracle: a present init image can produce an
/// empty array (or no output on older CLI versions), while an absent image
/// produces a not-found error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerDependencyReport {
    pub system: ContainerSystemInfo,
    pub base_image: String,
    pub init_image: String,
    pub kernel_path: PathBuf,
    pub base_image_present: bool,
    pub init_image_present: bool,
    pub kernel_present: bool,
}

impl ContainerDependencyReport {
    pub fn ready(&self) -> bool {
        self.base_image_present && self.init_image_present && self.kernel_present
    }

    pub fn missing(&self) -> Vec<String> {
        let mut missing = Vec::new();
        if !self.base_image_present {
            missing.push(format!("local OCI image '{}'", self.base_image));
        }
        if !self.init_image_present {
            missing.push(format!("configured init image '{}'", self.init_image));
        }
        if !self.kernel_present {
            missing.push(format!("default kernel '{}'", self.kernel_path.display()));
        }
        missing
    }
}

fn command_json(args: &[String]) -> Result<Json, String> {
    let out = spawn_output("container", args, None)?;
    if !out.status.success() {
        return Err(output_error("container", args, &out));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Json::parse(text.trim()).map_err(|e| format!("invalid container JSON response: {e}"))
}

/// Reads `container system status --format json` without starting a service or
/// container. Apple 1.8 reports `paths.appRoot`, `paths.installRoot`, and
/// `host.architecture` in this payload.
pub fn container_system_info() -> Result<ContainerSystemInfo, String> {
    let value = command_json(&args(&["system", "status", "--format", "json"]))?;
    let paths = value
        .get("paths")
        .ok_or("container system status did not report paths")?;
    let app_root = paths
        .get("appRoot")
        .and_then(Json::as_str)
        .filter(|p| !p.is_empty())
        .ok_or("container system status did not report paths.appRoot")?;
    let install_root = paths
        .get("installRoot")
        .and_then(Json::as_str)
        .filter(|p| !p.is_empty())
        .ok_or("container system status did not report paths.installRoot")?;
    let architecture = value
        .get("host")
        .and_then(|host| host.get("architecture"))
        .and_then(Json::as_str)
        .filter(|a| !a.is_empty())
        .unwrap_or(std::env::consts::ARCH)
        .to_string();
    Ok(ContainerSystemInfo {
        app_root: PathBuf::from(app_root),
        install_root: PathBuf::from(install_root),
        architecture,
    })
}

/// Apple's default kernel is a symlink named for the guest architecture under
/// `<app-root>/kernels`, not under Burnbox's state directory.
pub fn container_default_kernel_path(
    app_root: &Path,
    architecture: &str,
) -> Result<PathBuf, String> {
    let architecture = match architecture {
        "arm64" | "aarch64" => "arm64",
        "amd64" | "x86_64" => "amd64",
        other => {
            return Err(format!(
                "unsupported Apple container guest architecture '{other}'"
            ))
        }
    };
    Ok(app_root
        .join("kernels")
        .join(format!("default.kernel-{architecture}")))
}

/// Reads Apple's effective system configuration, including its versioned
/// default init image. This avoids guessing `vminit` tags from the CLI release
/// number and also honors a user-configured `[vminit] image`.
fn container_system_properties() -> Result<Json, String> {
    command_json(&args(&[
        "system",
        "property",
        "list",
        "--format",
        "json",
    ]))
}

fn image_present(image: &str) -> Result<bool, String> {
    if !valid_image(image) {
        return Err(format!("invalid OCI image reference '{image}'"));
    }
    // Do not parse inspect's stdout. Apple filters configured vminit/builder
    // images from the rendered JSON (and older versions can print nothing),
    // but a present image still exits successfully; only a not-found error
    // means absence. Other failures stay errors so preflight fails closed.
    match run_cmd(&args(&["image", "inspect", image])) {
        Ok(_) => Ok(true),
        Err(e) if is_missing_error(&e) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Performs the complete local dependency check used by run/audit/doctor and
/// by container creation. Missing images are reported as missing, while service
/// or malformed-response errors remain errors rather than being treated as an
/// empty installation.
pub fn container_dependencies(base_image: &str) -> Result<ContainerDependencyReport, String> {
    if !valid_image(base_image) {
        return Err(format!("invalid OCI image reference '{base_image}'"));
    }
    let system = container_system_info()?;
    let properties = container_system_properties().map_err(|e| {
        format!("could not read Apple container system properties: {e}")
    })?;
    let init_image = properties
        .get("vminit")
        .and_then(|vminit| vminit.get("image"))
        .and_then(Json::as_str)
        .filter(|image| !image.is_empty())
        .ok_or("Apple container did not report its configured vminit image")?
        .to_string();
    if !valid_image(&init_image) {
        return Err(format!("invalid configured init image '{init_image}'"));
    }
    let kernel_path = container_default_kernel_path(&system.app_root, &system.architecture)?;
    let kernel_present = match fs::metadata(&kernel_path) {
        Ok(metadata) => metadata.is_file(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(format!("inspect {}: {e}", kernel_path.display())),
    };
    let base_image_present = image_present(base_image)?;
    let init_image_present = image_present(&init_image)?;
    Ok(ContainerDependencyReport {
        system,
        base_image: base_image.to_string(),
        init_image,
        kernel_path,
        base_image_present,
        init_image_present,
        kernel_present,
    })
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn valid_image(image: &str) -> bool {
    !image.is_empty()
        && !image.starts_with('-')
        && !image.chars().any(char::is_whitespace)
        && !image.contains('\0')
}

/// Only Burnbox-owned names may ever be stopped or deleted.  This is broader
/// than the Tart base-image check and prevents a crafted manifest from naming
/// an unrelated user container.
pub fn is_protected_container(name: &str, config: &Config) -> bool {
    !valid_name(name)
        || !name.starts_with("burnbox-")
        || name.starts_with("burnbox-base-")
        || name == config.images.linux_base
        || name == config.images.macos_base
        || name == config.images.container_base
}

/// Stops and deletes one Burnbox-owned container.  Missing containers are
/// idempotent; service/permission failures are returned so a manifest can be
/// retained for a later `burnbox gc` retry.
pub fn stop_and_delete_with_config(name: &str, config: &Config) -> Result<(), String> {
    if is_protected_container(name, config) {
        return Err(format!("refusing to delete protected container '{name}'"));
    }
    match run_cmd(&args(&["stop", name])) {
        Ok(_) => {}
        Err(e) if is_missing_error(&e) => return Ok(()),
        Err(e) => return Err(e),
    }
    match run_cmd(&args(&["delete", name])) {
        Ok(_) => Ok(()),
        Err(e) if is_missing_error(&e) => Ok(()),
        Err(e) => Err(e),
    }
}

pub fn stop_and_delete(name: &str) -> Result<(), String> {
    stop_and_delete_with_config(name, &Config::builtin())
}

/// Checks that the OCI image is already local.  Apple container may pull a
/// missing image during `create`; Burnbox deliberately probes first so an
/// offline run never unexpectedly fetches from a registry.
pub fn container_image_installed(image: &str) -> bool {
    image_present(image).unwrap_or(false)
}

/// Read-only liveness probe for GC/warm-pool inspection.  It never starts the
/// API service or a container.
pub fn container_alive(name: &str) -> bool {
    valid_name(name)
        && run_cmd(&args(&["exec", name, "/bin/sh", "-c", "true"])).is_ok()
}

fn guest_cwd(cwd: &str) -> Result<String, String> {
    let cwd = cwd.trim();
    let path = if cwd.is_empty() || cwd == "." || cwd == "/workspace" {
        "/workspace".to_string()
    } else if let Some(rest) = cwd.strip_prefix("/workspace/") {
        format!("/workspace/{rest}")
    } else if cwd == "/" {
        "/".to_string()
    } else if let Some(rest) = cwd.strip_prefix('/') {
        format!("/{rest}")
    } else {
        format!("/workspace/{cwd}")
    };
    if path.split('/').any(|part| part == "..") {
        return Err(format!("guest working directory escapes the workspace: '{cwd}'"));
    }
    Ok(path)
}

fn validate_env(env: &[(String, String)]) -> Result<(), String> {
    for (key, value) in env {
        if key.is_empty()
            || key.contains('=')
            || key.chars().any(char::is_whitespace)
            || value.contains('\0')
        {
            return Err(format!("unsafe guest environment entry '{key}'"));
        }
    }
    Ok(())
}

/// Builds argv for `container exec`.  The guest command starts with `env -i`,
/// so image Config.Env and host environment variables cannot leak into an
/// exec.  All values remain separate argv entries; no host shell is involved.
fn exec_args(
    container: &str,
    cmd: &str,
    env: &[(String, String)],
    cwd: &str,
    interactive: bool,
) -> Result<Vec<String>, String> {
    validate_env(env)?;
    let mut out = vec!["exec".to_string()];
    if interactive {
        out.push("-i".into());
    }
    out.push("--workdir".into());
    out.push(guest_cwd(cwd)?);
    out.push(container.to_string());
    out.push("/usr/bin/env".into());
    out.push("-i".into());
    out.push(format!("PATH={GUEST_PATH}"));
    out.push("HOME=/workspace".into());
    out.push("TMPDIR=/tmp".into());
    for (key, value) in env {
        out.push(format!("{key}={value}"));
    }
    out.push("/bin/sh".into());
    out.push("-c".into());
    out.push(cmd.to_string());
    Ok(out)
}

fn validate_offline_spec(spec: &SandboxSpec) -> Result<(), String> {
    if spec.tier != Tier::Linux {
        return Err("Apple container backend supports only --tier linux".into());
    }
    if spec.net_mode != NetMode::None {
        return Err(
            "Apple container backend currently supports only --net none; use --backend tart for filtered egress"
                .into(),
        );
    }
    if spec.open_browser || !spec.ports.is_empty() {
        return Err(
            "Apple container offline mode cannot provide --open or port forwarding; use --backend tart"
                .into(),
        );
    }
    Ok(())
}

fn create_args(name: &str, image: &str, spec: &SandboxSpec) -> Result<Vec<String>, String> {
    if !valid_name(name) || !valid_image(image) {
        return Err("invalid Apple container name or image reference".into());
    }
    validate_offline_spec(spec)?;
    Ok(vec![
        "create".into(),
        "--name".into(),
        name.into(),
        "--network".into(),
        "none".into(),
        "--no-dns".into(),
        "--init".into(),
        "--cpus".into(),
        spec.max_cpus.to_string(),
        "--memory".into(),
        spec.max_mem.clone(),
        "--entrypoint".into(),
        "/bin/sh".into(),
        image.into(),
        "-c".into(),
        KEEP_ALIVE.into(),
    ])
}

#[derive(Debug, Default)]
pub struct ContainerBackend {
    /// Foreground `container exec` children used by `spawn`.
    spawned: Arc<Mutex<HashMap<String, u32>>>,
}

impl ContainerBackend {
    pub fn new() -> Self {
        Self::default()
    }

    fn name(&self, id: &str) -> String {
        format!("burnbox-{id}")
    }

    fn kill_spawned(&self, id: &str) {
        if let Some(pid) = self.spawned.lock().unwrap().remove(id) {
            let group = format!("-{pid}");
            let _ = Command::new("kill")
                .args(["-TERM", &group])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            let _ = Command::new("kill")
                .args(["-TERM", &pid.to_string()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }

    fn wait_ready(&self, name: &str) -> Result<(), String> {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            match run_cmd(&args(&["exec", name, "/bin/sh", "-c", "true"])) {
                Ok(_) => return Ok(()),
                Err(e) if Instant::now() >= deadline => {
                    return Err(format!(
                        "Apple container '{name}' did not become ready: {e}"
                    ));
                }
                Err(_) => thread::sleep(Duration::from_millis(250)),
            }
        }
    }
}

fn snapshot_image_name(id: &str) -> Result<String, String> {
    if !valid_name(id) {
        return Err("invalid snapshot identifier".into());
    }
    Ok(format!("burnbox-snapshot-{id}:latest"))
}

impl HypervisorBackend for ContainerBackend {
    fn id(&self) -> &'static str {
        "container"
    }

    fn caps(&self) -> BackendCaps {
        BackendCaps {
            gpu: false,
            balloon: false,
            // OCI archive restore is not an atomic VM snapshot.
            snapshots: false,
            nested_virt: false,
            gui: false,
            clipboard: false,
            auto_localhost: false,
            kernel_isolation: true,
            // Never claim Softnet-equivalent LAN/metadata filtering.
            egress_filter: false,
            offline_filter: true,
        }
    }

    fn check_prereqs(&self, spec: &SandboxSpec, config: &Config) -> PrereqReport {
        if spec.tier != Tier::Linux {
            return PrereqReport::fail(
                "Apple container supports Linux tier only",
                "use --tier linux --backend container, or --backend tart for macOS VMs",
            );
        }
        if spec.net_mode != NetMode::None {
            return PrereqReport::fail(
                "Apple container filtered egress is not available",
                "use --net none --backend container for offline exec, or --backend tart for allowlist/NAT + Softnet; auto will not select container for networked runs",
            );
        }
        if let Err(e) = validate_offline_spec(spec) {
            return PrereqReport::fail("Apple container offline-only request", e);
        }
        if !host_supports_container() {
            return PrereqReport::fail(
                "Apple container requires Apple Silicon macOS 26+",
                "use --backend tart on this host, or install Apple container on a supported Mac",
            );
        }
        if which_path("container").is_none() {
            return PrereqReport::fail(
                "container CLI",
                format!("{CONTAINER_INSTALL_CMD}; then run `burnbox setup --backend container --yes`"),
            );
        }
        if let Err(e) = container_health() {
            return PrereqReport::fail("Apple container service", e);
        }
        match container_dependencies(&config.images.container_base) {
            Ok(dependencies) if dependencies.ready() => {
                let mut report = PrereqReport::ready();
                report.warnings.push(
                    "offline exec only: --open and port forwarding require --backend tart; --network none and --no-dns are not a host-wide offline proof".into(),
                );
                report
            }
            Ok(dependencies) => {
                let missing = dependencies.missing();
                PrereqReport {
                    ok: false,
                    hints: vec![format!(
                        "run `burnbox setup --backend container --yes` while online to install the missing local dependencies: {}",
                        missing.join("; ")
                    )],
                    missing,
                    warnings: Vec::new(),
                }
            }
            Err(e) => PrereqReport::fail(
                "Apple container offline dependencies could not be verified",
                format!("{e}; run `burnbox setup --backend container --yes` while online"),
            ),
        }
    }

    fn create_instance(
        &self,
        spec: &SandboxSpec,
        config: &Config,
    ) -> Result<InstanceHandle, String> {
        let name = self.name(&spec.id);
        if is_protected_container(&name, config) {
            return Err(format!("refusing to create protected container '{name}'"));
        }
        // `container create` fetches both the requested image and its init
        // image when either is absent. Check all local dependencies first;
        // a successful base-image inspect alone is not an offline guarantee.
        let dependencies = container_dependencies(&config.images.container_base).map_err(|e| {
            format!("Apple container offline preflight failed: {e}; run `burnbox setup --backend container --yes` while online")
        })?;
        if !dependencies.ready() {
            return Err(format!(
                "Apple container offline dependencies are missing: {}; run `burnbox setup --backend container --yes` while online",
                dependencies.missing().join("; ")
            ));
        }
        fs::create_dir_all(&spec.workdir).map_err(|e| e.to_string())?;
        let argv = create_args(&name, &config.images.container_base, spec)?;
        run_cmd(&argv)?;
        let mut meta = BTreeMap::new();
        meta.insert("workspace".into(), "/workspace".into());
        meta.insert("base_image".into(), config.images.container_base.clone());
        Ok(InstanceHandle {
            id: spec.id.clone(),
            backend: self.id().into(),
            workdir: spec.workdir.clone(),
            vm_name: Some(name),
            pid: None,
            guest_ip: None,
            meta,
        })
    }

    fn start(
        &self,
        handle: &InstanceHandle,
        spec: &SandboxSpec,
    ) -> Result<GuestTransport, String> {
        if spec.net_mode != NetMode::None {
            return Err(
                "Apple container start refuses networked mode; use --backend tart".into(),
            );
        }
        let name = handle.vm_name.as_deref().ok_or("missing container name")?;
        if is_protected_container(name, &Config::builtin()) {
            return Err(format!("refusing to start protected container '{name}'"));
        }
        if !handle.meta.contains_key("warm_pool_id") {
            run_cmd(&args(&["start", name]))?;
        }
        self.wait_ready(name)?;
        Ok(GuestTransport {
            kind: "apple-container-offline-vm".into(),
            endpoint: format!("offline://{name}"),
        })
    }

    fn sync_in(&self, handle: &InstanceHandle, tar_bytes: &[u8]) -> Result<(), String> {
        let name = handle.vm_name.as_deref().ok_or("missing container name")?;
        let script = "mkdir -p /workspace && tar xf - -C /workspace";
        let argv = exec_args(name, script, &[], "/", true)?;
        let mut command = Command::new("container");
        command
            .args(&argv)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command
            .spawn()
            .map_err(|e| format!("launch container exec for sync: {e}"))?;
        let mut stdin = child.stdin.take().ok_or("no container stdin pipe")?;
        let payload = tar_bytes.to_vec();
        let writer = thread::spawn(move || {
            stdin.write_all(&payload).and_then(|_| stdin.flush())
        });
        let out = child
            .wait_with_output()
            .map_err(|e| format!("wait for container tar sync: {e}"))?;
        let write_result = writer
            .join()
            .map_err(|_| "container tar stdin writer panicked".to_string())?;
        if !out.status.success() {
            return Err(output_error("container", &argv, &out));
        }
        write_result.map_err(|e| format!("stream sanitized tar to container: {e}"))
    }

    fn exec(
        &self,
        handle: &InstanceHandle,
        cmd: &str,
        env: &[(String, String)],
        cwd: &str,
    ) -> Result<ExecResult, String> {
        let name = handle.vm_name.as_deref().ok_or("missing container name")?;
        let argv = exec_args(name, cmd, env, cwd, false)?;
        let out = spawn_output("container", &argv, None)?;
        Ok(ExecResult {
            exit_code: out.status.code().unwrap_or(1),
            stdout: out.stdout,
            stderr: out.stderr,
        })
    }

    fn spawn(
        &self,
        handle: &InstanceHandle,
        cmd: &str,
        env: &[(String, String)],
        cwd: &str,
    ) -> Result<(), String> {
        let name = handle.vm_name.as_deref().ok_or("missing container name")?;
        let argv = exec_args(name, cmd, env, cwd, false)?;
        let mut command = Command::new("container");
        command
            .args(&argv)
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        let mut child = command
            .spawn()
            .map_err(|e| format!("launch container exec '{name}': {e}"))?;
        let pid = child.id();
        self.spawned
            .lock()
            .unwrap()
            .insert(handle.id.clone(), pid);
        let id = handle.id.clone();
        let spawned = Arc::clone(&self.spawned);
        thread::spawn(move || {
            let _ = child.wait();
            spawned.lock().unwrap().remove(&id);
        });
        Ok(())
    }

    fn exec_stream(&self, handle: &InstanceHandle, cmd: &str) -> Result<ExecStream, String> {
        let name = handle.vm_name.as_deref().ok_or("missing container name")?;
        let argv = exec_args(name, cmd, &[], "/workspace", false)?;
        ExecStream::spawn("container", &argv, false)
            .map_err(|e| format!("container exec stream '{name}': {e}"))
    }

    fn listening_ports(&self, handle: &InstanceHandle) -> Result<Vec<u16>, String> {
        let name = handle.vm_name.as_deref().ok_or("missing container name")?;
        let argv = exec_args(
            name,
            "cat /proc/net/tcp /proc/net/tcp6 2>/dev/null",
            &[],
            "/",
            false,
        )?;
        let Ok(out) = run_cmd(&argv) else {
            return Ok(Vec::new());
        };
        Ok(burnbox_net::portwatch::parse_proc_net_tcp(
            &out,
            burnbox_net::DEFAULT_IGNORE_PORTS,
        ))
    }

    fn gateway_addr(&self, _handle: &InstanceHandle) -> Option<IpAddr> {
        // There is no NIC in --network none mode.  Do not invent a gateway or
        // bind a proxy listener that the guest cannot reach.
        None
    }

    fn bridge_port(
        &self,
        _handle: &InstanceHandle,
        _guest_port: u16,
        _host_stream: TcpStream,
    ) -> Result<(), String> {
        Err("Apple container offline mode has no guest NIC for port forwarding; use --backend tart".into())
    }

    fn export_archive(&self, handle: &InstanceHandle, destination: &Path) -> Result<(), String> {
        let name = handle.vm_name.as_deref().ok_or("missing container name")?;
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let output = destination.display().to_string();
        // Unlike `container exec tar`, this asks Apple's own runtime for a
        // snapshot and reports export failures instead of returning an empty or
        // stale workspace. The archive contains the rootfs; the CLI caller
        // selects only /workspace before materializing it on the host.
        run_cmd(&args(&["export", "-o", output.as_str(), name]))?;
        let len = fs::metadata(destination)
            .map_err(|e| format!("container export did not create {}: {e}", destination.display()))?
            .len();
        if len == 0 {
            return Err(format!("container export created an empty archive: {}", destination.display()));
        }
        Ok(())
    }

    fn pause_snapshot(&self, handle: &InstanceHandle, path: &Path) -> Result<SnapshotMeta, String> {
        let name = handle.vm_name.as_deref().ok_or("missing container name")?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        // Apple container has no top-level `import` command in its current
        // CLI.  Commit to a private OCI image, then save that image as an
        // archive; restore uses `image load`, not a fictitious `import`.
        let snapshot_id = format!("{}-snap", handle.id);
        let image = snapshot_image_name(&snapshot_id)?;
        run_cmd(&args(&["commit", name, image.as_str()]))?;
        let output = path.display().to_string();
        run_cmd(&args(&[
            "image",
            "save",
            "-o",
            output.as_str(),
            image.as_str(),
        ]))?;
        // The archive is self-contained.  Best-effort cleanup avoids leaving
        // a second named image behind; a failed cleanup does not invalidate
        // the successfully written archive.
        let _ = run_cmd(&args(&["image", "delete", image.as_str()]));
        Ok(SnapshotMeta {
            id: snapshot_id,
            path: path.to_path_buf(),
            created_at: now_iso8601(),
            parent: None,
            source_vm: name.to_string(),
        })
    }

    fn restore_snapshot(&self, snap: &SnapshotMeta, new_id: &str) -> Result<InstanceHandle, String> {
        let name = self.name(new_id);
        if !valid_name(&name) || !valid_name(new_id) {
            return Err("invalid restored container name".into());
        }
        let image = format!("burnbox-restore-{new_id}:latest");
        if !valid_image(&image) {
            return Err("invalid restored image reference".into());
        }
        let archive = snap.path.display().to_string();
        run_cmd(&args(&[
            "image",
            "load",
            "-i",
            archive.as_str(),
        ]))?;
        // `image load` restores the archive's original image reference.  Tag
        // it to the private name used by create_args when the archive did not
        // preserve that reference (some container releases normalize it).
        let source_image = snapshot_image_name(&snap.id)?;
        run_cmd(&args(&["image", "tag", source_image.as_str(), image.as_str()]))?;
        let mut spec = burnbox_core::build_spec(
            new_id.into(),
            PathBuf::new(),
            Tier::Linux,
            burnbox_core::types::Profile::Agent,
            &Config::builtin(),
            Some(NetMode::None),
            vec![],
            vec![],
            false,
            Some(false),
            None,
            None,
            None,
            vec![],
            false,
            false,
            false,
            false,
            false,
            false,
            vec![],
            None,
            None,
        );
        spec.open_browser = false;
        spec.ports.clear();
        let argv = create_args(&name, &image, &spec)?;
        run_cmd(&argv)?;
        let workdir = state_root()?.join(new_id);
        fs::create_dir_all(&workdir).map_err(|e| e.to_string())?;
        let mut meta = BTreeMap::new();
        meta.insert("workspace".into(), "/workspace".into());
        meta.insert("restored_from".into(), snap.id.clone());
        Ok(InstanceHandle {
            id: new_id.into(),
            backend: self.id().into(),
            workdir,
            vm_name: Some(name),
            pid: None,
            guest_ip: None,
            meta,
        })
    }

    fn stop(&self, handle: &InstanceHandle) -> Result<(), String> {
        self.kill_spawned(&handle.id);
        if let Some(name) = &handle.vm_name {
            match run_cmd(&args(&["stop", name])) {
                Ok(_) => {}
                Err(e) if is_missing_error(&e) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn destroy(&self, handle: &InstanceHandle) -> Result<(), String> {
        self.kill_spawned(&handle.id);
        if let Some(name) = &handle.vm_name {
            stop_and_delete(name)?;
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
    use burnbox_core::types::Profile;

    fn spec() -> SandboxSpec {
        burnbox_core::build_spec(
            "bb-container-test".into(),
            PathBuf::from("."),
            Tier::Linux,
            Profile::Web,
            &Config::builtin(),
            Some(NetMode::None),
            vec![],
            vec![],
            false,
            Some(false),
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
            None,
            None,
        )
    }

    #[test]
    fn parses_macos_major_versions() {
        assert_eq!(macos_major("26"), Some(26));
        assert_eq!(macos_major("27.3.1"), Some(27));
        assert_eq!(macos_major("26C91"), None);
        assert_eq!(macos_major(""), None);
    }

    #[test]
    fn container_create_is_offline_and_has_no_host_mounts() {
        let argv = create_args("burnbox-bb-container-test", "ubuntu:24.04", &spec()).unwrap();
        assert!(argv
            .windows(2)
            .any(|w| w[0] == "--network" && w[1] == "none"));
        assert!(argv.contains(&"--no-dns".into()));
        assert!(argv.contains(&"--init".into()));
        assert!(!argv.iter().any(|a| a == "--volume" || a == "--mount" || a == "--ssh"));
        assert!(argv.contains(&"--memory".into()));
    }

    #[test]
    fn exec_uses_clean_guest_environment_and_argv_not_host_shell() {
        let argv = exec_args(
            "burnbox-test",
            "echo hi",
            &[("TZ".into(), "UTC".into())],
            "/workspace",
            false,
        )
        .unwrap();
        let env = argv.iter().position(|a| a == "/usr/bin/env").unwrap();
        assert_eq!(argv[env + 1], "-i");
        assert!(argv.contains(&"TZ=UTC".into()));
        assert_eq!(argv.last().map(String::as_str), Some("echo hi"));
        assert!(!argv.contains(&"HTTP_PROXY=http://secret".into()));
    }

    #[test]
    fn workspace_traversal_is_rejected() {
        assert!(guest_cwd("../outside").is_err());
        assert!(guest_cwd("/workspace/../../outside").is_err());
        assert_eq!(guest_cwd("app").unwrap(), "/workspace/app");
    }

    #[test]
    fn only_burnbox_owned_names_can_be_deleted() {
        let config = Config::builtin();
        assert!(is_protected_container("other-container", &config));
        assert!(is_protected_container("burnbox-base-linux", &config));
        assert!(!is_protected_container("burnbox-bb-123", &config));
    }

    #[test]
    fn selection_type_has_an_explicit_future_libkrun_value() {
        assert_eq!(
            "libkrun"
                .parse::<burnbox_core::types::BackendSelection>()
                .unwrap(),
            burnbox_core::types::BackendSelection::Libkrun
        );
        assert!("bogus"
            .parse::<burnbox_core::types::BackendSelection>()
            .is_err());
    }

    #[test]
    fn json_codec_remains_available_for_inspect_fallbacks() {
        // Keep this module's std-only JSON dependency exercised without
        // relying on a particular Apple inspect schema.
        let value = burnbox_core::util::Json::parse("{\"state\":\"running\"}").unwrap();
        assert_eq!(
            value.get("state").and_then(burnbox_core::util::Json::as_str),
            Some("running")
        );
    }

    #[cfg(unix)]
    #[test]
    fn fake_container_cli_exercises_the_real_lifecycle_without_host_mutation() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::Mutex;

        static ENV_LOCK: Mutex<()> = Mutex::new(());
        let _guard = ENV_LOCK.lock().unwrap();
        let root = std::env::temp_dir().join(format!(
            "bb-container-shim-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let bin = root.join("bin");
        fs::create_dir_all(&bin).unwrap();
        let log = root.join("argv.log");
        let shim = bin.join("container");
        fs::write(
            &shim,
            r#"#!/bin/sh
printf '%s\n' "$*" >> "$BURNBOX_TEST_CONTAINER_LOG"
case "$1" in
  system)
    case "$2" in
      status)
        printf '%s\n' "{\"paths\":{\"appRoot\":\"$BURNBOX_TEST_CONTAINER_APP_ROOT\",\"installRoot\":\"$BURNBOX_TEST_CONTAINER_APP_ROOT/install\"},\"host\":{\"architecture\":\"arm64\"}}"
        ;;
      property)
        printf '%s\n' '{"vminit":{"image":"vminit:test"}}'
        ;;
    esac
    ;;
  image)
    if [ "$2" = "inspect" ]; then
      if [ "$3" = "${BURNBOX_TEST_MISSING_IMAGE:-}" ]; then
        printf 'image %s not found locally\n' "$3" >&2
        exit 1
      fi
      if [ "$3" = "vminit:test" ]; then
        if [ "${BURNBOX_TEST_EMPTY_INSPECT:-}" = "1" ]; then
          exit 0
        fi
        printf '[]\n'
      else
        printf '[{"image":"%s"}]\n' "$3"
      fi
    fi
    ;;
  exec) cat >/dev/null ;;
  export)
    output=
    while [ "$#" -gt 0 ]; do
      if [ "$1" = "-o" ]; then
        shift
        output=$1
      fi
      shift
    done
    if [ -n "$output" ]; then printf 'fake-archive' > "$output"; fi
    ;;
esac
	exit 0
"#,
        )
        .unwrap();
        fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).unwrap();

        let app_root = root.join("app-root");
        fs::create_dir_all(app_root.join("kernels")).unwrap();
        fs::write(app_root.join("kernels/default.kernel-arm64"), b"kernel").unwrap();

        let old_path = std::env::var_os("PATH");
        let old_home = std::env::var_os("BURNBOX_HOME");
        let old_log = std::env::var_os("BURNBOX_TEST_CONTAINER_LOG");
        let old_app_root = std::env::var_os("BURNBOX_TEST_CONTAINER_APP_ROOT");
        let old_empty_inspect = std::env::var_os("BURNBOX_TEST_EMPTY_INSPECT");
        let old_missing_image = std::env::var_os("BURNBOX_TEST_MISSING_IMAGE");
        let inherited_path = old_path.as_deref().unwrap_or_default();
        std::env::set_var(
            "PATH",
            format!("{}:{}", bin.display(), inherited_path.to_string_lossy()),
        );
        std::env::set_var("BURNBOX_HOME", root.join("home"));
        std::env::set_var("BURNBOX_TEST_CONTAINER_LOG", &log);
        std::env::set_var("BURNBOX_TEST_CONTAINER_APP_ROOT", &app_root);
        std::env::remove_var("BURNBOX_TEST_EMPTY_INSPECT");
        std::env::remove_var("BURNBOX_TEST_MISSING_IMAGE");

        let config = Config::builtin();
        let base_image = config.images.container_base.clone();
        // Apple hides the init image from inspect's rendered JSON. A
        // successful empty array must still count as present.
        let report = container_dependencies(&base_image).unwrap();
        assert!(report.ready(), "{report:?}");
        assert!(report.init_image_present);
        std::env::set_var("BURNBOX_TEST_EMPTY_INSPECT", "1");
        let report = container_dependencies(&base_image).unwrap();
        assert!(report.ready(), "older CLI empty output: {report:?}");
        std::env::remove_var("BURNBOX_TEST_EMPTY_INSPECT");

        // A not-found inspect response means missing, separately for the base
        // image and the filtered infrastructure image.
        std::env::set_var("BURNBOX_TEST_MISSING_IMAGE", &base_image);
        let report = container_dependencies(&base_image).unwrap();
        assert!(!report.base_image_present, "{report:?}");
        assert!(report.init_image_present, "{report:?}");
        assert!(!report.ready());
        std::env::set_var("BURNBOX_TEST_MISSING_IMAGE", "vminit:test");
        let report = container_dependencies(&base_image).unwrap();
        assert!(report.base_image_present, "{report:?}");
        assert!(!report.init_image_present, "{report:?}");
        assert!(report.missing().iter().any(|m| m.contains("vminit:test")));
        std::env::remove_var("BURNBOX_TEST_MISSING_IMAGE");

        let backend = ContainerBackend::new();
        let mut sandbox = spec();
        sandbox.id = "bb-fake-container".into();
        sandbox.workdir = root.join("workdir");
        let handle = backend.create_instance(&sandbox, &config).unwrap();
        backend.start(&handle, &sandbox).unwrap();
        backend.sync_in(&handle, b"sanitized-tar").unwrap();
        let result = backend
            .exec(&handle, "printf ok", &[("TZ".into(), "UTC".into())], "/workspace")
            .unwrap();
        assert_eq!(result.exit_code, 0);
        backend.stop(&handle).unwrap();
        backend.destroy(&handle).unwrap();

        let argv_log = fs::read_to_string(&log).unwrap();
        assert!(argv_log.contains("create --name burnbox-bb-fake-container"), "{argv_log}");
        assert!(argv_log.contains("--network none"), "{argv_log}");
        assert!(argv_log.contains("start burnbox-bb-fake-container"), "{argv_log}");
        assert!(argv_log.contains("exec -i --workdir /"), "{argv_log}");
        assert!(argv_log.contains("TZ=UTC"), "{argv_log}");
        assert!(argv_log.contains("stop burnbox-bb-fake-container"), "{argv_log}");
        assert!(argv_log.contains("delete burnbox-bb-fake-container"), "{argv_log}");
        assert!(!argv_log.contains("--volume"), "{argv_log}");
        assert!(!argv_log.contains("--mount"), "{argv_log}");
        assert!(!argv_log.contains("import"), "{argv_log}");

        match old_path {
            Some(v) => std::env::set_var("PATH", v),
            None => std::env::remove_var("PATH"),
        }
        match old_home {
            Some(v) => std::env::set_var("BURNBOX_HOME", v),
            None => std::env::remove_var("BURNBOX_HOME"),
        }
        match old_log {
            Some(v) => std::env::set_var("BURNBOX_TEST_CONTAINER_LOG", v),
            None => std::env::remove_var("BURNBOX_TEST_CONTAINER_LOG"),
        }
        match old_app_root {
            Some(v) => std::env::set_var("BURNBOX_TEST_CONTAINER_APP_ROOT", v),
            None => std::env::remove_var("BURNBOX_TEST_CONTAINER_APP_ROOT"),
        }
        match old_empty_inspect {
            Some(v) => std::env::set_var("BURNBOX_TEST_EMPTY_INSPECT", v),
            None => std::env::remove_var("BURNBOX_TEST_EMPTY_INSPECT"),
        }
        match old_missing_image {
            Some(v) => std::env::set_var("BURNBOX_TEST_MISSING_IMAGE", v),
            None => std::env::remove_var("BURNBOX_TEST_MISSING_IMAGE"),
        }
        let _ = fs::remove_dir_all(&root);
    }

}
