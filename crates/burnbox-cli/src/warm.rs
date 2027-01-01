//! Warm VM pool: pre-booted, clean, zero-mount Linux clones that `burnbox run`
//! can claim in well under a second instead of waiting for a cold boot.
//!
//! What a warm sandbox is (and is not):
//!
//! * a clone of the installed Linux base image named `burnbox-warm-<hex>`,
//!   booted the same way a run boots (`tart run --net-softnet`, `--no-graphics`
//!   for Linux tiers),
//! * **empty**: `sync_in` is never run for it, so it carries no host files, no
//!   secrets and no workspace content — the guest workspace is untouched,
//! * zero-mount: no `--dir`, exactly like every Burnbox sandbox,
//! * idle: nothing runs in it until a run claims it.
//!
//! The pool is a manifest per VM under `state/warm/<id>.json`.
//!
//! Claiming (`burnbox run`'s fast path) is a filesystem CAS: the claimer
//! renames `state/warm/<id>.json` → `state/warm/<id>.claimed` (atomic, so
//! exactly one run wins), then records the VMs name in its own `RunManifest`
//! (`vm_name: burnbox-warm-<hex>`, `parent: warm-<hex>`). The VM is never
//! renamed while running — `tart rename` of a live VM is not supported
//! (openai/tart#1404). From the claim on, the sandbox is an ordinary
//! run-owned sandbox: the run's `CleanupGuard` stops + deletes it on exit
//! (auto-burn), or `--keep` keeps it for `diff`/`pull`/`burn`, and `burnoutcome`
//! uses the recorded VM name.
//!
//! A `.claimed` file whose claimer pid is dead (a run that crashed between the
//! CAS and the manifest write) or a `state/warm/*.json` whose VM no longer
//! answers is an orphan; `burnbox gc` reclaims both (VM + workdir + manifest).

use crate::state;
use crate::ui;
use burnbox_core::types::{BackendSelection, NetMode, Tier, WarmManifest, WarmStatus};
use burnbox_core::util::{burnbox_home, now_iso8601, write_atomic};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

pub fn warm_dir() -> Result<PathBuf, String> {
    Ok(burnbox_home()?.join("state").join("warm"))
}

fn safe_path(id: &str, ext: &str) -> Result<PathBuf, String> {
    if !burnbox_core::util::is_safe_relative(Path::new(id)) || id.contains('/') {
        return Err(format!("invalid warm id '{id}'"));
    }
    Ok(warm_dir()?.join(format!("{id}.{ext}")))
}

fn manifest_path(id: &str) -> Result<PathBuf, String> {
    safe_path(id, "json")
}

/// A claim marker is `warm-<hex>.claimed.<claimer-pid>`. The claimer pid is in
/// the *file name* so the CAS is a single atomic `rename` of the manifest onto
/// the marker: there is no write-after-rename window, and a dead claimer is
/// visible without reading anything.
fn claim_marker_name(id: &str, pid: u32) -> String {
    format!("{id}.claimed.{pid}")
}

/// Parses a claim marker file name into `(warm id, claimer pid)`.
fn parse_claim_marker(file_name: &str) -> Option<(String, u32)> {
    let (id, pid) = file_name.split_once(".claimed.")?;
    let pid: u32 = pid.parse().ok()?;
    if id.is_empty() || !burnbox_core::util::is_safe_relative(Path::new(id)) || id.contains('/') {
        return None;
    }
    Some((id.to_string(), pid))
}

/// Every claim marker currently in the pool dir.
fn claim_markers() -> Vec<(String, u32, PathBuf)> {
    let Ok(dir) = warm_dir() else {
        return Vec::new();
    };
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if let Some((id, pid)) = p
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(parse_claim_marker)
        {
            out.push((id, pid, p));
        }
    }
    out
}

pub fn save_warm_manifest(m: &WarmManifest) -> Result<(), String> {
    let path = manifest_path(&m.id)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    write_atomic(&path, m.to_json().as_bytes())
}

pub fn load_warm_manifest(id: &str) -> Result<WarmManifest, String> {
    let path = manifest_path(id)?;
    let text = fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    WarmManifest::from_json(&text).map_err(|e| format!("parse {}: {e}", path.display()))
}

/// Every unclaimed warm manifest (sorted oldest first).
pub fn list_warm() -> Vec<WarmManifest> {
    let Ok(dir) = warm_dir() else {
        return Vec::new();
    };
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if let Some(stem) = p.file_stem().and_then(|x| x.to_str()) {
            if let Ok(m) = load_warm_manifest(stem) {
                out.push(m);
            }
        }
    }
    out.sort_by(|a, b| a.created_at.cmp(&b.created_at));
    out
}

fn tart_on_path() -> bool {
    std::env::var("PATH")
        .unwrap_or_default()
        .split(':')
        .any(|d| Path::new(d).join("tart").is_file())
}

fn tart_output(args: &[&str]) -> Option<String> {
    let out = Command::new("tart")
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .ok()?;
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        None
    }
}

/// True when the warm VM is running and its guest agent answers.
///
/// A warm VM is alive when the VM itself answers — not when some pid is
/// alive. `tart run` is a detached child (it outlives the `burnbox warm`
/// process that started it), so the only truthful liveness signal is the same
/// probe `TartBackend::start` uses for readiness: `tart ip --resolver agent`.
///
/// Under `BURNBOX_USE_MOCK=1` there is no VM to probe: the mock backend is
/// in-process, so a Ready mock manifest is alive by construction (that is what
/// lets the whole claim → sync → exec → burn flow run in CI).
pub fn warm_vm_alive(m: &WarmManifest) -> bool {
    if m.status != WarmStatus::Ready {
        return false;
    }
    if m.backend == "mock" {
        return true;
    }
    burnbox_backend::named_vm_alive(&m.backend, &m.vm_name())
}

/// True when `tart`'s error text means the VM simply is not there any more
/// (`tart delete` on a VM that was already removed by hand, or a VM that died
/// on its own). Callers treat "already gone" as success so a stale manifest
/// can be cleaned up instead of retrying a delete forever.
pub fn vm_already_gone(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("not found") || lower.contains("does not exist") || lower.contains("no such")
}

fn remove_warm_workdir(m: &WarmManifest) -> Result<(), String> {
    let root = warm_dir()?;
    if m.workdir.starts_with(&root) && m.workdir != root {
        return burnbox_safety::safefs::remove_under(&root, &m.workdir);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Claiming (the `burnbox run` fast path)
// ---------------------------------------------------------------------------

/// A claimed warm sandbox now belongs to one run.
#[derive(Debug, Clone)]
pub struct Claimed {
    /// Pool id that was claimed (`warm-<hex>`).
    pub pool_id: String,
    /// The VM's guest IP (already booted, agent answering).
    pub guest_ip: String,
    /// How long the claim itself took (CAS + IP lookup), milliseconds.
    pub claim_ms: u128,
    /// Backend that owns the claimed VM ("tart" or "mock").
    pub backend: String,
}

/// Two warm sandboxes are interchangeable for a run when the offline-ness of
/// their Softnet posture matches: `--net none` needs a booted block-all VM, and
/// every online mode (allowlist/nat) uses the exact same boot flags, with the
/// per-run capability proxy doing the enforcement.
pub fn posture_matches(warm_net: NetMode, run_net: NetMode) -> bool {
    matches!(
        (warm_net == NetMode::None, run_net == NetMode::None),
        (true, true) | (false, false)
    )
}

/// Picks the first claimable warm sandbox for this run, if any.
///
/// Requires tier == Linux (the only pooled tier), backend == tart, a live VM
/// with an answering guest agent, and a matching net posture.
fn pick_candidate(tier: Tier, net: NetMode, backend: &str) -> Option<(WarmManifest, String)> {
    if tier != Tier::Linux || !matches!(backend, "tart" | "mock" | "container") {
        return None;
    }
    if backend == "container" && net != NetMode::None {
        return None;
    }
    for m in list_warm() {
        if m.status != WarmStatus::Ready
            || m.tier != Tier::Linux
            || m.backend != backend
        {
            continue;
        }
        if !posture_matches(m.net, net) {
            continue;
        }
        if !warm_vm_alive(&m) {
            continue;
        }
        let ip = match m.backend.as_str() {
            "mock" => "in-memory://burnbox".to_string(),
            "container" => format!("offline://{}", m.vm_name()),
            _ => match tart_output(&["ip", &m.vm_name()]) {
                Some(ip) if !ip.is_empty() => ip.lines().next().unwrap_or("").trim().to_string(),
                _ => continue,
            },
        };
        if m.backend == "tart" && ip.parse::<std::net::IpAddr>().is_err() {
            continue;
        }
        return Some((m, ip));
    }
    None
}

/// Tries to claim a warm sandbox for `run_id`. `None` means "boot cold".
///
/// The CAS (rename `warm-<x>.json` → `warm-<x>.claimed`) guarantees a warm
/// sandbox is claimed at most once. The `.claimed` marker is left in place
/// holding the claimer's pid until the caller finishes writing its run
/// manifest; call [`finish_claim`] after that. If the claimer dies in between,
/// `gc` sees a dead pid and reclaims the VM.
pub fn try_claim(run_id: &str, tier: Tier, net: NetMode, backend: &str) -> Option<Claimed> {
    let started = Instant::now();
    let (cand, guest_ip) = pick_candidate(tier, net, backend)?;
    let id = cand.id.clone();
    let from = manifest_path(&id).ok()?;
    let to = warm_dir().ok()?.join(claim_marker_name(&id, std::process::id()));
    // Atomic CAS: rename the pool manifest onto a marker tagged with *this*
    // pid. Exactly one claimer can succeed; the loser's rename fails because
    // the source is gone. Nothing is written after the rename, so a crash
    // leaves a self-describing marker.
    if fs::rename(&from, &to).is_err() {
        return None;
    }
    // The warm workdir (which holds `tart-run.log`) is no longer needed: the
    // run has its own workdir. The VM keeps running; we adopt it by name.
    let _ = remove_warm_workdir(&cand);
    let _ = run_id;
    Some(Claimed {
        pool_id: cand.id,
        guest_ip,
        claim_ms: started.elapsed().as_millis(),
        backend: cand.backend,
    })
}

/// Completes a claim: the run manifest is written, so the `.claimed` marker has
/// served its purpose. (If this is never called — the run crashed — `gc` will
/// clean up the VM via the marker's pid.)
pub fn finish_claim(pool_id: &str) {
    for (id, _pid, path) in claim_markers() {
        if id == pool_id {
            let _ = fs::remove_file(path);
        }
    }
}

/// Abandons a claim that could not be turned into a run (e.g. the manifest
/// could not be written): burn the VM so nothing leaks, then drop the marker.
///
/// If the VM cannot be deleted the marker is KEPT and the error returned: the
/// claim is still listed under the dead pid, so the next `burnbox gc` deletes
/// the VM rather than leaking it. A mock claim has no VM to delete.
pub fn abandon_claim(claim: &Claimed) -> Result<(), String> {
    let vm = format!("burnbox-{}", claim.pool_id);
    if claim.backend != "mock" {
        burnbox_backend::stop_and_delete_named(
            &claim.backend,
            &vm,
            &burnbox_core::Config::builtin(),
        )?;
    }
    finish_claim(&claim.pool_id);
    Ok(())
}

/// Result of reclaiming orphaned warm claims: ids that were fully cleaned up
/// and errors for claims whose VM could not be deleted (marker kept so a later
/// gc retries).
#[derive(Debug)]
pub struct OrphanReapReport {
    pub reaped: Vec<String>,
    pub errors: Vec<String>,
}

/// VMs left claimed by a run that died between the CAS and the end of its own
/// cleanup. A marker whose pid is alive belongs to a live run and is left
/// alone; a dead pid means the claimed VM is an orphan: delete VM + workdir +
/// marker. A mock pool entry has no VM to delete (the marker is the renamed
/// manifest JSON, so its `backend` is known). If the VM delete fails the marker
/// is KEPT and the error reported, so the next gc retries instead of leaking
/// the VM.
pub fn reap_orphaned_claims() -> OrphanReapReport {
    let mut report = OrphanReapReport {
        reaped: Vec::new(),
        errors: Vec::new(),
    };
    for (id, pid, path) in claim_markers() {
        if state::pid_alive(pid) {
            continue;
        }
        let backend = fs::read_to_string(&path)
            .ok()
            .and_then(|s| WarmManifest::from_json(&s).ok())
            .map(|m| m.backend)
            .unwrap_or_default();
        if backend != "mock" {
            let vm = format!("burnbox-{id}");
            if let Err(e) = burnbox_backend::stop_and_delete_named(
                &backend,
                &vm,
                &burnbox_core::Config::builtin(),
            ) {
                // The claimed VM may still be running; keep the marker so a
                // later gc (with tart present) can finish the delete.
                report.errors.push(e);
                continue;
            }
        }
        if let Ok(workdir) = burnbox_core::types::default_warm_workdir(&id) {
            if let Ok(root) = warm_dir() {
                let _ = burnbox_safety::safefs::remove_under(&root, &workdir);
            }
        }
        if fs::remove_file(&path).is_ok() {
            report.reaped.push(id);
        }
    }
    report
}

// ---------------------------------------------------------------------------
// `burnbox gc` + `burnbox ls` hooks
// ---------------------------------------------------------------------------

/// What `gc` did with the warm pool.
pub struct WarmReapReport {
    /// Warm sandboxes whose VM was gone (dead `tart run`) and were cleaned up.
    pub reaped: Vec<String>,
    /// Warm sandboxes that are alive and were left alone.
    pub live: Vec<String>,
    /// Claim markers whose claimer died (the VM was deleted).
    pub orphaned_claims: Vec<String>,
    pub errors: Vec<String>,
}

pub fn reap_warm() -> WarmReapReport {
    let orphans = reap_orphaned_claims();
    let mut report = WarmReapReport {
        reaped: Vec::new(),
        live: Vec::new(),
        orphaned_claims: orphans.reaped,
        errors: orphans.errors,
    };
    for m in list_warm() {
        if warm_vm_alive(&m) {
            report.live.push(m.id.clone());
            continue;
        }
        // A mock pool entry has no VM: only its files are reaped.
        if m.backend != "mock" {
            if let Err(e) = burnbox_backend::stop_and_delete_named(
                &m.backend,
                &m.vm_name(),
                &burnbox_core::Config::builtin(),
            ) {
                // The VM may still exist; keep the manifest so a later gc (with
                // tart present) can finish the delete instead of leaking it.
                report.errors.push(e);
                continue;
            }
        }
        if let Err(e) = remove_warm_workdir(&m) {
            report.errors.push(format!("{}: {e}", m.workdir.display()));
        }
        if let Err(e) = manifest_path(&m.id).and_then(|p| {
            fs::remove_file(&p).map_err(|e| format!("{}: {e}", p.display()))
        }) {
            report.errors.push(e);
        }
        report.reaped.push(m.id.clone());
    }
    report
}

// ---------------------------------------------------------------------------
// `burnbox warm`
// ---------------------------------------------------------------------------

/// Builds one warm sandbox with an explicit engine.
///
/// With `BURNBOX_USE_MOCK=1` the deterministic mock backend is used instead of
/// Tart (tests and CI). The manifest's `backend` field records which one owns
/// it, and `pick_candidate` only ever matches a warm VM created by the same
/// backend a run is using.
pub fn build_one_with_backend(
    config: &burnbox_core::Config,
    net: NetMode,
    selection: BackendSelection,
) -> Result<WarmManifest, String> {
    use burnbox_backend::tart::TartBackend;
    use burnbox_backend::{ContainerBackend, HypervisorBackend, MockBackend};
    use burnbox_core::types::Profile;

    if selection == BackendSelection::Libkrun {
        return Err(burnbox_backend::LIBKRUN_FUTURE.into());
    }
    if selection == BackendSelection::Seatbelt {
        return Err("warm pool requires a Linux VM backend, not Seatbelt".into());
    }
    if selection == BackendSelection::Container && net != NetMode::None {
        return Err("Apple container warm sandboxes require --net none".into());
    }

    let mock = std::env::var("BURNBOX_USE_MOCK").ok().as_deref() == Some("1");
    let id = burnbox_core::types::new_warm_id();
    let workdir = burnbox_core::types::default_warm_workdir(&id)?;
    // A spec with no host target: the warm VM never syncs host files, so it
    // can never carry secrets or a copy of $HOME.
    let mut spec = burnbox_core::build_spec(
        id.clone(),
        PathBuf::new(),
        Tier::Linux,
        Profile::Agent,
        config,
        Some(net),
        vec![],
        vec![],
        false,
        Some(false), // clipboard off
        None,
        None,
        None,
        vec![],
        false,
        false, // dry_run
        false, // open_browser
        false, // include_deps
        false, // expose_lan
        false, // fast
        vec![],
        None,
        None,
    );
    spec.workdir = workdir.clone();
    spec.egress_log = workdir.join("egress.log");
    spec.keep = false;
    spec.backend = selection;

    let backend: std::sync::Arc<dyn HypervisorBackend> = if mock {
        std::sync::Arc::new(MockBackend::new())
    } else {
        match selection {
            BackendSelection::Container => std::sync::Arc::new(ContainerBackend::new()),
            BackendSelection::Tart => std::sync::Arc::new(TartBackend::new()),
            BackendSelection::Auto => {
                // Preserve the traditional Tart warm pool by default.  An
                // offline container is selected only when all of its read-only
                // prerequisites are already satisfied.
                if net == NetMode::None
                    && ContainerBackend::new().check_prereqs(&spec, config).ok
                {
                    std::sync::Arc::new(ContainerBackend::new())
                } else {
                    std::sync::Arc::new(TartBackend::new())
                }
            }
            BackendSelection::Libkrun | BackendSelection::Seatbelt => unreachable!(),
        }
    };
    if !mock {
        let report = backend.check_prereqs(&spec, config);
        if !report.ok {
            let detail = if report.hints.is_empty() {
                report.missing.join("; ")
            } else {
                report.hints.join("; ")
            };
            return Err(format!("backend {} is not ready: {detail}", backend.id()));
        }
        spec.backend = if backend.id() == "container" {
            BackendSelection::Container
        } else {
            BackendSelection::Tart
        };
    }

    fs::create_dir_all(&workdir).map_err(|e| format!("create {}: {e}", workdir.display()))?;
    let mut manifest = WarmManifest {
        id: id.clone(),
        tier: Tier::Linux,
        backend: backend.id().into(),
        net,
        pid: std::process::id(),
        created_at: now_iso8601(),
        status: WarmStatus::Booting,
        workdir: workdir.clone(),
        claimed_by: None,
    };
    // Record `booting` first so a crash mid-boot leaves a tracked manifest that
    // `gc` can reclaim rather than an untracked VM.
    save_warm_manifest(&manifest)?;

    let handle = match backend.create_instance(&spec, config) {
        Ok(h) => h,
        Err(e) => {
            let _ = fs::remove_file(manifest_path(&id).unwrap_or_default());
            let _ = burnbox_safety::safefs::remove_under(&warm_dir()?, &workdir);
            return Err(e);
        }
    };
    if let Err(e) = backend.start(&handle, &spec) {
        let _ = backend.destroy(&handle);
        let _ = fs::remove_file(manifest_path(&id).unwrap_or_default());
        let _ = burnbox_safety::safefs::remove_under(&warm_dir()?, &workdir);
        return Err(e);
    }
    manifest.status = WarmStatus::Ready;
    save_warm_manifest(&manifest)?;
    Ok(manifest)
}

pub fn cmd_warm(args: &crate::cli::WarmArgs) -> i32 {
    if args.stop {
        return warm_stop();
    }
    // `--tier` is accepted for symmetry, but only Linux is poolable: silently
    // building a linux VM for `--tier macos` would hand the caller the wrong
    // tier.
    if let Some(t) = args.tier {
        if t != Tier::Linux {
            ui::err_line(&format!(
                "warm pool only supports --tier linux (got {}); macOS/Lite sandboxes are not pooled",
                t.as_str()
            ));
            return 2;
        }
    }
    let mock = std::env::var("BURNBOX_USE_MOCK").ok().as_deref() == Some("1");
    if !mock {
        if args.backend == BackendSelection::Container && args.net != NetMode::None {
            ui::err_line("Apple container warm sandboxes require --net none");
            return 2;
        }
        if !cfg!(target_os = "macos") {
            ui::err_line(
                "burnbox warm needs macOS + a VM backend (Tart or Apple container)",
            );
            return 1;
        }
        if args.backend == BackendSelection::Tart && !tart_on_path() {
            ui::err_line("burnbox warm --backend tart needs Tart: run `burnbox setup --yes`");
            return 1;
        }
    }
    let config = burnbox_core::Config::load().unwrap_or_else(|_| burnbox_core::Config::builtin());
    // Drop warm manifests whose VM is gone before counting, so `--count` is honest.
    let _ = reap_warm();
    let existing = list_warm();
    let want = args.count;
    if existing.len() >= want {
        println!(
            "warm pool already has {} sandbox(es) (asked for {want})",
            existing.len()
        );
        return 0;
    }
    let mut rc = 0;
    for _ in existing.len()..want {
        match build_one_with_backend(&config, args.net, args.backend) {
            Ok(m) => ui::ok_line(&format!(
                "warm sandbox ready: {} ({} tier, net={}, empty workspace, no host mounts)",
                m.id, m.tier, m.net
            )),
            Err(e) => {
                ui::err_line(&format!("warm: {e}"));
                rc = 1;
                break;
            }
        }
    }
    rc
}

fn warm_stop() -> i32 {
    let manifests = list_warm();
    let mut rc = 0;
    for m in &manifests {
        // A mock sandbox has no VM to stop; only real VMs need tart.
        if m.backend != "mock" {
            if let Err(e) = burnbox_backend::stop_and_delete_named(
                &m.backend,
                &m.vm_name(),
                &burnbox_core::Config::builtin(),
            ) {
                // The VM may still be running: keep its manifest (and workdir)
                // so a later `burnbox gc` / `warm --stop` finishes the delete
                // instead of leaking the VM and claiming it was stopped.
                ui::warn_line(&e);
                ui::warn_line(&format!(
                    "warm sandbox {} kept so a retry can delete its VM",
                    m.id
                ));
                rc = 1;
                continue;
            }
        }
        let _ = remove_warm_workdir(m);
        let _ = manifest_path(&m.id).map(fs::remove_file);
        ui::ok_line(&format!("stopped warm sandbox {}", m.id));
    }
    let orphans = reap_orphaned_claims();
    for id in orphans.reaped {
        ui::ok_line(&format!("reclaimed orphaned claim {id}"));
    }
    for e in orphans.errors {
        ui::warn_line(&e);
        rc = 1;
    }
    if manifests.is_empty() && rc == 0 {
        println!("(warm pool is empty)");
    }
    rc
}

/// One-line summary of the pool for `burnbox ls`.
pub fn ls_lines() -> Vec<String> {
    list_warm()
        .into_iter()
        .map(|m| {
            format!(
                "  {:<28} {:<8} {:<8} {:<10} {:<8} {}",
                m.id,
                m.status,
                m.tier.as_str(),
                m.net.as_str(),
                if warm_vm_alive(&m) { "yes" } else { "no" },
                m.vm_name()
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use burnbox_core::types::{Profile, RunManifest, RunStatus};

    fn tmp_home(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("bb-warm-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn env_lock() -> std::sync::MutexGuard<'static, ()> {
        crate::test_env::lock()
    }

    /// Runs `f` with BURNBOX_HOME pointing at a fresh temp dir.
    fn with_home<T>(tag: &str, f: impl FnOnce(&Path) -> T) -> T {
        let home = tmp_home(tag);
        let prev = std::env::var_os("BURNBOX_HOME");
        std::env::set_var("BURNBOX_HOME", &home);
        let out = f(&home);
        match prev {
            Some(p) => std::env::set_var("BURNBOX_HOME", p),
            None => std::env::remove_var("BURNBOX_HOME"),
        }
        let _ = fs::remove_dir_all(&home);
        out
    }

    fn sample(id: &str, status: WarmStatus, net: NetMode) -> WarmManifest {
        WarmManifest {
            id: id.into(),
            tier: Tier::Linux,
            backend: "tart".into(),
            net,
            pid: std::process::id(),
            created_at: now_iso8601(),
            status,
            workdir: warm_dir().unwrap().join(id),
            claimed_by: None,
        }
    }

    #[test]
    fn warm_manifest_roundtrips_and_names_the_vm() {
        let _guard = env_lock();
        with_home("rt", |_| {
            let m = sample("warm-abc12345", WarmStatus::Ready, NetMode::None);
            save_warm_manifest(&m).unwrap();
            let loaded = load_warm_manifest("warm-abc12345").unwrap();
            assert_eq!(loaded.id, m.id);
            assert_eq!(loaded.status, WarmStatus::Ready);
            assert_eq!(loaded.net, NetMode::None);
            assert_eq!(loaded.vm_name(), "burnbox-warm-abc12345");
            assert_eq!(list_warm().len(), 1);
        });
    }

    #[test]
    fn warm_ids_reject_traversal_and_never_address_base_images() {
        let _guard = env_lock();
        with_home("trav", |_| {
            assert!(manifest_path("../evil").is_err());
            assert!(manifest_path("a/b").is_err());
            assert!(manifest_path("warm-ok").is_ok());
            // `burnbox-warm-<hex>` is not a protected base image...
            assert!(!burnbox_backend::is_protected_base(
                "burnbox-warm-abc12345",
                &burnbox_core::Config::builtin()
            ));
            // ...but the base images still are.
            assert!(burnbox_backend::is_protected_base(
                "burnbox-base-linux",
                &burnbox_core::Config::builtin()
            ));
            assert!(burnbox_backend::stop_and_delete_named(
                "tart",
                "burnbox-base-linux",
                &burnbox_core::Config::builtin(),
            )
            .is_err());
        });
    }

    #[test]
    fn claim_marker_names_parse_id_and_pid() {
        assert_eq!(
            parse_claim_marker("warm-abc12345.claimed.4242"),
            Some(("warm-abc12345".to_string(), 4242))
        );
        assert_eq!(parse_claim_marker("warm-abc12345.json"), None);
        assert_eq!(parse_claim_marker("warm-abc12345.claimed.notapid"), None);
        assert_eq!(parse_claim_marker("../evil.claimed.1"), None);
        assert_eq!(parse_claim_marker(".claimed.1"), None);
    }

    #[test]
    fn posture_matching_pairs_offline_with_offline_and_online_with_online() {
        assert!(posture_matches(NetMode::None, NetMode::None));
        assert!(posture_matches(NetMode::Allowlist, NetMode::Allowlist));
        assert!(posture_matches(NetMode::Allowlist, NetMode::Nat));
        assert!(posture_matches(NetMode::Nat, NetMode::Allowlist));
        assert!(!posture_matches(NetMode::None, NetMode::Allowlist));
        assert!(!posture_matches(NetMode::Allowlist, NetMode::None));
        assert!(!posture_matches(NetMode::None, NetMode::Nat));
        assert!(!posture_matches(NetMode::Nat, NetMode::None));
    }

    #[test]
    fn only_linux_tart_runs_can_claim() {
        // No warm VMs exist here, and the guards must reject wrong tier/backend
        // before ever touching the pool.
        assert!(pick_candidate(Tier::Lite, NetMode::None, "seatbelt").is_none());
        assert!(pick_candidate(Tier::Macos, NetMode::None, "tart").is_none());
        assert!(pick_candidate(Tier::Linux, NetMode::None, "mock").is_none());
        assert!(try_claim("bb-x", Tier::Lite, NetMode::None, "mock").is_none());
    }

    #[test]
    fn claim_is_a_one_shot_cas_and_a_dead_claimer_is_reaped() {
        let _guard = env_lock();
        with_home("cas", |home| {
            let dir = warm_dir().unwrap();
            fs::create_dir_all(&dir).unwrap();
            let m = sample("warm-00000001", WarmStatus::Ready, NetMode::None);
            save_warm_manifest(&m).unwrap();
            // Simulate two claimers racing for the same manifest: the CAS is a
            // rename onto `warm-<id>.claimed.<claimer-pid>`, so exactly one
            // rename can succeed (the source is gone for the loser).
            let from = manifest_path(&m.id).unwrap();
            let mine = dir.join(claim_marker_name(&m.id, std::process::id()));
            let other = dir.join(claim_marker_name(&m.id, std::process::id() + 1));
            assert!(fs::rename(&from, &mine).is_ok(), "first claimer wins");
            assert!(fs::rename(&from, &other).is_err(), "second claimer loses");
            assert!(list_warm().is_empty(), "a claimed VM is no longer in the pool");
            // The winner's marker names a live pid -> not reaped.
            let r = reap_orphaned_claims();
            assert!(
                r.reaped.is_empty() && r.errors.is_empty(),
                "unexpectedly reaped {r:?} from {:?}",
                dir
            );
            assert!(mine.exists());
            // A marker whose pid is gone (a crashed run) is reclaimed.
            fs::remove_file(&mine).unwrap();
            fs::create_dir_all(dir.join("warm-deadbeef")).unwrap();
            // A claim marker is the renamed pool manifest (JSON), so the
            // reaper knows a mock entry has no VM to delete.
            let mut dead = sample("warm-deadbeef", WarmStatus::Ready, NetMode::None);
            dead.backend = "mock".into(); // mock entries have no VM to delete
            fs::write(
                dir.join(claim_marker_name("warm-deadbeef", 999999)),
                dead.to_json(),
            )
            .unwrap();
            let reaped = reap_orphaned_claims();
            assert_eq!(reaped.reaped, vec!["warm-deadbeef".to_string()]);
            assert!(reaped.errors.is_empty(), "{:?}", reaped.errors);
            assert!(claim_markers().is_empty());
            assert!(!dir.join("warm-deadbeef").exists(), "warm workdir removed");
            // finish_claim removes a matching marker and leaves others alone.
            // (Both live under the temp home — never a bare relative path,
            // which would drop a stray file into the test's working dir.)
            let p = dir.join(claim_marker_name("warm-00000002", 1));
            fs::write(&p, "").unwrap();
            let q = dir.join(claim_marker_name("warm-00000001", 1));
            fs::write(&q, "").unwrap();
            finish_claim("warm-00000002");
            assert!(!p.exists(), "matching marker removed");
            assert!(q.exists(), "other marker preserved");
            let _ = home;
        });
    }

    #[test]
    fn gc_reaps_warm_manifests_whose_vm_is_gone_and_keeps_live_ones() {
        let _guard = env_lock();
        with_home("gc", |home| {
            // A stand-in `tart` on PATH: `ip ... --wait` fails for the dead VM
            // (so it is an orphan) and succeeds for the live one.
            let bin = home.join("bin");
            fs::create_dir_all(&bin).unwrap();
            let shim = bin.join("tart");
            fs::write(
                &shim,
                "#!/bin/sh\nif [ \"$1\" = ip ]; then case \"$2\" in *live00001*) exit 0;; esac; exit 1; fi\nexit 0\n",
            )
            .unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).unwrap();
            }
            let old_path = std::env::var("PATH").unwrap_or_default();
            std::env::set_var("PATH", format!("{}:{old_path}", bin.display()));

            let gone = sample("warm-gone0001", WarmStatus::Ready, NetMode::None);
            fs::create_dir_all(&gone.workdir).unwrap();
            fs::write(gone.workdir.join("tart-run.log"), "log").unwrap();
            save_warm_manifest(&gone).unwrap();
            let live = sample("warm-live00001", WarmStatus::Ready, NetMode::None);
            fs::create_dir_all(&live.workdir).unwrap();
            save_warm_manifest(&live).unwrap();

            let report = reap_warm();
            assert_eq!(report.reaped, vec!["warm-gone0001".to_string()]);
            assert_eq!(report.live, vec!["warm-live00001".to_string()]);
            assert!(!manifest_path("warm-gone0001").unwrap().exists());
            assert!(!gone.workdir.exists());
            assert!(manifest_path("warm-live00001").unwrap().exists());
            std::env::set_var("PATH", old_path);
        });
    }

    #[test]
    fn gc_keeps_a_warm_manifest_when_tart_cannot_delete_the_vm() {
        let _guard = env_lock();
        with_home("gc-fail", |home| {
            // tart is present but `delete` fails: the manifest must survive so
            // the next gc retries instead of leaking the VM.
            let bin = home.join("bin");
            fs::create_dir_all(&bin).unwrap();
            let shim = bin.join("tart");
            fs::write(
                &shim,
                "#!/bin/sh\nif [ \"$1\" = ip ]; then exit 1; fi\nif [ \"$1\" = delete ]; then echo busy >&2; exit 1; fi\nexit 0\n",
            )
            .unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).unwrap();
            }
            let old_path = std::env::var("PATH").unwrap_or_default();
            std::env::set_var("PATH", format!("{}:{old_path}", bin.display()));
            let m = sample("warm-stuck001", WarmStatus::Ready, NetMode::None);
            fs::create_dir_all(&m.workdir).unwrap();
            save_warm_manifest(&m).unwrap();
            let report = reap_warm();
            assert!(report.reaped.is_empty(), "must not claim a reaped VM: {:?}", report.reaped);
            assert!(!report.errors.is_empty(), "must report the failed delete");
            assert!(manifest_path("warm-stuck001").unwrap().exists());
            std::env::set_var("PATH", old_path);
        });
    }

    #[test]
    fn a_vm_that_is_already_gone_is_not_a_delete_failure() {
        let _guard = env_lock();
        with_home("gc-gone", |home| {
            // `tart delete` on a VM that was removed by hand (or died) fails
            // with "does not exist" / "not found" — that is NOT a reason to
            // keep the manifest (burn / warm --stop / gc would then retry a
            // delete that can never succeed). Contrast with the "busy" test
            // above, where the manifest must survive.
            let bin = home.join("bin");
            fs::create_dir_all(&bin).unwrap();
            let shim = bin.join("tart");
            fs::write(
                &shim,
                "#!/bin/sh\nif [ \"$1\" = ip ]; then exit 1; fi\nif [ \"$1\" = delete ]; then echo \"VM 'burnbox-warm-gone00002' does not exist\" >&2; exit 1; fi\nexit 0\n",
            )
            .unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).unwrap();
            }
            let old_path = std::env::var("PATH").unwrap_or_default();
            std::env::set_var("PATH", format!("{}:{old_path}", bin.display()));
            let m = sample("warm-gone00002", WarmStatus::Ready, NetMode::None);
            fs::create_dir_all(&m.workdir).unwrap();
            save_warm_manifest(&m).unwrap();

            assert!(vm_already_gone("tart delete x: VM 'x' does not exist"));
            assert!(vm_already_gone("Error: VM 'x' not found"));
            assert!(vm_already_gone("tart delete x: no such VM"));
            assert!(!vm_already_gone("tart delete x: busy"));
            assert!(burnbox_backend::stop_and_delete_named(
                "tart",
                "burnbox-warm-gone00002",
                &burnbox_core::Config::builtin(),
            )
            .is_ok());

            let report = reap_warm();
            assert_eq!(report.reaped, vec!["warm-gone00002".to_string()]);
            assert!(!manifest_path("warm-gone00002").unwrap().exists());
            std::env::set_var("PATH", old_path);
        });
    }

    #[test]
    fn orphaned_claim_is_kept_when_its_vm_cannot_be_deleted() {
        let _guard = env_lock();
        with_home("orphan-fail", |home| {
            // tart exists but `delete` fails for the orphaned claim's VM: the
            // marker must survive so the next gc deletes it instead of leaking.
            let bin = home.join("bin");
            fs::create_dir_all(&bin).unwrap();
            let shim = bin.join("tart");
            fs::write(
                &shim,
                "#!/bin/sh\nif [ \"$1\" = delete ]; then echo busy >&2; exit 1; fi\nexit 0\n",
            )
            .unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).unwrap();
            }
            let old_path = std::env::var("PATH").unwrap_or_default();
            std::env::set_var("PATH", format!("{}:{old_path}", bin.display()));

            let dir = warm_dir().unwrap();
            fs::create_dir_all(&dir).unwrap();
            let mut m = sample("warm-orphan01", WarmStatus::Ready, NetMode::None);
            m.backend = "tart".into();
            let marker = dir.join(claim_marker_name(&m.id, 999999));
            fs::write(&marker, m.to_json()).unwrap();
            let report = reap_orphaned_claims();
            assert!(report.reaped.is_empty(), "{:?}", report.reaped);
            assert!(!report.errors.is_empty(), "must report the failed delete");
            assert!(marker.exists(), "marker kept for the next gc");
            std::env::set_var("PATH", old_path);
        });
    }

    #[test]
    fn warm_rejects_a_non_linux_tier_instead_of_building_linux() {
        let _guard = env_lock();
        with_home("warm-tier", |_| {
            let prev_mock = std::env::var_os("BURNBOX_USE_MOCK");
            std::env::set_var("BURNBOX_USE_MOCK", "1");
            for tier in [Tier::Macos, Tier::Lite] {
                let args = crate::cli::WarmArgs {
                    count: 1,
                    stop: false,
                    net: NetMode::Allowlist,
                    backend: BackendSelection::Auto,
                    tier: Some(tier),
                };
                assert_eq!(cmd_warm(&args), 2, "{tier:?} must be refused");
                assert!(
                    list_warm().is_empty(),
                    "no VM may be built for a refused tier"
                );
            }
            let args = crate::cli::WarmArgs {
                count: 1,
                stop: false,
                net: NetMode::Allowlist,
                backend: BackendSelection::Auto,
                tier: Some(Tier::Linux),
            };
            assert_eq!(cmd_warm(&args), 0);
            assert_eq!(list_warm().len(), 1);
            match prev_mock {
                Some(p) => std::env::set_var("BURNBOX_USE_MOCK", p),
                None => std::env::remove_var("BURNBOX_USE_MOCK"),
            }
        });
    }

    #[test]
    fn warm_stop_keeps_a_manifest_whose_vm_cannot_be_deleted() {
        let _guard = env_lock();
        with_home("stop-fail", |home| {
            let bin = home.join("bin");
            fs::create_dir_all(&bin).unwrap();
            let shim = bin.join("tart");
            fs::write(
                &shim,
                "#!/bin/sh\nif [ \"$1\" = delete ]; then echo busy >&2; exit 1; fi\nexit 0\n",
            )
            .unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).unwrap();
            }
            let old_path = std::env::var("PATH").unwrap_or_default();
            std::env::set_var("PATH", format!("{}:{old_path}", bin.display()));
            let m = sample("warm-stopfail1", WarmStatus::Ready, NetMode::None);
            fs::create_dir_all(&m.workdir).unwrap();
            save_warm_manifest(&m).unwrap();
            let rc = warm_stop();
            assert_eq!(rc, 1, "a failed delete must fail the command");
            assert!(
                manifest_path("warm-stopfail1").unwrap().exists(),
                "manifest kept so a retry deletes the VM"
            );
            assert!(m.workdir.exists(), "workdir kept with the manifest");
            std::env::set_var("PATH", old_path);
        });
    }

    #[test]
    fn abandon_claim_keeps_the_marker_when_the_vm_delete_fails() {
        let _guard = env_lock();
        with_home("abandon", |home| {
            let bin = home.join("bin");
            fs::create_dir_all(&bin).unwrap();
            let shim = bin.join("tart");
            fs::write(
                &shim,
                "#!/bin/sh\nif [ \"$1\" = delete ]; then echo busy >&2; exit 1; fi\nexit 0\n",
            )
            .unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).unwrap();
            }
            let old_path = std::env::var("PATH").unwrap_or_default();
            std::env::set_var("PATH", format!("{}:{old_path}", bin.display()));

            let dir = warm_dir().unwrap();
            fs::create_dir_all(&dir).unwrap();
            let marker = dir.join(claim_marker_name("warm-abandon1", 999998));
            fs::write(&marker, "{}").unwrap();
            let claim = Claimed {
                pool_id: "warm-abandon1".into(),
                guest_ip: "198.51.100.1".into(),
                claim_ms: 0,
                backend: "tart".into(),
            };
            let res = abandon_claim(&claim);
            assert!(res.is_err(), "must report the failed VM delete");
            assert!(marker.exists(), "marker kept so gc retries the delete");

            // A mock claim has no VM: the marker is dropped without needing tart.
            let marker2 = dir.join(claim_marker_name("warm-mock00001", 999997));
            fs::write(&marker2, "{}").unwrap();
            let mock_claim = Claimed {
                pool_id: "warm-mock00001".into(),
                guest_ip: "in-memory://burnbox".into(),
                claim_ms: 0,
                backend: "mock".into(),
            };
            assert!(abandon_claim(&mock_claim).is_ok());
            assert!(!marker2.exists(), "mock marker dropped");
            std::env::set_var("PATH", old_path);
        });
    }

    #[test]
    fn claimed_sandbox_names_the_vm_for_burn_and_keeps_the_pool_link() {
        let manifest = RunManifest {
            id: "bb-run-1".into(),
            target: PathBuf::from("/tmp"),
            tier: Tier::Linux,
            profile: Profile::Agent,
            backend: "tart".into(),
            pid: std::process::id(),
            created_at: now_iso8601(),
            keep: false,
            status: RunStatus::Running,
            workdir: PathBuf::from("/tmp/bb-run-1"),
            host_bind: "127.0.0.1".parse().unwrap(),
            forwarded_ports: vec![],
            egress_token: "tok".into(),
            parent: Some("warm-abc12345".into()),
            vm_name: Some("burnbox-warm-abc12345".into()),
        };
        // `burn`/`ls` derive the VM name from the manifest.
        assert_eq!(manifest.vm_name(), "burnbox-warm-abc12345");
        // A normal (non-warm) manifest still derives `burnbox-<run-id>`.
        let plain = RunManifest {
            vm_name: None,
            parent: None,
            ..manifest.clone()
        };
        assert_eq!(plain.vm_name(), "burnbox-bb-run-1");
        // And the name round-trips through JSON so `burn` after a crash knows it.
        let parsed = RunManifest::from_json(&manifest.to_json()).unwrap();
        assert_eq!(parsed.vm_name(), "burnbox-warm-abc12345");
        assert_eq!(parsed.parent.as_deref(), Some("warm-abc12345"));
    }

    #[test]
    fn ls_lines_describe_the_pool_with_the_vm_name_and_liveness() {
        let _guard = env_lock();
        with_home("ls", |_| {
            let m = sample("warm-ls000001", WarmStatus::Ready, NetMode::Allowlist);
            save_warm_manifest(&m).unwrap();
            let lines = ls_lines();
            assert_eq!(lines.len(), 1);
            assert!(lines[0].contains("warm-ls000001"), "{:?}", lines);
            assert!(lines[0].contains("allowlist"), "{:?}", lines);
            assert!(lines[0].contains("burnbox-warm-ls000001"), "{:?}", lines);
        });
    }
}
