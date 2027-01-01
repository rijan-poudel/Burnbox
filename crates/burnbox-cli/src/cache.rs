//! Lockfile-keyed dependency archive cache.
//!
//! The cache is deliberately conservative. It is used for runs with one of
//! the supported lockfiles, and an archive is reusable only when its
//! lockfile hash, package manager, tier/platform, sanitized-source hash, length
//! and SHA-256 all match. Archives are normalized to regular files and directories;
//! symlinks, traversal, absolute paths and paths outside the dependency root
//! are rejected. A cache problem never changes the isolation policy: the run
//! simply continues without the optional optimization.

use burnbox_backend::traits::{HypervisorBackend, InstanceHandle};
use burnbox_core::types::Tier;
use burnbox_core::util::{
    burnbox_home, is_safe_relative, read_tar, sha256_hex, write_atomic, Json, TarEntry, TarKind,
    TarWriter,
};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const MAX_CACHE_ARCHIVE_BYTES: usize = 256 * 1024 * 1024;
const CACHE_VERSION: &str = "1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockfileKind {
    Npm,
    Pnpm,
    Yarn,
    Cargo,
}

impl LockfileKind {
    pub fn as_str(self) -> &'static str {
        match self {
            LockfileKind::Npm => "npm",
            LockfileKind::Pnpm => "pnpm",
            LockfileKind::Yarn => "yarn",
            LockfileKind::Cargo => "cargo",
        }
    }

    pub fn root(self) -> &'static str {
        match self {
            LockfileKind::Cargo => "target",
            _ => "node_modules",
        }
    }

    pub fn install_command(self) -> &'static str {
        match self {
            LockfileKind::Npm => "npm ci --no-audit --no-fund",
            LockfileKind::Pnpm => "pnpm install --frozen-lockfile",
            LockfileKind::Yarn => "yarn install --frozen-lockfile --non-interactive",
            LockfileKind::Cargo => "cargo build --locked",
        }
    }

    pub fn export_command(self) -> &'static str {
        match self {
            LockfileKind::Cargo => "tar --format=ustar cf - target",
            _ => "tar --format=ustar cf - node_modules",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lockfile {
    pub kind: LockfileKind,
    pub path: PathBuf,
    /// SHA-256 of the exact lockfile bytes, not of a normalized representation.
    pub hash: String,
}

/// Detects a supported lockfile in the target's top-level directory.
///
/// If more than one is present, the order is deterministic. The cache key also
/// includes the package manager, so this cannot confuse two lockfile formats
/// that happen to contain identical bytes.
pub fn detect_lockfile(target: &Path) -> Result<Option<Lockfile>, String> {
    // Match the router's Node package-manager precedence when several
    // lockfiles are present; Cargo is considered only for non-Node targets.
    for (name, kind) in [
        ("pnpm-lock.yaml", LockfileKind::Pnpm),
        ("yarn.lock", LockfileKind::Yarn),
        ("package-lock.json", LockfileKind::Npm),
        ("Cargo.lock", LockfileKind::Cargo),
    ] {
        let path = target.join(name);
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("inspect {}: {e}", path.display())),
        };
        // Do not follow a lockfile symlink outside the target. The normal
        // sanitizer rejects that same escaping link before sync.
        if !metadata.is_file() {
            continue;
        }
        let bytes = fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        return Ok(Some(Lockfile {
            kind,
            path,
            hash: sha256_hex(&bytes),
        }));
    }
    Ok(None)
}

/// Computes the content-addressed cache key. The raw lockfile hash is included
/// along with the package manager, tier and sanitized source archive hash. The
/// latter prevents a source edit from reusing stale build/dependency output.
pub fn cache_key(lockfile: &Lockfile, tier: Tier, source_hash: &str) -> String {
    let mut material = Vec::new();
    material.extend_from_slice(b"burnbox-dependency-cache-v1\0");
    material.extend_from_slice(lockfile.kind.as_str().as_bytes());
    material.push(0);
    material.extend_from_slice(tier.as_str().as_bytes());
    material.push(0);
    material.extend_from_slice(std::env::consts::OS.as_bytes());
    material.push(0);
    material.extend_from_slice(std::env::consts::ARCH.as_bytes());
    material.push(0);
    material.extend_from_slice(lockfile.hash.as_bytes());
    material.push(0);
    material.extend_from_slice(source_hash.as_bytes());
    sha256_hex(&material)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachePlan {
    pub key: String,
    pub lockfile_hash: String,
    pub kind: LockfileKind,
    pub tier: Tier,
    pub source_hash: String,
}

impl CachePlan {
    pub fn new(target: &Path, tier: Tier, source_archive: &[u8]) -> Result<Option<Self>, String> {
        let Some(lockfile) = detect_lockfile(target)? else {
            return Ok(None);
        };
        let source_hash = sha256_hex(source_archive);
        let key = cache_key(&lockfile, tier, &source_hash);
        Ok(Some(Self {
            key,
            lockfile_hash: lockfile.hash,
            kind: lockfile.kind,
            tier,
            source_hash,
        }))
    }

    pub fn root(&self) -> &'static str {
        self.kind.root()
    }

    pub fn install_command(&self) -> &'static str {
        self.kind.install_command()
    }

    pub fn export_command(&self) -> &'static str {
        self.kind.export_command()
    }
}

pub fn cache_root() -> Result<PathBuf, String> {
    Ok(burnbox_home()?.join("cache"))
}

fn entry_dir(plan: &CachePlan) -> Result<PathBuf, String> {
    if plan.key.len() != 64 || !plan.key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid dependency cache key".into());
    }
    Ok(cache_root()?.join(&plan.key))
}

fn platform() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

fn metadata_for(plan: &CachePlan, archive: &[u8]) -> String {
    let mut map = std::collections::BTreeMap::new();
    map.insert("version".into(), Json::Str(CACHE_VERSION.into()));
    map.insert("key".into(), Json::Str(plan.key.clone()));
    map.insert("lockfile".into(), Json::Str(plan.lockfile_hash.clone()));
    map.insert("kind".into(), Json::Str(plan.kind.as_str().into()));
    map.insert("tier".into(), Json::Str(plan.tier.as_str().into()));
    map.insert("platform".into(), Json::Str(platform()));
    map.insert("source".into(), Json::Str(plan.source_hash.clone()));
    map.insert("archive_sha256".into(), Json::Str(sha256_hex(archive)));
    map.insert("archive_bytes".into(), Json::Num(archive.len() as i64));
    Json::Obj(map).to_json_string()
}

fn string_field<'a>(value: &'a Json, key: &str) -> Result<&'a str, String> {
    value
        .get(key)
        .and_then(Json::as_str)
        .ok_or_else(|| format!("cache metadata missing string field '{key}'"))
}

fn metadata_matches(plan: &CachePlan, archive: &[u8], text: &str) -> Result<bool, String> {
    let value = Json::parse(text).map_err(|e| format!("parse cache metadata: {e}"))?;
    let matches = string_field(&value, "version")? == CACHE_VERSION
        && string_field(&value, "key")? == plan.key
        && string_field(&value, "lockfile")? == plan.lockfile_hash
        && string_field(&value, "kind")? == plan.kind.as_str()
        && string_field(&value, "tier")? == plan.tier.as_str()
        && string_field(&value, "platform")? == platform()
        && string_field(&value, "source")? == plan.source_hash
        && string_field(&value, "archive_sha256")? == sha256_hex(archive)
        && value
            .get("archive_bytes")
            .and_then(Json::as_i64)
            .and_then(|n| usize::try_from(n).ok())
            == Some(archive.len());
    Ok(matches)
}

/// Normalizes an archive before it is stored or sent back to a guest.
///
/// Only files and directories below `root` are accepted. In particular, no
/// symlink is accepted: a cached archive must not be able to redirect a later
/// extraction outside the workspace. Setuid/setgid bits are stripped.
pub fn normalize_archive(archive: &[u8], root: &str) -> Result<Vec<u8>, String> {
    if !is_safe_relative(Path::new(root)) {
        return Err("invalid dependency archive root".into());
    }
    if archive.len() > MAX_CACHE_ARCHIVE_BYTES {
        return Err(format!(
            "dependency archive exceeds {} bytes",
            MAX_CACHE_ARCHIVE_BYTES
        ));
    }
    let entries = read_tar(archive).map_err(|e| format!("read dependency archive: {e}"))?;
    if entries.is_empty() {
        return Err("dependency archive contains no entries".into());
    }
    let prefix = format!("{root}/");
    let mut writer = TarWriter::new();
    let mut seen = BTreeSet::new();
    for entry in entries {
        let rel = entry.path.strip_prefix("./").unwrap_or(&entry.path);
        if rel != root && !rel.starts_with(&prefix) {
            return Err(format!("cached path is outside '{root}': '{rel}'"));
        }
        if !is_safe_relative(Path::new(rel)) {
            return Err(format!("unsafe cached path '{rel}'"));
        }
        // Dependency output is generated by untrusted package scripts too. Apply
        // the same secret-path policy as the source sanitizer before an archive
        // can be persisted on the host or injected into a later guest.
        if rel.split('/').any(|segment| segment == ".git")
            || burnbox_safety::sanitizer::skip_reason(
                Path::new(rel),
                entry.kind == TarKind::Dir,
                true,
            )
            .is_some()
        {
            return Err(format!("cached sensitive path is refused: '{rel}'"));
        }
        if !seen.insert(rel.to_string()) {
            return Err(format!("duplicate cached path '{rel}'"));
        }
        let normalized = match entry.kind {
            TarKind::File => TarEntry {
                path: rel.to_string(),
                kind: TarKind::File,
                data: entry.data,
                link_name: String::new(),
                mode: if entry.mode & 0o777 == 0 {
                    0o644
                } else {
                    entry.mode & 0o777
                },
            },
            TarKind::Dir => TarEntry {
                path: rel.to_string(),
                kind: TarKind::Dir,
                data: Vec::new(),
                link_name: String::new(),
                mode: 0o755,
            },
            TarKind::Symlink => {
                return Err(format!("cached symlink is refused: '{rel}'"));
            }
        };
        writer.add(&normalized)?;
    }
    Ok(writer.finish())
}

fn read_regular_if_present(path: &Path, max_bytes: usize) -> Result<Option<Vec<u8>>, String> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("inspect {}: {e}", path.display())),
    };
    if !metadata.is_file() {
        return Ok(None);
    }
    // Check the directory entry before reading so a malformed or hostile cache
    // file cannot make the host allocate an unbounded buffer.
    if metadata.len() > max_bytes as u64 {
        return Err(format!("cached file is too large: {}", path.display()));
    }
    fs::read(path)
        .map(Some)
        .map_err(|e| format!("read {}: {e}", path.display()))
}

/// Loads and verifies a cache entry. A missing/incomplete entry is a normal
/// cache miss; malformed or tampered content is an error so the caller can
/// rebuild it instead of trusting it.
pub fn load_verified(plan: &CachePlan) -> Result<Option<Vec<u8>>, String> {
    let dir = entry_dir(plan)?;
    let archive_path = dir.join("archive.tar");
    let metadata_path = dir.join("metadata.json");
    let Some(metadata_bytes) = read_regular_if_present(&metadata_path, 64 * 1024)? else {
        return Ok(None);
    };
    let Some(archive) = read_regular_if_present(&archive_path, MAX_CACHE_ARCHIVE_BYTES)? else {
        return Ok(None);
    };
    if metadata_bytes.len() > 64 * 1024 {
        return Err("cached metadata is too large".into());
    }
    let metadata = String::from_utf8(metadata_bytes)
        .map_err(|_| format!("cached metadata is not UTF-8: {}", metadata_path.display()))?;
    if archive.len() > MAX_CACHE_ARCHIVE_BYTES {
        return Err("cached archive is too large".into());
    }
    if !metadata_matches(plan, &archive, &metadata)? {
        return Ok(None);
    }
    let normalized = normalize_archive(&archive, plan.root())?;
    if normalized != archive {
        return Err("cached archive is not in normalized form".into());
    }
    Ok(Some(archive))
}

/// Stores a normalized, verified archive and its metadata atomically.
pub fn store_verified(plan: &CachePlan, archive: &[u8]) -> Result<(), String> {
    let normalized = normalize_archive(archive, plan.root())?;
    let dir = entry_dir(plan)?;
    fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    write_atomic(&dir.join("archive.tar"), &normalized)?;
    write_atomic(
        &dir.join("metadata.json"),
        metadata_for(plan, &normalized).as_bytes(),
    )?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheOutcome {
    Hit,
    Stored,
    /// The optional cache could not be used. The normal run continues.
    Unavailable(String),
}

fn exec_detail(result: &burnbox_backend::traits::ExecResult) -> String {
    let stderr = String::from_utf8_lossy(&result.stderr);
    let stderr = stderr.trim();
    if stderr.is_empty() {
        format!("exit {}", result.exit_code)
    } else {
        // Do not echo package-manager output: it can contain credentials or
        // other sensitive data from the target. The exit code is enough for an
        // optional-cache warning.
        format!("exit {} ({} bytes of stderr suppressed)", result.exit_code, result.stderr.len())
    }
}

/// Restores a verified archive, or builds and stores one on a miss.
///
/// Install/export commands run inside the same sandbox and use the same
/// `exec_env` as the user's command. No host dependency directory is mounted or
/// copied directly. Any failure is reported as `Unavailable`; callers must not
/// turn an optional cache miss into an isolation failure.
pub fn restore_or_build(
    plan: &CachePlan,
    backend: &Arc<dyn HypervisorBackend>,
    handle: &InstanceHandle,
    exec_env: &[(String, String)],
) -> CacheOutcome {
    match load_verified(plan) {
        Ok(Some(archive)) => {
            return match backend.sync_in(handle, &archive) {
                Ok(()) => CacheOutcome::Hit,
                Err(e) => CacheOutcome::Unavailable(format!("cache restore failed: {e}")),
            };
        }
        Ok(None) => {}
        Err(e) => {
            // A corrupt entry is not trusted. Try to replace it with a fresh
            // archive below; if that also fails, the normal run continues.
            let _ = e;
        }
    }

    let installed = match backend.exec(handle, plan.install_command(), exec_env, "/workspace") {
        Ok(result) if result.exit_code == 0 => result,
        Ok(result) => {
            return CacheOutcome::Unavailable(format!(
                "dependency install {} ({})",
                plan.install_command(),
                exec_detail(&result)
            ));
        }
        Err(e) => {
            return CacheOutcome::Unavailable(format!(
                "dependency install {}: {e}",
                plan.install_command()
            ));
        }
    };
    let _ = installed;

    let exported = match backend.exec(handle, plan.export_command(), exec_env, "/workspace") {
        Ok(result) if result.exit_code == 0 && !result.stdout.is_empty() => result,
        Ok(result) => {
            return CacheOutcome::Unavailable(format!(
                "dependency archive export {} ({})",
                plan.export_command(),
                exec_detail(&result)
            ));
        }
        Err(e) => {
            return CacheOutcome::Unavailable(format!(
                "dependency archive export {}: {e}",
                plan.export_command()
            ));
        }
    };
    match store_verified(plan, &exported.stdout) {
        Ok(()) => CacheOutcome::Stored,
        Err(e) => CacheOutcome::Unavailable(format!("cache store refused: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "burnbox-cache-test-{tag}-{}-{}",
            std::process::id(),
            burnbox_core::util::short_random_hex()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn plan_for(target: &Path, source: &[u8]) -> CachePlan {
        CachePlan::new(target, Tier::Linux, source)
            .unwrap()
            .unwrap()
    }

    #[test]
    fn detects_every_supported_lockfile_and_hashes_exact_bytes() {
        for (name, kind) in [
            ("package-lock.json", LockfileKind::Npm),
            ("pnpm-lock.yaml", LockfileKind::Pnpm),
            ("yarn.lock", LockfileKind::Yarn),
            ("Cargo.lock", LockfileKind::Cargo),
        ] {
            let dir = temp_dir(name);
            fs::write(dir.join(name), b"lockfile-v1\n").unwrap();
            let lockfile = detect_lockfile(&dir).unwrap().unwrap();
            assert_eq!(lockfile.kind, kind);
            assert_eq!(lockfile.hash, sha256_hex(b"lockfile-v1\n"));
            let _ = fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn key_changes_with_lockfile_source_manager_and_tier() {
        let dir = temp_dir("key");
        let lock_path = dir.join("package-lock.json");
        fs::write(&lock_path, b"one").unwrap();
        let first = detect_lockfile(&dir).unwrap().unwrap();
        let a = cache_key(&first, Tier::Linux, "source-a");
        assert_eq!(a, cache_key(&first, Tier::Linux, "source-a"));
        assert_ne!(a, cache_key(&first, Tier::Linux, "source-b"));
        assert_ne!(a, cache_key(&first, Tier::Macos, "source-a"));
        fs::write(&lock_path, b"two").unwrap();
        let second = detect_lockfile(&dir).unwrap().unwrap();
        assert_ne!(first.hash, second.hash);
        assert_ne!(a, cache_key(&second, Tier::Linux, "source-a"));
        let mut pnpm = first.clone();
        pnpm.kind = LockfileKind::Pnpm;
        assert_ne!(a, cache_key(&pnpm, Tier::Linux, "source-a"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn verified_round_trip_and_tamper_detection() {
        let _guard = crate::test_env::lock();
        let home = temp_dir("roundtrip-home");
        let previous_home = std::env::var_os("BURNBOX_HOME");
        std::env::set_var("BURNBOX_HOME", &home);
        let dir = temp_dir("roundtrip");
        fs::write(dir.join("Cargo.lock"), b"version = 3\n").unwrap();
        let plan = plan_for(&dir, b"source");
        let mut writer = TarWriter::new();
        writer
            .add(&TarEntry {
                path: "target/debug/example".into(),
                kind: TarKind::File,
                data: b"dependency".to_vec(),
                link_name: String::new(),
                mode: 0o4755,
            })
            .unwrap();
        let archive = writer.finish();
        store_verified(&plan, &archive).unwrap();
        let loaded = load_verified(&plan).unwrap().unwrap();
        assert_eq!(loaded, normalize_archive(&archive, "target").unwrap());
        // Changing the archive must not validate against the old metadata.
        fs::write(entry_dir(&plan).unwrap().join("archive.tar"), b"tampered").unwrap();
        assert!(!matches!(load_verified(&plan), Ok(Some(_))));
        let _ = fs::remove_dir_all(dir);
        match previous_home {
            Some(value) => std::env::set_var("BURNBOX_HOME", value),
            None => std::env::remove_var("BURNBOX_HOME"),
        }
        let _ = fs::remove_dir_all(home);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_lockfile_is_not_read_through() {
        use std::os::unix::fs::symlink;
        let dir = temp_dir("symlink-lockfile");
        let outside = dir.parent().unwrap().join(format!("burnbox-outside-lock-{}", std::process::id()));
        fs::write(&outside, b"outside").unwrap();
        symlink(&outside, dir.join("package-lock.json")).unwrap();
        assert!(detect_lockfile(&dir).unwrap().is_none());
        let _ = fs::remove_file(outside);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn cache_read_limit_is_checked_before_loading() {
        let dir = temp_dir("read-limit");
        let path = dir.join("metadata.json");
        fs::write(&path, vec![b'x'; 64 * 1024 + 1]).unwrap();
        assert!(read_regular_if_present(&path, 64 * 1024).is_err());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn unsafe_archive_paths_and_symlinks_are_refused() {
        for (path, kind, link) in [
            ("../outside", TarKind::File, ""),
            ("/absolute", TarKind::File, ""),
            ("node_modules/link", TarKind::Symlink, "/etc"),
            ("other/file", TarKind::File, ""),
            ("node_modules/.env", TarKind::File, ""),
            ("node_modules/.git/config", TarKind::File, ""),
        ] {
            let mut writer = TarWriter::new();
            let data = if kind == TarKind::File { b"x".to_vec() } else { Vec::new() };
            writer
                .add(&TarEntry {
                    path: path.into(),
                    kind,
                    data,
                    link_name: link.into(),
                    mode: 0o644,
                })
                .unwrap();
            assert!(normalize_archive(&writer.finish(), "node_modules").is_err(), "{path}");
        }
    }
}
