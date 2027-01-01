//! One-way, deterministic secret-stripping repo sanitizer producing a POSIX tar
//! stream. Nothing is ever mounted from the host: files cross the boundary only
//! through this scrubbed archive.

use burnbox_core::util::{read_tar, sha256_hex, TarEntry, TarKind, TarWriter};
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

#[derive(Debug, Clone, Copy, Default)]
pub struct SanitizeOptions {
    pub include_deps: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedPath {
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SanitizeReport {
    pub included: Vec<String>,
    pub skipped: Vec<SkippedPath>,
    pub scrubbed: Vec<String>,
    pub total_bytes: u64,
}

impl SanitizeReport {
    pub fn secret_paths(&self) -> Vec<String> {
        self.skipped.iter().map(|s| s.path.clone()).collect()
    }
}

const DEP_DIRS: &[&str] = &[
    "node_modules",
    ".next",
    ".venv",
    "__pycache__",
    "target",
    ".gradle",
];

const SECRET_DIRS: &[&str] = &[".ssh", ".aws", ".gnupg", ".kube", ".azure", ".gcloud"];

const EXACT_SECRETS: &[&str] = &[
    ".env",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "local.properties",
    "credentials.json",
];

const SECRET_SUFFIXES: &[&str] = &[".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"];

const SSH_KEY_PREFIXES: &[&str] = &["id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"];

const ENV_ALLOWED: &[&str] = &[".env.example", ".env.sample", ".env.template"];

fn rel_str(rel: &Path) -> String {
    rel.to_string_lossy().replace('\\', "/")
}

/// Returns a human-readable skip reason, or `None` when the path is admissible.
pub fn skip_reason(rel: &Path, is_dir: bool, include_deps: bool) -> Option<&'static str> {
    let s = rel_str(rel);
    let lower = s.to_ascii_lowercase();
    let segments: Vec<&str> = s.split('/').collect();
    let name = segments.last().copied().unwrap_or("");
    let name_lower = name.to_ascii_lowercase();

    if segments.iter().any(|seg| SECRET_DIRS.contains(seg)) {
        return Some("host credential directory");
    }
    if s.starts_with(".git/hooks/") || s == ".git/hooks" {
        return Some("git hooks (code execution on host)");
    }
    if s == ".docker/config.json" || s.starts_with(".docker/config.json/") {
        return Some("docker registry credentials");
    }
    if !include_deps && is_dir && DEP_DIRS.contains(&name_lower.as_str()) {
        return Some("platform-specific dependency directory");
    }
    if !include_deps && segments.iter().any(|seg| DEP_DIRS.contains(seg)) {
        return Some("platform-specific dependency directory");
    }
    if EXACT_SECRETS.contains(&name_lower.as_str()) {
        return Some("secret file");
    }
    if name_lower.starts_with(".env.") && !ENV_ALLOWED.contains(&name_lower.as_str()) {
        return Some("environment secret file");
    }
    if SSH_KEY_PREFIXES.iter().any(|p| name_lower.starts_with(p)) {
        return Some("SSH private key");
    }
    if SECRET_SUFFIXES.iter().any(|p| name_lower.ends_with(p)) {
        return Some("private key / certificate");
    }
    if name_lower.contains("serviceaccount") && name_lower.ends_with(".json") {
        return Some("service account credentials");
    }
    let _ = (lower, is_dir);
    None
}

pub fn has_embedded_credentials(line: &str) -> bool {
    let l = line.to_ascii_lowercase();
    if let Some(idx) = l.find("://") {
        let authority = &l[idx + 3..];
        let authority = authority.split(['/', '"', '\'', ' ', '\t']).next().unwrap_or("");
        if let Some(at) = authority.rfind('@') {
            if authority[..at].contains(':') {
                return true;
            }
        }
    }
    false
}

/// Scrubs credential-bearing lines from `.git/config`.
pub fn scrub_git_config(content: &str) -> Option<String> {
    let mut changed = false;
    let mut out = String::with_capacity(content.len());
    for line in content.lines() {
        let lower = line.trim_start().to_ascii_lowercase();
        let bad = lower.contains("credential")
            || lower.contains("extraheader")
            || lower.contains("includeif")
            || has_embedded_credentials(line);
        if bad {
            changed = true;
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    if changed {
        Some(out)
    } else {
        None
    }
}

fn canonical_within(root_canon: &Path, path: &Path) -> bool {
    match fs::canonicalize(path) {
        Ok(c) => c.starts_with(root_canon),
        Err(_) => false,
    }
}

struct Walker<'a> {
    root: &'a Path,
    root_canon: PathBuf,
    opts: SanitizeOptions,
    writer: TarWriter,
    report: SanitizeReport,
}

impl<'a> Walker<'a> {
    fn new(root: &'a Path, opts: SanitizeOptions) -> Result<Self, String> {
        // Fail closed if the target itself is a symlink (e.g. a planted
        // `/project -> /Users/me`): canonicalize() would follow it and copy an
        // unrelated tree. A real target path is a real directory.
        if let Ok(m) = fs::symlink_metadata(root) {
            if m.file_type().is_symlink() {
                return Err(format!(
                    "target {} is a symlink; refusing to follow it (pass the real directory)",
                    root.display()
                ));
            }
        }
        let root_canon = fs::canonicalize(root)
            .map_err(|e| format!("canonicalize {}: {e}", root.display()))?;
        if !root_canon.is_dir() {
            return Err(format!("target {} is not a directory", root.display()));
        }
        Ok(Self {
            root,
            root_canon,
            opts,
            writer: TarWriter::new(),
            report: SanitizeReport::default(),
        })
    }

    fn add(&mut self, entry: &TarEntry) -> Result<(), String> {
        self.writer.add(entry)?;
        self.report.included.push(entry.path.clone());
        self.report.total_bytes += entry.data.len() as u64;
        Ok(())
    }

    fn skip(&mut self, rel: &Path, reason: &str) {
        self.report.skipped.push(SkippedPath {
            path: rel_str(rel),
            reason: reason.to_string(),
        });
    }

    fn visit_dir(&mut self, dir: &Path, rel_dir: &Path) -> Result<(), String> {
        if !canonical_within(&self.root_canon, dir) {
            self.skip(rel_dir, "directory symlink escapes root");
            return Ok(());
        }
        let mut entries: Vec<_> = fs::read_dir(dir)
            .map_err(|e| format!("read_dir {}: {e}", dir.display()))?
            .flatten()
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name();
            let name_str = name.to_string_lossy().into_owned();
            let rel = if rel_dir.as_os_str().is_empty() {
                PathBuf::from(&name_str)
            } else {
                rel_dir.join(&name_str)
            };
            let path = entry.path();
            // IMPORTANT: `symlink_metadata`, not `DirEntry::file_type()` /
            // `metadata()`. `read_dir` + `path.is_dir()` follows symlinks, so a
            // symlinked directory would be read THROUGH and its contents copied
            // out of the tree (e.g. a `node_modules` symlink → host cache).
            // With symlink_metadata a symlinked dir is a symlink: it becomes a
            // safe tar symlink (or is skipped), and is never traversed.
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) => {
                    self.skip(&rel, &format!("unreadable metadata: {e}"));
                    continue;
                }
            };
            let file_type = meta.file_type();

            if file_type.is_symlink() {
                self.visit_symlink(&path, &rel)?;
                continue;
            }
            if file_type.is_dir() {
                if let Some(reason) = skip_reason(&rel, true, self.opts.include_deps) {
                    self.skip(&rel, reason);
                    continue;
                }
                self.add(&TarEntry {
                    path: rel_str(&rel),
                    kind: TarKind::Dir,
                    data: Vec::new(),
                    link_name: String::new(),
                    mode: 0o755,
                })?;
                self.visit_dir(&path, &rel)?;
                continue;
            }
            if !file_type.is_file() {
                self.skip(&rel, "unsupported special file");
                continue;
            }
            if let Some(reason) = skip_reason(&rel, false, self.opts.include_deps) {
                self.skip(&rel, reason);
                continue;
            }
            let mut data = fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
            if rel_str(&rel) == ".git/config" {
                if let Some(scrubbed) = scrub_git_config(&String::from_utf8_lossy(&data)) {
                    self.report.scrubbed.push(rel_str(&rel));
                    data = scrubbed.into_bytes();
                }
            }
            // Strip the special bits: a setuid/setgid bit on a host file has no
            // meaning inside the sandbox and must never be carried across.
            let mode = meta.permissions().mode() & 0o777;
            self.add(&TarEntry {
                path: rel_str(&rel),
                kind: TarKind::File,
                data,
                link_name: String::new(),
                mode: if mode == 0 { 0o644 } else { mode },
            })?;
        }
        Ok(())
    }

    fn visit_symlink(&mut self, path: &Path, rel: &Path) -> Result<(), String> {
        let target = match fs::read_link(path) {
            Ok(t) => t,
            Err(e) => {
                self.skip(rel, &format!("unreadable symlink: {e}"));
                return Ok(());
            }
        };
        let resolved = if target.is_absolute() {
            target.clone()
        } else {
            path.parent().unwrap_or(self.root).join(&target)
        };
        let resolved_canon = match fs::canonicalize(&resolved) {
            Ok(c) => c,
            Err(_) => {
                self.skip(rel, "dangling or escaping symlink");
                return Ok(());
            }
        };
        if !resolved_canon.starts_with(&self.root_canon) {
            self.skip(rel, "escaping symlink");
            return Ok(());
        }
        if let Some(reason) = skip_reason(rel, false, self.opts.include_deps) {
            self.skip(rel, reason);
            return Ok(());
        }
        let rel_target = resolved_canon
            .strip_prefix(&self.root_canon)
            .unwrap_or(&resolved_canon);
        self.add(&TarEntry {
            path: rel_str(rel),
            kind: TarKind::Symlink,
            data: Vec::new(),
            link_name: rel_str(rel_target),
            mode: 0o777,
        })
    }
}

/// Scans the repo without building the tar archive (used by `burnbox audit`).
pub fn scan(root: &Path, opts: SanitizeOptions) -> Result<SanitizeReport, String> {
    Ok(sanitize_to_tar(root, opts)?.1)
}

/// Produces a scrubbed tar archive and a full report of every skipped/scrubbed path.
pub fn sanitize_to_tar(
    root: &Path,
    opts: SanitizeOptions,
) -> Result<(Vec<u8>, SanitizeReport), String> {
    let mut walker = Walker::new(root, opts)?;
    let empty = PathBuf::new();
    walker.visit_dir(walker.root, &empty)?;
    Ok((walker.writer.finish(), walker.report))
}

/// Extracts a sanitized tar archive into `dest`, refusing path traversal and
/// symlinks that escape `dest`.
pub fn extract_safely(archive: &[u8], dest: &Path) -> Result<Vec<String>, String> {
    fs::create_dir_all(dest).map_err(|e| format!("create {}: {e}", dest.display()))?;
    let dest_canon = fs::canonicalize(dest).map_err(|e| e.to_string())?;
    let entries = read_tar(archive)?;
    let mut written = Vec::new();
    for entry in entries {
        let rel = Path::new(&entry.path);
        if !burnbox_core::util::is_safe_relative(rel) {
            return Err(format!("refusing unsafe archive path '{}'", entry.path));
        }
        let target = dest.join(rel);
        match entry.kind {
            TarKind::Dir => {
                fs::create_dir_all(&target)
                    .map_err(|e| format!("create dir {}: {e}", target.display()))?;
            }
            TarKind::File => {
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)
                        .map_err(|e| format!("create parent {}: {e}", parent.display()))?;
                }
                if !canonical_within(&dest_canon, &parent_of(&target)) {
                    return Err(format!("archive path escapes destination: '{}'", entry.path));
                }
                fs::write(&target, &entry.data)
                    .map_err(|e| format!("write {}: {e}", target.display()))?;
            }
            TarKind::Symlink => {
                let link_rel = Path::new(&entry.link_name);
                if link_rel.is_absolute() || !burnbox_core::util::is_safe_relative(link_rel) {
                    return Err(format!("refusing unsafe symlink '{}'", entry.link_name));
                }
                // Compare against the canonical destination: on macOS `temp_dir`
                // lives under /var, a symlink to /private/var, so a non-canonical
                // `dest` would spuriously fail `starts_with`.
                let link_target = dest_canon.join(link_rel);
                if !link_target.starts_with(&dest_canon) {
                    return Err(format!("archive symlink escapes destination: {}", entry.path));
                }
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                #[cfg(unix)]
                std::os::unix::fs::symlink(link_rel, &target)
                    .map_err(|e| format!("symlink {}: {e}", target.display()))?;
                #[cfg(not(unix))]
                {
                    let _ = link_target;
                    return Err("symlinks are unsupported on this host".into());
                }
            }
        }
        written.push(entry.path);
    }
    Ok(written)
}

fn parent_of(path: &Path) -> PathBuf {
    path.parent().unwrap_or(path).to_path_buf()
}

/// Computes SHA-256 for every regular file under `root`, keyed by relative path.
/// Used for baseline diffs and safe pull conflict detection.
pub fn hash_tree(root: &Path) -> Result<std::collections::BTreeMap<String, String>, String> {
    let mut map = std::collections::BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    let root_canon = fs::canonicalize(root).map_err(|e| e.to_string())?;
    while let Some(dir) = stack.pop() {
        if !canonical_within(&root_canon, &dir) {
            continue;
        }
        for entry in fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))? {
            let entry = entry.map_err(|e| e.to_string())?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == ".git" || DEP_DIRS.contains(&name.to_ascii_lowercase().as_str()) {
                continue;
            }
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .map_err(|e| e.to_string())?
                    .to_string_lossy()
                    .replace('\\', "/");
                let bytes = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
                map.insert(rel, sha256_hex(&bytes));
            }
        }
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubber_rules() {
        for p in [
            ".env", ".env.local", "id_rsa", "id_ed25519", "server.pem",
            "client.key", "cert.p12", "store.jks", ".npmrc", "local.properties",
            "credentials.json", "serviceAccountKey.json", ".ssh/config",
            ".aws/credentials", ".git/hooks/pre-commit", ".docker/config.json",
            "node_modules/pkg/index.js", ".venv/bin/python",
        ] {
            assert!(
                skip_reason(Path::new(p), false, false).is_some(),
                "expected {p} to be dropped"
            );
        }
        for p in [".env.example", ".env.sample", ".env.template", "src/app.js", "README.md"] {
            assert!(
                skip_reason(Path::new(p), false, false).is_none(),
                "expected {p} to be kept"
            );
        }
        assert!(skip_reason(Path::new("node_modules"), true, true).is_none());
        assert!(has_embedded_credentials("url = https://alice:s3cr3t@github.com/org/repo.git"));
        assert!(!has_embedded_credentials("url = https://github.com/org/repo.git"));
        let scrubbed = scrub_git_config(
            "[remote \"origin\"]\n\turl = https://user:pat@github.com/a/b.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[http]\n\textraheader = Authorization: Bearer x\n[includeIf \"gitdir: /tmp\"]\n\tpath = /tmp/evil\n",
        )
        .unwrap();
        assert!(scrubbed.contains("fetch = +refs/heads/*:refs/remotes/origin/*"));
        assert!(!scrubbed.contains("user:pat@"));
        assert!(!scrubbed.contains("extraheader"));
        assert!(!scrubbed.contains("includeIf"));
    }

    #[test]
    fn sanitize_and_extract_roundtrip() {
        let dir = std::env::temp_dir().join(format!("burnbox-sanitizer-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".aws")).unwrap();
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(dir.join(".env.local"), "SECRET=1").unwrap();
        fs::write(dir.join(".env.example"), "PUBLIC=1").unwrap();
        fs::write(dir.join("src/app.js"), "console.log('ok');").unwrap();
        fs::write(dir.join(".aws/credentials"), "aws_secret=1").unwrap();
        std::os::unix::fs::symlink("../../etc/passwd", dir.join("escape")).unwrap();

        let (tar, report) = sanitize_to_tar(&dir, SanitizeOptions::default()).unwrap();
        let skipped = report.secret_paths();
        assert!(skipped.contains(&".env.local".to_string()));
        assert!(skipped.contains(&".aws".to_string()));
        assert!(skipped.contains(&"escape".to_string()));
        assert!(report.included.contains(&".env.example".to_string()));

        let out = dir.join("out");
        extract_safely(&tar, &out).unwrap();
        assert_eq!(fs::read_to_string(out.join("src/app.js")).unwrap(), "console.log('ok');");
        assert!(!out.join(".env.local").exists());
        assert!(!out.join("escape").exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_directory_is_never_followed() {
        use std::os::unix::fs::symlink;
        let base = std::env::temp_dir().join(format!("burnbox-symdir-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let repo = base.join("repo");
        let outside = base.join("outside");
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(repo.join("keep.txt"), "in-repo").unwrap();
        fs::write(outside.join("host-secret.txt"), "TOP SECRET").unwrap();
        // A symlinked directory inside the repo that points OUT of it.
        symlink(&outside, repo.join("linked-cache")).unwrap();

        let (tar, report) = sanitize_to_tar(&repo, SanitizeOptions::default()).unwrap();
        let text = String::from_utf8_lossy(&tar);
        assert!(
            !text.contains("host-secret.txt") && !text.contains("TOP SECRET"),
            "content behind a symlinked directory must never be read: {text}"
        );
        // The link itself is either kept as a safe (escaping => skipped) entry
        // or dropped, but never traversed.
        assert!(
            report
                .skipped
                .iter()
                .any(|s| s.path.contains("linked-cache")) || !text.contains("linked-cache"),
            "linked-cache should be skipped or emitted as a link, never a dir: {:?}",
            report.skipped
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn target_that_is_a_symlink_is_refused_and_setuid_bits_are_stripped() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let base = std::env::temp_dir().join(format!("burnbox-suid-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let real = base.join("real");
        fs::create_dir_all(&real).unwrap();
        fs::write(real.join("tool.sh"), "#!/bin/sh\n").unwrap();
        fs::set_permissions(real.join("tool.sh"), fs::Permissions::from_mode(0o4755)).unwrap();

        // A symlinked target is refused outright (fail closed).
        let link = base.join("link");
        symlink(&real, &link).unwrap();
        let err = sanitize_to_tar(&link, SanitizeOptions::default()).unwrap_err();
        assert!(err.contains("symlink"), "expected symlink refusal: {err}");

        // The real target sanitizes, but never carries the setuid bit.
        let (tar, _report) = sanitize_to_tar(&real, SanitizeOptions::default()).unwrap();
        let entries = read_tar(&tar).unwrap();
        let tool = entries.iter().find(|e| e.path == "tool.sh").unwrap();
        assert_eq!(tool.mode & 0o7000, 0, "setuid/setgid/sticky leaked: {:o}", tool.mode);
        assert_eq!(tool.mode & 0o111, 0o111, "exec bits kept: {:o}", tool.mode);
        let _ = fs::remove_dir_all(&base);
    }
}
