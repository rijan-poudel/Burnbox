//! One-way outbound review: unified diff, SHA-256 conflict checks, lossless
//! backups, safe apply, and `undo`.

use burnbox_core::util::{read_tar, sha256_hex, write_atomic, Json};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use crate::sanitizer::hash_tree;
use crate::safefs::remove_under;

const PROTECTED_GIT_PATHS: &[&str] = &[".git/hooks", ".git/config", ".git/index"];

/// Validates a host-relative path from a sandbox before any read or write.
pub fn validate_rel_path(rel: &str) -> Result<PathBuf, String> {
    if rel.is_empty() || rel == "." || rel == ".." {
        return Err(format!("refusing empty or traversal path '{rel}'"));
    }
    if rel.starts_with('/') || rel.contains('\\') || rel.contains('\0') {
        return Err(format!("refusing absolute or backslash path '{rel}'"));
    }
    let p = Path::new(rel);
    if p.components().any(|c| {
        matches!(
            c,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    }) {
        return Err(format!("refusing path traversal in '{rel}'"));
    }
    let norm = rel.trim_end_matches('/').to_ascii_lowercase();
    for protected in PROTECTED_GIT_PATHS {
        if norm == *protected || norm.starts_with(&format!("{protected}/")) {
            return Err(format!("refusing to touch protected git metadata '{rel}'"));
        }
    }
    Ok(p.to_path_buf())
}

/// Refuses to touch a host path that would be reached through a symlinked
/// directory (`host_root/sub -> /etc`, pulling `sub/x`). Every ancestor between
/// `root` and the file must be a real directory, not a symlink.
fn ensure_real_ancestors(root: &Path, rel: &Path) -> Result<(), String> {
    let mut cur = root.to_path_buf();
    let comps: Vec<_> = rel.components().collect();
    for (i, comp) in comps.iter().enumerate() {
        cur.push(comp.as_os_str());
        if i + 1 == comps.len() {
            break;
        }
        match fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(format!(
                    "refusing to pull through symlinked host directory '{}'",
                    cur.display()
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(format!("{}: {e}", cur.display())),
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeKind {
    Added(String),
    Modified { before: String, after: String, patch: String },
    Deleted(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileChange {
    pub path: String,
    pub kind: ChangeKind,
}

fn is_text(bytes: &[u8]) -> bool {
    !bytes.contains(&0) && std::str::from_utf8(bytes).is_ok()
}

/// Minimal LCS-based unified diff (single hunk; bounded input for safety).
pub fn unified_diff(path: &str, before: &[u8], after: &[u8]) -> String {
    let old = String::from_utf8_lossy(before);
    let new = String::from_utf8_lossy(after);
    let a: Vec<&str> = old.lines().collect();
    let b: Vec<&str> = new.lines().collect();
    let mut out = format!("--- a/{path}\n+++ b/{path}\n");
    if a.len() * b.len() > 4_000_000 || !is_text(before) || !is_text(after) {
        out.push_str("@@ -1,+1 @@\n-binary or large file changed\n+binary or large file changed\n");
        return out;
    }
    let n = a.len();
    let m = b.len();
    let mut dp = vec![vec![0usize; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if a[i] == b[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }
    let mut ops: Vec<(char, String)> = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if a[i] == b[j] {
            ops.push((' ', a[i].to_string()));
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            ops.push(('-', a[i].to_string()));
            i += 1;
        } else {
            ops.push(('+', b[j].to_string()));
            j += 1;
        }
    }
    while i < n {
        ops.push(('-', a[i].to_string()));
        i += 1;
    }
    while j < m {
        ops.push(('+', b[j].to_string()));
        j += 1;
    }
    let old_count = ops.iter().filter(|(c, _)| *c == ' ' || *c == '-').count();
    let new_count = ops.iter().filter(|(c, _)| *c == ' ' || *c == '+').count();
    out.push_str(&format!("@@ -1,{old_count} +1,{new_count} @@\n"));
    for (tag, line) in ops {
        out.push_str(&format!("{tag}{line}\n"));
    }
    out
}

/// Computes added, modified, and deleted files between the host repo and the
/// sanitized sandbox workspace.
pub fn compute_diff(host_root: &Path, guest_root: &Path) -> Result<Vec<FileChange>, String> {
    let host = hash_tree(host_root)?;
    let guest = hash_tree(guest_root)?;
    let mut changes = Vec::new();
    for (path, after) in &guest {
        if let Some(before) = host.get(path) {
            if before != after {
                let before_bytes = fs::read(host_root.join(path)).unwrap_or_default();
                let after_bytes = fs::read(guest_root.join(path)).unwrap_or_default();
                let patch = unified_diff(path, &before_bytes, &after_bytes);
                changes.push(FileChange {
                    path: path.clone(),
                    kind: ChangeKind::Modified {
                        before: before.clone(),
                        after: after.clone(),
                        patch,
                    },
                });
            }
        } else {
            changes.push(FileChange {
                path: path.clone(),
                kind: ChangeKind::Added(after.clone()),
            });
        }
    }
    for (path, before) in &host {
        if !guest.contains_key(path) {
            changes.push(FileChange {
                path: path.clone(),
                kind: ChangeKind::Deleted(before.clone()),
            });
        }
    }
    changes.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(changes)
}

pub fn render_diff(changes: &[FileChange]) -> String {
    if changes.is_empty() {
        return "No changes in sandbox workspace.\n".into();
    }
    let mut out = String::new();
    for change in changes {
        match &change.kind {
            ChangeKind::Added(hash) => out.push_str(&format!("added    {}  (sha256 {})\n", change.path, &hash[..12])),
            ChangeKind::Deleted(hash) => out.push_str(&format!("deleted   {}  (sha256 {})\n", change.path, &hash[..12])),
            ChangeKind::Modified { patch, .. } => out.push_str(patch),
        }
    }
    out
}

#[derive(Debug, Clone, Default)]
pub struct PullReport {
    pub applied: Vec<String>,
    pub backed_up: Vec<String>,
}

fn backup_dir(backups_root: &Path, run_id: &str) -> Result<PathBuf, String> {
    let id = burnbox_core::util::is_safe_relative(Path::new(run_id))
        .then(|| run_id.to_string())
        .ok_or_else(|| format!("invalid run id '{run_id}'"))?;
    Ok(backups_root.join(id))
}

fn write_backup_manifest(dir: &Path, backed_up: &[String], removed: &[String]) -> Result<(), String> {
    let mut obj = BTreeMap::new();
    obj.insert(
        "backed_up".into(),
        Json::Arr(backed_up.iter().cloned().map(Json::Str).collect()),
    );
    obj.insert(
        "added_in_run".into(),
        Json::Arr(removed.iter().cloned().map(Json::Str).collect()),
    );
    write_atomic(&dir.join("manifest.json"), Json::Obj(obj).to_json_string().as_bytes())
}

/// Applies changes from `guest_root` to `host_root` after validating every path
/// and checking SHA-256 baselines. Overwritten files are backed up losslessly.
pub fn pull_changes(
    host_root: &Path,
    guest_root: &Path,
    baseline: &BTreeMap<String, String>,
    subpath: Option<&str>,
    force: bool,
    backups_root: &Path,
    run_id: &str,
) -> Result<PullReport, String> {
    let changes = compute_diff(host_root, guest_root)?;
    let mut selected = Vec::new();
    for change in changes {
        validate_rel_path(&change.path)?;
        if let Some(sub) = subpath {
            let sub = sub.trim_end_matches('/');
            if change.path != sub && !change.path.starts_with(&format!("{sub}/")) {
                continue;
            }
        }
        selected.push(change);
    }
    if selected.is_empty() {
        return Ok(PullReport::default());
    }

    // Conflict detection against the host baseline.
    let mut conflicts = Vec::new();
    for change in &selected {
        let host_path = host_root.join(&change.path);
        let current = if host_path.is_file() {
            fs::read(&host_path).ok().map(|b| sha256_hex(&b))
        } else {
            None
        };
        let expected = baseline.get(&change.path).cloned();
        if current != expected {
            conflicts.push(change.path.clone());
        }
    }
    if !conflicts.is_empty() && !force {
        return Err(format!(
            "host files modified since sandbox start: {}. Re-review and pass --force to overwrite (backups are still taken).",
            conflicts.join(", ")
        ));
    }

    let bdir = backup_dir(backups_root, run_id)?;
    fs::create_dir_all(&bdir).map_err(|e| format!("create {}: {e}", bdir.display()))?;
    let mut report = PullReport::default();
    let mut added_paths = Vec::new();

    for change in &selected {
        let rel = validate_rel_path(&change.path)?;
        ensure_real_ancestors(host_root, &rel)?;
        let host_path = host_root.join(&rel);
        // Back up any file that currently exists on the host (including files
        // about to be deleted), and remove any file newly created by the run.
        match &change.kind {
            ChangeKind::Added(_) => {
                added_paths.push(change.path.clone());
            }
            _ => {
                if host_path.is_file() {
                    let backup = bdir.join(&rel);
                    if let Some(parent) = backup.parent() {
                        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                    }
                    fs::copy(&host_path, &backup)
                        .map_err(|e| format!("backup {}: {e}", host_path.display()))?;
                    report.backed_up.push(change.path.clone());
                }
            }
        }
        match &change.kind {
            ChangeKind::Deleted(_) => {
                if host_path.exists() {
                    fs::remove_file(&host_path)
                        .map_err(|e| format!("remove {}: {e}", host_path.display()))?;
                }
            }
            ChangeKind::Added(_) | ChangeKind::Modified { .. } => {
                let guest_path = guest_root.join(&rel);
                let data = fs::read(&guest_path)
                    .map_err(|e| format!("read sandbox file {}: {e}", guest_path.display()))?;
                if let Some(parent) = host_path.parent() {
                    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                write_atomic(&host_path, &data)?;
            }
        }
        report.applied.push(change.path.clone());
    }
    write_backup_manifest(&bdir, &report.backed_up, &added_paths)?;
    Ok(report)
}

/// Losslessly restores the last `pull` for `run_id`.
pub fn undo(run_id: &str, backups_root: &Path, host_root: &Path) -> Result<Vec<String>, String> {
    let bdir = backup_dir(backups_root, run_id)?;
    let manifest_path = bdir.join("manifest.json");
    if !manifest_path.exists() {
        return Err(format!("no backup found for run '{run_id}'"));
    }
    let text = fs::read_to_string(&manifest_path).map_err(|e| e.to_string())?;
    let json = Json::parse(&text)?;
    let restored = json
        .get("backed_up")
        .and_then(Json::as_arr)
        .ok_or("backup manifest missing 'backed_up'")?;
    let added = json
        .get("added_in_run")
        .and_then(Json::as_arr)
        .unwrap_or(&[]);
    let mut out = Vec::new();
    for item in restored {
        let rel = item.as_str().ok_or("invalid backup manifest entry")?;
        let path = validate_rel_path(rel)?;
        ensure_real_ancestors(host_root, &path)?;
        let backup = bdir.join(&path);
        let data = fs::read(&backup).map_err(|e| format!("read backup {}: {e}", backup.display()))?;
        let target = host_root.join(&path);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        write_atomic(&target, &data)?;
        out.push(rel.to_string());
    }
    for item in added {
        if let Some(rel) = item.as_str() {
            let path = validate_rel_path(rel)?;
            ensure_real_ancestors(host_root, &path)?;
            let target = host_root.join(&path);
            if target.is_file() {
                fs::remove_file(&target).map_err(|e| format!("remove {}: {e}", target.display()))?;
            }
        }
    }
    remove_under(backups_root, &bdir)?;
    Ok(out)
}

/// Extracts a tar payload from a sandbox to a staging directory (used by `pull`)
/// while applying the same path validation.
///
/// Only regular files and directories are extracted: a symlink entry is
/// refused outright (nothing in a pull payload may create a link on the host),
/// and after creating parents the canonicalized parent must still be inside the
/// staging root — a tar-slip check that catches any path trick lexical
/// validation missed.
pub fn extract_pull_payload(archive: &[u8], staging: &Path) -> Result<Vec<String>, String> {
    use burnbox_core::util::TarKind;
    let entries = read_tar(archive)?;
    fs::create_dir_all(staging).map_err(|e| format!("create {}: {e}", staging.display()))?;
    let staging_canon = fs::canonicalize(staging)
        .map_err(|e| format!("canonicalize {}: {e}", staging.display()))?;
    let mut names = Vec::new();
    for entry in entries {
        let rel = validate_rel_path(&entry.path)?;
        match entry.kind {
            TarKind::Symlink => {
                return Err(format!(
                    "refusing symlink entry '{}' in a pull payload",
                    entry.path
                ));
            }
            TarKind::Dir => continue,
            TarKind::File => {}
        }
        ensure_real_ancestors(staging, &rel)?;
        let target = staging.join(&rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            let parent_canon = fs::canonicalize(parent)
                .map_err(|e| format!("canonicalize {}: {e}", parent.display()))?;
            if !parent_canon.starts_with(&staging_canon) {
                return Err(format!(
                    "pull payload path escapes staging directory: '{}'",
                    entry.path
                ));
            }
        }
        fs::write(&target, &entry.data)
            .map_err(|e| format!("write {}: {e}", target.display()))?;
        names.push(entry.path);
    }
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unsafe_paths() {
        for bad in [
            "../evil",
            "/etc/passwd",
            ".git/hooks/post-checkout",
            ".git/config",
            ".git/index",
            "a/../../b",
            "a\\..\\b",
        ] {
            assert!(validate_rel_path(bad).is_err(), "accepted {bad}");
        }
        assert_eq!(validate_rel_path("src/app.js").unwrap(), Path::new("src/app.js"));
    }

    #[test]
    fn unified_diff_shows_changes() {
        let patch = unified_diff("a.txt", b"one\ntwo\n", b"one\nthree\n");
        assert!(patch.contains("-two"));
        assert!(patch.contains("+three"));
        assert!(patch.contains("@@"));
    }

    #[test]
    fn pull_and_undo_are_lossless() {
        let base = std::env::temp_dir().join(format!("burnbox-pull-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let host = base.join("host");
        let guest = base.join("guest");
        let backups = base.join("backups");
        fs::create_dir_all(&host).unwrap();
        fs::create_dir_all(&guest).unwrap();
        fs::create_dir_all(&backups).unwrap();
        fs::write(host.join("app.txt"), "v1\n").unwrap();
        fs::write(guest.join("app.txt"), "v2\n").unwrap();
        fs::write(guest.join("new.txt"), "created\n").unwrap();
        let baseline = hash_tree(&host).unwrap();

        // Simulate a host-side edit -> conflict must be detected.
        fs::write(host.join("app.txt"), "host edit\n").unwrap();
        assert!(pull_changes(&host, &guest, &baseline, None, false, &backups, "bb-1").is_err());
        // --force backs up the host edit before applying.
        let report = pull_changes(&host, &guest, &baseline, None, true, &backups, "bb-1").unwrap();
        assert_eq!(report.applied.len(), 2);
        assert_eq!(report.backed_up, vec!["app.txt".to_string()]);
        assert_eq!(fs::read_to_string(host.join("app.txt")).unwrap(), "v2\n");
        assert_eq!(fs::read_to_string(host.join("new.txt")).unwrap(), "created\n");

        let restored = undo("bb-1", &backups, &host).unwrap();
        assert_eq!(restored, vec!["app.txt".to_string()]);
        assert_eq!(fs::read_to_string(host.join("app.txt")).unwrap(), "host edit\n");
        assert!(!host.join("new.txt").exists());
        let _ = fs::remove_dir_all(base);
    }

    #[cfg(unix)]
    #[test]
    fn pull_refuses_to_write_through_a_symlinked_host_directory() {
        use std::os::unix::fs::symlink;
        let base = std::env::temp_dir().join(format!("burnbox-pull-sym-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let host = base.join("host");
        let guest = base.join("guest");
        let outside = base.join("outside");
        let backups = base.join("backups");
        fs::create_dir_all(&host).unwrap();
        fs::create_dir_all(&guest).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(&backups).unwrap();
        // A symlinked directory INSIDE the host repo pointing outside it.
        symlink(&outside, host.join("lib")).unwrap();
        // The sandbox "created" a file under lib/.
        fs::create_dir_all(guest.join("lib")).unwrap();
        fs::write(guest.join("lib").join("x.txt"), "escaped!").unwrap();
        let baseline = hash_tree(&host).unwrap();
        let err = pull_changes(&host, &guest, &baseline, None, true, &backups, "bb-sym")
            .expect_err("pull must refuse to write through a symlinked host dir");
        assert!(err.contains("symlink"), "{err}");
        assert!(
            !outside.join("x.txt").exists(),
            "the pull must not create a file outside the host repo"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn extract_pull_payload_refuses_symlink_entries_and_tar_slip() {
        use burnbox_core::util::{TarKind, TarWriter};
        let base = std::env::temp_dir().join(format!("burnbox-extract-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let staging = base.join("staging");
        fs::create_dir_all(&staging).unwrap();

        let file = |path: &str, data: &[u8]| burnbox_core::util::TarEntry {
            path: path.into(),
            kind: TarKind::File,
            data: data.to_vec(),
            link_name: String::new(),
            mode: 0o644,
        };
        // A regular file extracts fine.
        let mut w = TarWriter::new();
        w.add(&file("src/app.js", b"ok")).unwrap();
        let names = extract_pull_payload(&w.finish(), &staging).unwrap();
        assert_eq!(names, vec!["src/app.js".to_string()]);
        assert_eq!(fs::read(staging.join("src/app.js")).unwrap(), b"ok");

        // A symlink entry is refused, not written as a plain file.
        let mut w = TarWriter::new();
        w.add(&burnbox_core::util::TarEntry {
            path: "link".into(),
            kind: TarKind::Symlink,
            data: vec![],
            link_name: "/etc/passwd".into(),
            mode: 0o777,
        })
        .unwrap();
        let err = extract_pull_payload(&w.finish(), &staging)
            .expect_err("a pull payload must never create a symlink");
        assert!(err.contains("symlink"), "{err}");
        assert!(!staging.join("link").exists());

        // A lexical traversal in the tar header is refused.
        let mut w = TarWriter::new();
        w.add(&file("../escape.txt", b"x")).unwrap();
        let err = extract_pull_payload(&w.finish(), &staging).expect_err("traversal must fail");
        assert!(err.contains("traversal") || err.contains("refusing"), "{err}");
        assert!(!base.join("escape.txt").exists());
        let _ = fs::remove_dir_all(&base);
    }
}
