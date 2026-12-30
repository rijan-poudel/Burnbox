//! Symlink-fenced host filesystem deletion and path checks.

use std::fs;
use std::path::{Component, Path};

/// Returns true if `path` resolves (or lexically resolves) inside `root`.
pub fn is_within(root: &Path, path: &Path) -> bool {
    let root_canon = match fs::canonicalize(root) {
        Ok(c) => c,
        Err(_) => return false,
    };
    let target_canon = match fs::canonicalize(path) {
        Ok(c) => c,
        Err(_) => {
            // Non-existent target: validate its nearest existing ancestor and
            // ensure the remaining components contain no traversal or symlinks.
            let mut ancestor = path.to_path_buf();
            let mut missing = Vec::new();
            while !ancestor.exists() {
                if let Some(name) = ancestor.file_name() {
                    missing.push(name.to_os_string());
                } else {
                    return false;
                }
                match ancestor.parent() {
                    Some(p) if p != ancestor => ancestor = p.to_path_buf(),
                    _ => return false,
                }
            }
            if missing.iter().any(|m| {
                let s = m.to_string_lossy();
                s == "." || s == ".." || s.contains('/') || s.contains('\\')
            }) {
                return false;
            }
            let ancestor_canon = match fs::canonicalize(&ancestor) {
                Ok(c) => c,
                Err(_) => return false,
            };
            return ancestor_canon.starts_with(&root_canon) && ancestor_canon != root_canon;
        }
    };
    target_canon.starts_with(&root_canon) && target_canon != root_canon
}

/// Deletes `target` only if it is strictly inside `allowed_root`.
///
/// Rejects `.`, `..`, the root itself, escaping symlinks, and any path whose
/// parent canonicalizes outside `allowed_root`.
pub fn remove_under(allowed_root: &Path, target: &Path) -> Result<(), String> {
    let root_canon = fs::canonicalize(allowed_root)
        .map_err(|e| format!("cannot canonicalize root {}: {e}", allowed_root.display()))?;

    if target.as_os_str().is_empty() || target == Path::new(".") || target == Path::new("..") {
        return Err("refusing to delete '.' or '..'".into());
    }
    if target
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err("refusing to delete path containing '..'".into());
    }
    let name = target
        .file_name()
        .ok_or_else(|| "refusing to delete root itself".to_string())?;
    if name == "." || name == ".." {
        return Err("refusing to delete '.' or '..'".into());
    }
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent_canon = fs::canonicalize(parent)
        .map_err(|e| format!("cannot canonicalize parent {}: {e}", parent.display()))?;
    if !parent_canon.starts_with(&root_canon) {
        return Err(format!(
            "refusing to delete {}: parent escapes allowed root {}",
            target.display(),
            allowed_root.display()
        ));
    }
    let candidate = parent_canon.join(name);
    if candidate == root_canon {
        return Err("refusing to delete allowed root itself".into());
    }
    // If the target exists, canonicalize it too so symlinks cannot redirect deletion.
    let meta = match fs::symlink_metadata(&candidate) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("stat {}: {e}", candidate.display())),
    };
    if !meta.file_type().is_symlink() {
        let target_canon = fs::canonicalize(&candidate)
            .map_err(|e| format!("canonicalize {}: {e}", candidate.display()))?;
        if !target_canon.starts_with(&root_canon) || target_canon == root_canon {
            return Err(format!(
                "refusing to delete {}: resolves outside allowed root",
                target.display()
            ));
        }
    }
    if meta.is_dir() {
        fs::remove_dir_all(&candidate)
            .map_err(|e| format!("remove_dir_all {}: {e}", candidate.display()))
    } else {
        fs::remove_file(&candidate)
            .map_err(|e| format!("remove_file {}: {e}", candidate.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_traversal_and_escaping_symlinks() {
        let root = std::env::temp_dir().join(format!("burnbox-safefs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("sub")).unwrap();
        std::os::unix::fs::symlink("/etc", root.join("escape")).unwrap();
        let victim = root.join("victim.txt");
        fs::write(&victim, "data").unwrap();

        assert!(remove_under(&root, Path::new(".")).is_err());
        assert!(remove_under(&root, Path::new("..")).is_err());
        assert!(remove_under(&root, &root).is_err());
        assert!(remove_under(&root, &root.join("../outside")).is_err());
        assert!(remove_under(&root, &root.join("escape/passwd")).is_err());
        assert!(victim.exists());
        assert!(remove_under(&root, &root.join("sub")).is_ok());
        assert!(!root.join("sub").exists());
        let _ = fs::remove_dir_all(root);
    }
}
