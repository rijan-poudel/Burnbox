//! Sandbox workspace snapshot paths, baseline hashing, and log append helpers.

use burnbox_core::util::{now_iso8601, write_atomic, Json};
use burnbox_safety::sanitizer::hash_tree;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

pub fn mirror_dir(workdir: &Path) -> PathBuf {
    workdir.join("sandbox").join("workspace")
}

/// The sandbox workspace a kept run left behind, whichever backend produced
/// it: a Tart guest export (`pulled/`) wins, otherwise the host-side mirror
/// (`sandbox/workspace`, staged for Tier 1 and mock runs). `None` when neither
/// exists — the caller turns that into the "was this run kept?" error.
///
/// Tart runs never stage the mirror (`sync_in` goes straight into the guest),
/// so requiring the mirror here made `burnbox diff` / `pull` fail for every
/// real-VM run even though `pulled/` held the exported workspace.
pub fn guest_snapshot(workdir: &Path) -> Option<PathBuf> {
    let pulled = workdir.join("pulled");
    if pulled.is_dir() {
        return Some(pulled);
    }
    let mirror = mirror_dir(workdir);
    if mirror.is_dir() {
        return Some(mirror);
    }
    None
}

pub fn baseline_path(workdir: &Path) -> PathBuf {
    workdir.join("baseline.json")
}

pub fn baseline_map(target: &Path) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    for (k, v) in hash_tree(target)? {
        // Baseline only tracks files that actually exist on the host target.
        if target.join(&k).is_file() {
            map.insert(k, v);
        }
    }
    Ok(map)
}

pub fn save_baseline(workdir: &Path, map: &BTreeMap<String, String>) -> Result<(), String> {
    let mut obj = BTreeMap::new();
    for (k, v) in map {
        obj.insert(k.clone(), Json::Str(v.clone()));
    }
    write_atomic(&baseline_path(workdir), Json::Obj(obj).to_json_string().as_bytes())
}

pub fn load_baseline(workdir: &Path) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Ok(text) = fs::read_to_string(baseline_path(workdir)) else {
        return out;
    };
    let Ok(json) = Json::parse(&text) else {
        return out;
    };
    if let Json::Obj(map) = json {
        for (k, v) in map {
            if let Json::Str(s) = v {
                out.insert(k, s);
            }
        }
    }
    out
}

pub fn append_log(path: &Path, line: &str) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{} {}", now_iso8601(), line);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("bb-workdirs-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn guest_snapshot_prefers_the_tart_export_then_the_mirror() {
        let wd = tmp("snap");
        // A Tart run: only the guest export exists (no host mirror).
        fs::create_dir_all(wd.join("pulled")).unwrap();
        assert_eq!(guest_snapshot(&wd), Some(wd.join("pulled")));
        // A Tier 1/mock run: only the mirror exists.
        fs::remove_dir_all(wd.join("pulled")).unwrap();
        fs::create_dir_all(mirror_dir(&wd)).unwrap();
        assert_eq!(guest_snapshot(&wd), Some(mirror_dir(&wd)));
        // Both: the guest export wins (it is what the sandbox actually ran).
        fs::create_dir_all(wd.join("pulled")).unwrap();
        assert_eq!(guest_snapshot(&wd), Some(wd.join("pulled")));
        // Neither: no snapshot, so the caller reports "was this run kept?".
        let empty = tmp("snap-empty");
        assert_eq!(guest_snapshot(&empty), None);
        let _ = fs::remove_dir_all(&wd);
        let _ = fs::remove_dir_all(&empty);
    }
}
