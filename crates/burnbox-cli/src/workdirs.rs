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
