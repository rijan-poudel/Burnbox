//! Auto-router: inspects a target path and selects the isolation tier and profile.
//! Explicit `--tier` / `--profile` overrides always win.

use crate::types::{Profile, Tier};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteDecision {
    pub tier: Tier,
    pub profile: Profile,
    pub signals: Vec<String>,
}

fn has_ext(name: &str, exts: &[&str]) -> bool {
    let lower = name.to_ascii_lowercase();
    exts.iter().any(|e| lower.ends_with(e))
}

/// Detects the tier/profile for a file or directory target.
pub fn detect(target: &Path, fast: bool) -> RouteDecision {
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let lower_name = name.to_ascii_lowercase();

    // Tier 3: native macOS artifacts.
    if has_ext(&lower_name, &[".app", ".dmg", ".pkg", ".xcodeproj", ".xcworkspace"]) {
        return RouteDecision {
            tier: Tier::Macos,
            profile: Profile::Macos,
            signals: vec![format!("macOS artifact '{name}'")],
        };
    }

    // Collect markers from the target directory (and one level of immediate children
    // so a parent folder containing an .app/.dmg can still be detected).
    let mut markers: Vec<String> = Vec::new();
    if target.is_dir() {
        if let Ok(entries) = fs::read_dir(target) {
            for entry in entries.flatten() {
                let fname = entry.file_name().to_string_lossy().into_owned();
                let low = fname.to_ascii_lowercase();
                markers.push(low.clone());
                if has_ext(&low, &[".app", ".dmg", ".pkg", ".xcodeproj", ".xcworkspace"])
                    && entry.path().is_dir()
                {
                    return RouteDecision {
                        tier: Tier::Macos,
                        profile: Profile::Macos,
                        signals: vec![format!("macOS artifact '{fname}'")],
                    };
                }
                if entry.path().is_dir() && low == ".git" {
                    continue;
                }
            }
        }
    }

    let has = |m: &str| markers.iter().any(|x| x == m);
    let has_prefix = |p: &str| markers.iter().any(|x| x.starts_with(p));

    // Android signals take precedence over plain Java/Gradle web projects.
    if has("build.gradle")
        || has("build.gradle.kts")
        || has("androidmanifest.xml")
        || has("settings.gradle")
        || has("settings.gradle.kts")
    {
        let mut signals = vec!["Android/Gradle project".into()];
        if has("build.gradle.kts") {
            signals.push("build.gradle.kts".into());
        }
        if has("androidmanifest.xml") {
            signals.push("AndroidManifest.xml".into());
        }
        return RouteDecision {
            tier: Tier::Linux,
            profile: Profile::Android,
            signals,
        };
    }

    let has_frontend = has("package.json")
        || has_prefix("vite.config.")
        || has_prefix("next.config.")
        || has_prefix("astro.config.")
        || has("index.html")
        || has("angular.json")
        || has("nuxt.config.ts");
    let has_backend = has("pyproject.toml")
        || has("requirements.txt")
        || has("go.mod")
        || has("cargo.toml")
        || has("dockerfile")
        || has("docker-compose.yml")
        || has("docker-compose.yaml");

    if has_frontend {
        let mut signals = Vec::new();
        if has("package.json") {
            signals.push("package.json".into());
        }
        if has_prefix("vite.config.") {
            signals.push("vite.config.*".into());
        }
        if has_prefix("next.config.") {
            signals.push("next.config.*".into());
        }
        return RouteDecision {
            tier: Tier::Linux,
            profile: Profile::Web,
            signals,
        };
    }
    if has_backend {
        let mut signals: Vec<String> = markers
            .iter()
            .filter(|m| {
                matches!(
                    m.as_str(),
                    "pyproject.toml"
                        | "requirements.txt"
                        | "go.mod"
                        | "cargo.toml"
                        | "dockerfile"
                        | "docker-compose.yml"
                        | "docker-compose.yaml"
                )
            })
            .cloned()
            .collect();
        signals.sort();
        return RouteDecision {
            tier: Tier::Linux,
            profile: Profile::Api,
            signals,
        };
    }

    // Single scripts / unknown projects.
    let is_script = target.is_file()
        || has_ext(
            &lower_name,
            &[
                ".sh", ".py", ".js", ".ts", ".mjs", ".rb", ".pl", ".go", ".rs", ".c", ".cpp",
            ],
        );
    if fast && is_script {
        return RouteDecision {
            tier: Tier::Lite,
            profile: Profile::Agent,
            signals: vec!["single script with --fast".into()],
        };
    }
    if is_script {
        return RouteDecision {
            tier: Tier::Linux,
            profile: Profile::Agent,
            signals: vec!["script target".into()],
        };
    }
    RouteDecision {
        tier: Tier::Linux,
        profile: Profile::Agent,
        signals: vec!["generic target".into()],
    }
}

/// Applies explicit overrides while keeping the auto-detected signals for reporting.
pub fn resolve(
    target: &Path,
    fast: bool,
    tier_override: Option<Tier>,
    profile_override: Option<Profile>,
) -> RouteDecision {
    let mut decision = detect(target, fast);
    if let Some(t) = tier_override {
        decision.tier = t;
        decision.signals.push(format!("--tier {t}"));
    }
    if let Some(p) = profile_override {
        decision.profile = p;
        decision.signals.push(format!("--profile {p}"));
    }
    decision
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("burnbox-router-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn detects_macos_artifacts() {
        for name in ["App.app", "installer.dmg", "pkg.pkg", "X.xcodeproj", "Y.xcworkspace"] {
            let d = detect(&Path::new("/tmp").join(name), false);
            assert_eq!(d.tier, Tier::Macos, "{name}");
            assert_eq!(d.profile, Profile::Macos, "{name}");
        }
    }

    #[test]
    fn detects_android_and_web_and_api() {
        let dir = temp_dir("markers");
        for (marker, tier, profile) in [
            ("build.gradle.kts", Tier::Linux, Profile::Android),
            ("AndroidManifest.xml", Tier::Linux, Profile::Android),
            ("package.json", Tier::Linux, Profile::Web),
            ("vite.config.ts", Tier::Linux, Profile::Web),
            ("pyproject.toml", Tier::Linux, Profile::Api),
            ("go.mod", Tier::Linux, Profile::Api),
            ("Cargo.toml", Tier::Linux, Profile::Api),
        ] {
            fs::write(dir.join(marker), "").unwrap();
            let d = detect(&dir, false);
            assert_eq!((d.tier, d.profile), (tier, profile), "{marker}");
            fs::remove_file(dir.join(marker)).unwrap();
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn fast_script_and_overrides() {
        let script = std::env::temp_dir().join("burnbox-test-script.sh");
        fs::write(&script, "#!/bin/sh\ntrue\n").unwrap();
        assert_eq!(detect(&script, true).tier, Tier::Lite);
        assert_eq!(detect(&script, false).tier, Tier::Linux);
        let overridden = resolve(&script, true, Some(Tier::Macos), Some(Profile::Interview));
        assert_eq!(overridden.tier, Tier::Macos);
        assert_eq!(overridden.profile, Profile::Interview);
        let _ = fs::remove_file(script);
    }
}
