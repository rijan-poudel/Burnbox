//! `burnbox.toml` loader (TOML subset: sections, strings, ints, bools, string arrays).
//! Zero configuration is required: `Config::load` falls back to built-in defaults
//! when the config file is absent.

use crate::util::{home_dir, parse_size};
use crate::Profile;
use std::fs;
use std::net::IpAddr;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct Defaults {
    pub tier: String,
    pub net: String,
    pub clipboard: bool,
    pub auto_burn: bool,
    pub open_browser: bool,
    pub max_mem: String,
    pub max_cpus: u32,
    pub max_disk: String,
    pub host_bind: IpAddr,
}

impl Default for Defaults {
    fn default() -> Self {
        Self {
            tier: "auto".into(),
            net: "allowlist".into(),
            clipboard: false,
            auto_burn: true,
            open_browser: false,
            max_mem: "4G".into(),
            max_cpus: 4,
            max_disk: "20G".into(),
            host_bind: "127.0.0.1".parse().unwrap(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Images {
    pub linux_base: String,
    pub macos_base: String,
    /// OCI image used by Apple's `container` backend. Tart cloud images are
    /// not necessarily OCI images, so this has its own configurable value.
    pub container_base: String,
}

impl Default for Images {
    fn default() -> Self {
        Self {
            linux_base: "ghcr.io/cirruslabs/ubuntu:latest".into(),
            macos_base: "ghcr.io/cirruslabs/macos-sequoia-base:latest".into(),
            container_base: "docker.io/library/ubuntu:24.04".into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Proxy {
    pub ignore_ports: Vec<u16>,
    pub preferred_web_ports: Vec<u16>,
    pub poll_interval_ms: u64,
}

impl Default for Proxy {
    fn default() -> Self {
        Self {
            ignore_ports: vec![22, 53, 68, 631, 5353],
            preferred_web_ports: vec![3000, 5173, 4173, 8000, 8080, 4200, 4321, 4000],
            poll_interval_ms: 300,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct AllowList {
    pub web: Vec<String>,
    pub android: Vec<String>,
    pub api: Vec<String>,
    pub agent: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Config {
    pub defaults: Defaults,
    pub images: Images,
    pub proxy: Proxy,
    pub allowlist: AllowList,
}

impl Config {
    /// Built-in defaults matching the documented `burnbox.toml` schema.
    pub fn builtin() -> Self {
        Self {
            defaults: Defaults::default(),
            images: Images::default(),
            proxy: Proxy::default(),
            allowlist: AllowList {
                web: vec![
                    "registry.npmjs.org".into(),
                    "*.npmjs.org".into(),
                    "registry.yarnpkg.com".into(),
                    "pypi.org".into(),
                    "files.pythonhosted.org".into(),
                    "github.com".into(),
                    "*.githubusercontent.com".into(),
                    "crates.io".into(),
                    "static.crates.io".into(),
                    "proxy.golang.org".into(),
                    "sum.golang.org".into(),
                    "fonts.googleapis.com".into(),
                    "fonts.gstatic.com".into(),
                    "cdn.jsdelivr.net".into(),
                    "unpkg.com".into(),
                ],
                android: vec![
                    "dl.google.com".into(),
                    "maven.google.com".into(),
                    "repo.maven.apache.org".into(),
                    "services.gradle.org".into(),
                    "plugins.gradle.org".into(),
                    "github.com".into(),
                    "*.githubusercontent.com".into(),
                ],
                api: vec![
                    "pypi.org".into(),
                    "files.pythonhosted.org".into(),
                    "proxy.golang.org".into(),
                    "sum.golang.org".into(),
                    "crates.io".into(),
                    "static.crates.io".into(),
                    "registry.npmjs.org".into(),
                    "github.com".into(),
                ],
                agent: vec![
                    "registry.npmjs.org".into(),
                    "pypi.org".into(),
                    "crates.io".into(),
                    "proxy.golang.org".into(),
                    "github.com".into(),
                ],
            },
        }
    }

    pub fn config_path() -> Result<std::path::PathBuf, String> {
        if let Ok(p) = std::env::var("BURNBOX_CONFIG") {
            return Ok(std::path::PathBuf::from(p));
        }
        Ok(home_dir()?
            .join(".config")
            .join("burnbox")
            .join("config.toml"))
    }

    /// Loads user configuration; a missing file yields built-in defaults.
    pub fn load() -> Result<Self, String> {
        let path = Self::config_path()?;
        if !path.exists() {
            return Ok(Self::builtin());
        }
        Self::parse_file(&path)
    }

    pub fn parse_file(path: &Path) -> Result<Self, String> {
        let text = fs::read_to_string(path)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        Self::parse_str(&text)
    }

    pub fn parse_str(input: &str) -> Result<Self, String> {
        let mut cfg = Self::builtin();
        let mut section = String::new();
        for (idx, raw) in input.lines().enumerate() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                section = line[1..line.len() - 1].trim().to_ascii_lowercase();
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| format!("config line {}: expected key = value", idx + 1))?;
            let key = key.trim().to_ascii_lowercase();
            let value = value.trim();
            let parse_str = |v: &str| -> Result<String, String> {
                if (v.starts_with('"') && v.ends_with('"'))
                    || (v.starts_with('\'') && v.ends_with('\''))
                {
                    Ok(v[1..v.len() - 1].to_string())
                } else {
                    Err(format!("config line {}: expected quoted string", idx + 1))
                }
            };
            let parse_bool = |v: &str| -> Result<bool, String> {
                match v {
                    "true" => Ok(true),
                    "false" => Ok(false),
                    _ => Err(format!("config line {}: expected true/false", idx + 1)),
                }
            };
            let parse_int = |v: &str| -> Result<u64, String> {
                v.parse().map_err(|_| format!("config line {}: expected integer", idx + 1))
            };
            let parse_str_arr = |v: &str| -> Result<Vec<String>, String> {
                let inner = v
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .ok_or_else(|| format!("config line {}: expected [..] array", idx + 1))?;
                inner
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(parse_str)
                    .collect()
            };
            let parse_u16_arr = |v: &str| -> Result<Vec<u16>, String> {
                let inner = v
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .ok_or_else(|| format!("config line {}: expected [..] array", idx + 1))?;
                inner
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| {
                        s.parse::<u16>()
                            .map_err(|_| format!("config line {}: invalid port '{s}'", idx + 1))
                    })
                    .collect()
            };

            match (section.as_str(), key.as_str()) {
                ("defaults", "tier") => cfg.defaults.tier = parse_str(value)?,
                ("defaults", "net") => cfg.defaults.net = value.to_ascii_lowercase(),
                ("defaults", "clipboard") => cfg.defaults.clipboard = parse_bool(value)?,
                ("defaults", "auto_burn") => cfg.defaults.auto_burn = parse_bool(value)?,
                ("defaults", "open_browser") => cfg.defaults.open_browser = parse_bool(value)?,
                ("defaults", "max_mem") => {
                    parse_size(&parse_str(value)?)?;
                    cfg.defaults.max_mem = parse_str(value)?;
                }
                ("defaults", "max_cpus") => cfg.defaults.max_cpus = parse_int(value)? as u32,
                ("defaults", "max_disk") => {
                    parse_size(&parse_str(value)?)?;
                    cfg.defaults.max_disk = parse_str(value)?;
                }
                ("defaults", "host_bind") => {
                    cfg.defaults.host_bind = parse_str(value)?
                        .parse()
                        .map_err(|e| format!("config line {}: invalid host_bind: {e}", idx + 1))?
                }
                ("images", "linux_base") => cfg.images.linux_base = parse_str(value)?,
                ("images", "macos_base") => cfg.images.macos_base = parse_str(value)?,
                ("images", "container_base") => {
                    cfg.images.container_base = parse_str(value)?
                }
                ("proxy", "ignore_ports") => cfg.proxy.ignore_ports = parse_u16_arr(value)?,
                ("proxy", "preferred_web_ports") => {
                    cfg.proxy.preferred_web_ports = parse_u16_arr(value)?
                }
                ("proxy", "poll_interval_ms") => cfg.proxy.poll_interval_ms = parse_int(value)?,
                ("allowlist.web", "read_only") => cfg.allowlist.web = parse_str_arr(value)?,
                ("allowlist.android", "read_only") => cfg.allowlist.android = parse_str_arr(value)?,
                ("allowlist.api", "read_only") => cfg.allowlist.api = parse_str_arr(value)?,
                ("allowlist.agent", "read_only") => cfg.allowlist.agent = parse_str_arr(value)?,
                _ => {
                    return Err(format!(
                        "config line {}: unknown key '{}.{}'",
                        idx + 1,
                        section,
                        key
                    ))
                }
            }
        }
        Ok(cfg)
    }

    pub fn read_only_domains(&self, profile: Profile) -> &[String] {
        match profile {
            Profile::Web => &self.allowlist.web,
            Profile::Android => &self.allowlist.android,
            Profile::Api => &self.allowlist.api,
            Profile::Agent => &self.allowlist.agent,
            Profile::Macos | Profile::Interview => &[],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
# Burnbox config
[defaults]
tier = "auto"
net = "allowlist"
clipboard = false
auto_burn = true
max_mem = "4G"
max_cpus = 4
max_disk = "20G"
host_bind = "127.0.0.1"

[images]
linux_base = "ghcr.io/cirruslabs/ubuntu:latest"
macos_base = "ghcr.io/cirruslabs/macos-sequoia-base:latest"
container_base = "docker.io/library/ubuntu:24.04"

[proxy]
ignore_ports = [22, 53, 68, 631, 5353]
preferred_web_ports = [3000, 5173, 4173, 8000, 8080, 4200, 4321, 4000]
poll_interval_ms = 300

[allowlist.web]
read_only = ["registry.npmjs.org", "*.npmjs.org", "pypi.org"]
"#;

    #[test]
    fn parses_documented_schema() {
        let cfg = Config::parse_str(SAMPLE).unwrap();
        assert_eq!(cfg.defaults.max_mem, "4G");
        assert_eq!(cfg.proxy.preferred_web_ports.len(), 8);
        assert_eq!(cfg.allowlist.web.len(), 3);
        assert_eq!(cfg.read_only_domains(Profile::Web)[0], "registry.npmjs.org");
    }

    #[test]
    fn builtin_defaults_are_valid() {
        let cfg = Config::builtin();
        assert!(parse_size(&cfg.defaults.max_mem).is_ok());
        assert!(parse_size(&cfg.defaults.max_disk).is_ok());
        assert!(cfg.read_only_domains(Profile::Android).contains(&"dl.google.com".to_string()));
    }

    #[test]
    fn rejects_malformed_config() {
        assert!(Config::parse_str("[defaults]\nmax_mem = 4G\n").is_err());
        assert!(Config::parse_str("[unknown]\nfoo = \"bar\"\n").is_err());
    }

}
