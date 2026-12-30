//! Built-in workload profiles and domain-glob matching.

use crate::config::Config;
use crate::types::{NetMode, Profile, SandboxSpec};
use crate::util::random_token_hex;
use std::net::IpAddr;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct ProfileSpec {
    pub net_mode: NetMode,
    pub read_only_domains: Vec<String>,
    pub max_mem: String,
    pub max_cpus: u32,
    pub max_disk: String,
    pub clipboard: bool,
    pub gpu: bool,
    pub auto_burn: bool,
}

pub fn domain_matches(pattern: &str, host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();
    if let Some(suffix) = pattern.strip_prefix("*.") {
        host.ends_with(suffix) && host.len() > suffix.len()
    } else {
        host == pattern
    }
}

pub fn domain_in_list(patterns: &[String], host: &str) -> bool {
    patterns.iter().any(|p| domain_matches(p, host))
}

pub fn for_profile(profile: Profile, config: &Config) -> ProfileSpec {
    let d = &config.defaults;
    let read_only = config.read_only_domains(profile).to_vec();
    match profile {
        Profile::Interview => ProfileSpec {
            net_mode: NetMode::Allowlist,
            read_only_domains: read_only,
            max_mem: "2G".into(),
            max_cpus: 2,
            max_disk: "8G".into(),
            clipboard: false,
            gpu: false,
            auto_burn: true,
        },
        Profile::Android => ProfileSpec {
            net_mode: NetMode::Allowlist,
            read_only_domains: read_only,
            max_mem: "6G".into(),
            max_cpus: 4,
            max_disk: "30G".into(),
            clipboard: false,
            gpu: false,
            auto_burn: d.auto_burn,
        },
        Profile::Macos => ProfileSpec {
            net_mode: NetMode::Allowlist,
            read_only_domains: read_only,
            max_mem: d.max_mem.clone(),
            max_cpus: d.max_cpus,
            max_disk: "20G".into(),
            clipboard: false,
            gpu: true,
            auto_burn: d.auto_burn,
        },
        Profile::Agent => ProfileSpec {
            net_mode: if read_only.is_empty() {
                NetMode::Nat
            } else {
                NetMode::Allowlist
            },
            read_only_domains: read_only,
            max_mem: d.max_mem.clone(),
            max_cpus: d.max_cpus,
            max_disk: d.max_disk.clone(),
            clipboard: false,
            gpu: false,
            auto_burn: d.auto_burn,
        },
        Profile::Web | Profile::Api => ProfileSpec {
            net_mode: NetMode::Allowlist,
            read_only_domains: read_only,
            max_mem: d.max_mem.clone(),
            max_cpus: d.max_cpus,
            max_disk: d.max_disk.clone(),
            clipboard: d.clipboard,
            gpu: false,
            auto_burn: d.auto_burn,
        },
    }
}

/// Builds the full `SandboxSpec` by layering CLI overrides on top of the
/// auto-router decision, profile defaults, and user config.
#[allow(clippy::too_many_arguments)]
pub fn build_spec(
    id: String,
    target: PathBuf,
    tier: crate::types::Tier,
    profile: Profile,
    config: &Config,
    net_override: Option<NetMode>,
    allow_domains: Vec<String>,
    allow_upload_domains: Vec<String>,
    gpu: bool,
    clipboard: Option<bool>,
    max_mem: Option<String>,
    max_cpus: Option<u32>,
    max_disk: Option<String>,
    ports: Vec<u16>,
    keep: bool,
    dry_run: bool,
    open_browser: bool,
    include_deps: bool,
    expose_lan: bool,
    fast: bool,
    env: Vec<(String, String)>,
    exec_cmd: Option<String>,
    host_bind: Option<IpAddr>,
) -> SandboxSpec {
    let p = for_profile(profile, config);
    let workdir = crate::types::default_workdir(&id).unwrap_or_else(|_| {
        std::env::temp_dir()
            .join("burnbox")
            .join("state")
            .join("runs")
            .join(&id)
    });
    let egress_log = workdir.join("egress.log");
    let mut read_only = p.read_only_domains.clone();
    for domain in &allow_domains {
        if !read_only.iter().any(|d| d.eq_ignore_ascii_case(domain)) {
            read_only.push(domain.clone());
        }
    }
    let host_bind = host_bind.unwrap_or(config.defaults.host_bind);
    SandboxSpec {
        id,
        target,
        tier,
        profile,
        net_mode: net_override.unwrap_or(p.net_mode),
        allow_domains,
        allow_upload_domains,
        read_only_domains: read_only,
        gpu: gpu || p.gpu,
        clipboard: clipboard.unwrap_or(p.clipboard),
        auto_burn: p.auto_burn && !keep,
        max_mem: max_mem.unwrap_or(p.max_mem),
        max_cpus: max_cpus.unwrap_or(p.max_cpus),
        max_disk: max_disk.unwrap_or(p.max_disk),
        ports,
        preferred_web_ports: config.proxy.preferred_web_ports.clone(),
        poll_interval_ms: config.proxy.poll_interval_ms,
        keep,
        dry_run,
        open_browser: open_browser || config.defaults.open_browser,
        include_deps,
        expose_lan,
        fast,
        env,
        exec_cmd,
        host_bind,
        egress_token: random_token_hex(),
        workdir,
        egress_log,
        proxy_addr: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[test]
    fn glob_matching() {
        assert!(domain_matches("*.npmjs.org", "registry.npmjs.org"));
        assert!(!domain_matches("*.npmjs.org", "npmjs.org"));
        assert!(domain_matches("PYPI.ORG.", "pypi.org"));
        assert!(!domain_matches("pypi.org", "evil-pypi.org"));
    }

    #[test]
    fn profile_defaults_are_strict() {
        let cfg = Config::builtin();
        let iv = for_profile(Profile::Interview, &cfg);
        assert!(!iv.clipboard);
        assert!(!iv.gpu);
        assert!(iv.auto_burn);
        assert_eq!(iv.net_mode, NetMode::Allowlist);
        assert_eq!(iv.max_cpus, 2);
    }

    #[test]
    fn build_spec_applies_overrides() {
        let cfg = Config::builtin();
        let spec = build_spec(
            "bb-test".into(),
            PathBuf::from("/tmp"),
            crate::types::Tier::Linux,
            Profile::Web,
            &cfg,
            Some(NetMode::None),
            vec!["example.com".into()],
            vec!["upload.example.com".into()],
            true,
            Some(false),
            Some("8G".into()),
            Some(2),
            None,
            vec![3000],
            true,
            false,
            false,
            false,
            false,
            false,
            vec![],
            Some("echo hi".into()),
            None,
        );
        assert_eq!(spec.net_mode, NetMode::None);
        assert!(spec.gpu);
        assert_eq!(spec.max_mem, "8G");
        assert_eq!(spec.max_cpus, 2);
        assert!(spec.read_only_domains.contains(&"example.com".into()));
        assert_eq!(spec.allow_upload_domains, vec!["upload.example.com"]);
        assert_eq!(spec.egress_token.len(), 64);
        assert!(!spec.auto_burn);
    }
}
