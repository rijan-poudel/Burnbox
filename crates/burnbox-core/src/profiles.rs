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

/// Canonicalizes a host or allowlist entry to the bare lowercase hostname:
/// strips an optional `scheme://`, a `/path`, a `:port`, brackets around an
/// IPv6 literal, and a trailing dot.
///
/// Users type `--allow https://api.example.com/v1` as often as
/// `--allow api.example.com`; both must mean the same allowlist entry. Errors
/// on empty input, embedded whitespace, or an unclosed `[`.
pub fn normalize_host(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() || s.contains(char::is_whitespace) {
        return Err(format!("invalid host '{raw}'"));
    }
    let authority = if let Some(rest) = s.split_once("://").map(|(_, a)| a) {
        rest.split('/').next().unwrap_or("")
    } else {
        s.split('/').next().unwrap_or(s)
    };
    let host = if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']').ok_or_else(|| format!("invalid IPv6 host '{raw}'"))?;
        &rest[..end]
    } else if authority.matches(':').count() == 1 {
        authority.rsplit_once(':').unwrap().0
    } else {
        authority
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return Err(format!("empty host in '{raw}'"));
    }
    Ok(host)
}

/// Normalizes an allowlist entry: a leading `*.` wildcard is kept, the rest
/// goes through [`normalize_host`] so `https://api.example.com/v1` and
/// `api.example.com` are the same entry.
pub fn normalize_domain_pattern(raw: &str) -> String {
    let trimmed = raw.trim();
    let (wildcard, rest) = match trimmed.strip_prefix("*.") {
        Some(rest) => (true, rest),
        None => (false, trimmed),
    };
    let host = normalize_host(rest).unwrap_or_else(|_| rest.trim_end_matches('.').to_ascii_lowercase());
    if wildcard {
        format!("*.{host}")
    } else {
        host
    }
}

pub fn domain_matches(pattern: &str, host: &str) -> bool {
    let host = normalize_host(host).unwrap_or_else(|_| host.trim_end_matches('.').to_ascii_lowercase());
    let pattern = normalize_domain_pattern(pattern);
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
    // Every allowlist entry goes through one normalizer: a user who types
    // `--allow https://api.example.com/v1` gets the same entry as
    // `--allow api.example.com`, and `*.` wildcards keep their prefix.
    let allow_domains: Vec<String> = allow_domains
        .iter()
        .map(|d| normalize_domain_pattern(d))
        .filter(|d| !d.is_empty())
        .collect();
    let allow_upload_domains: Vec<String> = allow_upload_domains
        .iter()
        .map(|d| normalize_domain_pattern(d))
        .filter(|d| !d.is_empty())
        .collect();
    let mut read_only: Vec<String> = p
        .read_only_domains
        .iter()
        .map(|d| normalize_domain_pattern(d))
        .collect();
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
        backend: crate::types::BackendSelection::Auto,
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
    fn allowlist_entries_may_be_typed_as_urls_and_still_match() {
        // A user typing `--allow https://api.example.com/v1` must get the same
        // entry as `--allow api.example.com` (and the wildcard form works too).
        for typed in [
            "https://api.example.com/v1",
            "http://api.example.com:8443",
            "API.Example.COM.",
            "api.example.com:443",
            "api.example.com",
        ] {
            assert_eq!(
                normalize_domain_pattern(typed),
                "api.example.com",
                "normalizing {typed}"
            );
            assert!(domain_matches(typed, "api.example.com"), "{typed} must match");
            assert!(
                domain_matches(typed, "https://api.example.com/other"),
                "{typed} must match a URL request host"
            );
        }
        assert_eq!(normalize_domain_pattern("*.NPMJS.org"), "*.npmjs.org");
        assert!(domain_matches("https://*.npmjs.org", "registry.npmjs.org"));
        assert!(!domain_matches("https://*.npmjs.org", "npmjs.org"));

        // And the CLI path (`build_spec`) stores the normalized entries.
        let spec = build_spec(
            "bb-url".into(),
            PathBuf::from("/tmp"),
            crate::types::Tier::Linux,
            Profile::Web,
            &Config::builtin(),
            None,
            vec!["https://api.example.com/v1".into(), "*.npmjs.org".into()],
            vec!["https://upload.example.com".into()],
            false,
            None,
            None,
            None,
            None,
            vec![],
            false,
            false,
            false,
            false,
            false,
            false,
            vec![],
            None,
            None,
        );
        assert_eq!(spec.allow_domains, vec!["api.example.com", "*.npmjs.org"]);
        assert_eq!(spec.allow_upload_domains, vec!["upload.example.com"]);
        assert!(spec.read_only_domains.iter().any(|d| d == "api.example.com"));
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
