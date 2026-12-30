//! Strict host environment allowlist. Host credentials never cross into a sandbox;
//! even explicit `--env KEY=VAL` is refused for sensitive names.

pub const DEFAULT_ALLOWLIST: &[&str] = &["TERM", "LANG", "TZ", "NO_COLOR"];

pub const SENSITIVE_HINTS: &[&str] = &[
    "AWS_",
    "GITHUB_TOKEN",
    "OPENAI_",
    "ANTHROPIC_",
    "DATABASE_URL",
    "STRIPE_",
    "SECRET",
    "KEY",
    "TOKEN",
    "PASS",
    "CREDENTIAL",
    "PRIVATE",
    "COOKIE",
    "AUTH",
    "SSH_",
    "GPG_",
];

pub fn is_sensitive(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    SENSITIVE_HINTS.iter().any(|h| upper.contains(h))
}

/// Returns `(allowed_vars, blocked_names)`.
///
/// `extra` holds user-supplied `--env KEY=VAL` pairs. Explicit variables still
/// cannot use sensitive names, preventing accidental credential forwarding.
pub fn filter_env(
    host_env: impl IntoIterator<Item = (String, String)>,
    extra: &[(String, String)],
) -> (Vec<(String, String)>, Vec<String>) {
    let mut allowed = Vec::new();
    let mut blocked = Vec::new();
    for (k, v) in host_env {
        if DEFAULT_ALLOWLIST.contains(&k.as_str()) && !is_sensitive(&k) {
            allowed.push((k, v));
        } else if is_sensitive(&k) {
            blocked.push(k);
        }
    }
    for (k, v) in extra {
        let valid_name = !k.is_empty()
            && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && !k.starts_with(|c: char| c.is_ascii_digit());
        if is_sensitive(k) || !valid_name {
            blocked.push(format!("{k} (explicit --env rejected: sensitive or invalid name)"));
        } else {
            if let Some(existing) = allowed.iter_mut().find(|(ek, _)| ek == k) {
                existing.1 = v.clone();
            } else {
                allowed.push((k.clone(), v.clone()));
            }
        }
    }
    allowed.sort_by(|a, b| a.0.cmp(&b.0));
    allowed.dedup_by(|a, b| a.0 == b.0);
    blocked.sort();
    blocked.dedup();
    (allowed, blocked)
}

pub fn parse_env_arg(arg: &str) -> Result<(String, String), String> {
    let (k, v) = arg
        .split_once('=')
        .ok_or_else(|| format!("--env expects KEY=VAL, got '{arg}'"))?;
    if k.is_empty()
        || !k
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
        || k.starts_with(|c: char| c.is_ascii_digit())
    {
        return Err(format!("invalid environment variable name '{k}'"));
    }
    Ok((k.to_string(), v.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_credentials() {
        let host = vec![
            ("TERM".into(), "xterm-256color".into()),
            ("LANG".into(), "en_US.UTF-8".into()),
            ("TZ".into(), "UTC".into()),
            ("NO_COLOR".into(), "1".into()),
            ("AWS_SECRET_ACCESS_KEY".into(), "leak".into()),
            ("GITHUB_TOKEN".into(), "leak".into()),
            ("OPENAI_API_KEY".into(), "leak".into()),
            ("ANTHROPIC_API_KEY".into(), "leak".into()),
            ("DATABASE_URL".into(), "leak".into()),
            ("STRIPE_KEY".into(), "leak".into()),
            ("MY_PASSWORD".into(), "leak".into()),
            ("HOME".into(), "/home/user".into()),
        ];
        let (allowed, blocked) = filter_env(host, &[]);
        let names: Vec<&str> = allowed.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(names, vec!["LANG", "NO_COLOR", "TERM", "TZ"]);
        for secret in [
            "AWS_SECRET_ACCESS_KEY",
            "GITHUB_TOKEN",
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "DATABASE_URL",
            "STRIPE_KEY",
            "MY_PASSWORD",
        ] {
            assert!(blocked.iter().any(|b| b == secret), "{secret} not blocked");
        }
    }

    #[test]
    fn explicit_env_cannot_bypass_filter() {
        let (allowed, blocked) = filter_env(
            vec![("TERM".into(), "dumb".into())],
            &[
                ("TZ".into(), "UTC".into()),
                ("MY_API_TOKEN".into(), "oops".into()),
            ],
        );
        assert_eq!(allowed.len(), 2);
        assert!(blocked.iter().any(|b| b.contains("MY_API_TOKEN")));
        assert!(parse_env_arg("TZ=UTC").is_ok());
        assert!(parse_env_arg("BAD").is_err());
    }
}
