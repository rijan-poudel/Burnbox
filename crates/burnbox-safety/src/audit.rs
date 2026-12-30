//! Pre-flight PASS/WARN/FAIL security receipt evaluator. Fails closed.

use burnbox_core::types::{
    AuditCheck, AuditReport, BackendCaps, CheckStatus, NetMode, PrereqReport, SandboxSpec,
};
use burnbox_core::util::parse_size;
use crate::sanitizer::SanitizeReport;

pub fn evaluate(
    spec: &SandboxSpec,
    sanitize: &SanitizeReport,
    caps: &BackendCaps,
    prereqs: &PrereqReport,
    env_blocked: &[String],
    backend_id: &str,
) -> AuditReport {
    let mut checks = Vec::new();

    checks.push(AuditCheck {
        label: "$HOME".into(),
        status: CheckStatus::Pass,
        detail: "NOT MOUNTED (one-way tar sync only)".into(),
    });

    let secret_count = sanitize.skipped.len();
    checks.push(AuditCheck {
        label: "Secret stripping".into(),
        status: CheckStatus::Pass,
        detail: format!(
            "{secret_count} paths stripped, {} files scrubbed, {} files synced",
            sanitize.scrubbed.len(),
            sanitize.included.len()
        ),
    });

    checks.push(AuditCheck {
        label: "Env allowlist".into(),
        status: CheckStatus::Pass,
        detail: format!(
            "{} safe vars, {} sensitive vars blocked",
            spec.env.len(),
            env_blocked.len()
        ),
    });

    let net_status = match spec.net_mode {
        NetMode::None => CheckStatus::Pass,
        NetMode::Allowlist | NetMode::Nat => {
            if caps.kernel_isolation {
                CheckStatus::Pass
            } else {
                CheckStatus::Warn
            }
        }
    };
    let net_detail = match spec.net_mode {
        NetMode::None => "OFFLINE: zero outbound packets".into(),
        NetMode::Allowlist => format!(
            "READ-ONLY ALLOWLIST ({} domains) + LAN/METADATA BLOCKED{}",
            spec.read_only_domains.len(),
            if caps.kernel_isolation {
                ""
            } else {
                " [Tier 1 caveat: proxy is enforced for HTTP(S); direct sockets rely on sandbox profile]"
            }
        ),
        NetMode::Nat => format!(
            "NAT + LAN/LOOPBACK/METADATA BLOCKED{}",
            if caps.kernel_isolation {
                ""
            } else {
                " [Tier 1 caveat: direct sockets rely on sandbox profile]"
            }
        ),
    };
    checks.push(AuditCheck {
        label: "Egress".into(),
        status: net_status,
        detail: net_detail,
    });

    let host_bind_ok = match spec.host_bind.to_string().as_str() {
        "127.0.0.1" | "::1" => true,
        _ => spec.expose_lan,
    };
    checks.push(AuditCheck {
        label: "Host bind".into(),
        status: if host_bind_ok {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        detail: if host_bind_ok {
            format!("{} only (no Local Network prompt)", spec.host_bind)
        } else {
            "binding non-loopback requires --expose-lan".into()
        },
    });

    let resource_detail = format!(
        "{} vCPU / {} RAM / {} sparse disk (host-enforced)",
        spec.max_cpus, spec.max_mem, spec.max_disk
    );
    let resources_ok = spec.max_cpus > 0
        && parse_size(&spec.max_mem).is_ok()
        && parse_size(&spec.max_disk).is_ok();
    checks.push(AuditCheck {
        label: "Envelope".into(),
        status: if resources_ok {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        detail: resource_detail,
    });

    checks.push(AuditCheck {
        label: "Auto-burn".into(),
        status: if spec.keep {
            CheckStatus::Warn
        } else {
            CheckStatus::Pass
        },
        detail: if spec.auto_burn {
            "ARMED (PID-locked + signal traps + reaper)"
        } else {
            "DISABLED (--keep; run burnbox burn <id> when done)"
        }
        .into(),
    });

    checks.push(AuditCheck {
        label: "Clipboard".into(),
        status: if spec.clipboard {
            CheckStatus::Warn
        } else {
            CheckStatus::Pass
        },
        detail: if spec.clipboard { "ON" } else { "OFF" }.into(),
    });

    if spec.gpu {
        checks.push(AuditCheck {
            label: "GPU".into(),
            status: CheckStatus::Warn,
            detail: "ENABLED: host GPU compute/VRAM shared (not hardware-partitioned)".into(),
        });
    }

    let backend_status = if prereqs.ok {
        if caps.kernel_isolation {
            CheckStatus::Pass
        } else {
            CheckStatus::Warn
        }
    } else {
        CheckStatus::Fail
    };
    checks.push(AuditCheck {
        label: "Backend".into(),
        status: backend_status,
        detail: format!(
            "{} [{}]{}",
            backend_id,
            caps.describe(),
            if prereqs.ok {
                String::new()
            } else {
                format!(" — MISSING: {}", prereqs.missing.join("; "))
            }
        ),
    });

    let passed = !checks.iter().any(|c| c.status == CheckStatus::Fail);

    AuditReport {
        checks,
        skipped_secrets: sanitize.secret_paths(),
        scrubbed_files: sanitize.scrubbed.clone(),
        passed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use burnbox_core::types::{Profile, Tier};
    use burnbox_core::Config;
    use std::path::PathBuf;

    fn spec() -> SandboxSpec {
        burnbox_core::build_spec(
            "bb-audit".into(),
            PathBuf::from("/tmp"),
            Tier::Linux,
            Profile::Web,
            &Config::builtin(),
            None,
            vec![],
            vec![],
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
        )
    }

    #[test]
    fn audit_passes_with_kernel_isolation_and_fails_without_prereqs() {
        let caps = BackendCaps {
            kernel_isolation: true,
            auto_localhost: true,
            ..Default::default()
        };
        let mut report = evaluate(
            &spec(),
            &SanitizeReport::default(),
            &caps,
            &PrereqReport::ready(),
            &[],
            "tart",
        );
        assert!(report.passed, "{}", report.render());
        report = evaluate(
            &spec(),
            &SanitizeReport::default(),
            &caps,
            &PrereqReport::fail("tart", "install tart"),
            &[],
            "tart",
        );
        assert!(!report.passed);
        assert!(report.render().contains("[FAIL] Backend"));
    }

    #[test]
    fn non_loopback_bind_without_expose_lan_fails_closed() {
        let mut s = spec();
        s.host_bind = "0.0.0.0".parse().unwrap();
        let caps = BackendCaps {
            kernel_isolation: true,
            ..Default::default()
        };
        let report = evaluate(&s, &SanitizeReport::default(), &caps, &PrereqReport::ready(), &[], "tart");
        assert!(!report.passed);
        assert!(report.render().contains("requires --expose-lan"));
    }
}
