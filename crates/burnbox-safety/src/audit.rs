//! Pre-flight PASS/WARN/FAIL security receipt evaluator. Fails closed.

use burnbox_core::types::{
    AuditCheck, AuditReport, BackendCaps, CheckStatus, NetMode, PrereqReport, SandboxSpec,
};
use burnbox_core::util::parse_size;
use crate::sanitizer::SanitizeReport;

/// Exact, copy-pasteable command that installs the packet filter Tart VMs use
/// for LAN/metadata blocking (`tart run --net-softnet`). Never run by burnbox.
pub const SOFTNET_INSTALL: &str = "brew install openai/tools/softnet";

/// VM backends keep the host gateway on the guest's subnet reachable (Softnet
/// allows it; the capability proxy listens there). Say so rather than claiming
/// loopback is gone.
fn gateway_caveat(caps: &BackendCaps) -> &'static str {
    if caps.egress_filter {
        " (Softnet; gateway host IP reachable for the proxy)"
    } else {
        ""
    }
}

/// The actionable fix when egress is not enforced: prefer the backend's own
/// prereq hint (it already points at `burnbox setup --yes` and carries the
/// SUID fix when Softnet is installed), else the install command.
fn softnet_fix(prereqs: &PrereqReport) -> String {
    for hint in &prereqs.hints {
        if hint.contains("SUID") || hint.contains("passwordless sudo") || hint.contains("--backend tart") {
            return hint.clone();
        }
    }
    if let Some(hint) = prereqs.hints.iter().find(|h| h.contains("burnbox setup")) {
        return hint.clone();
    }
    if let Some(hint) = prereqs.hints.first() {
        return hint.clone();
    }
    format!("run `burnbox setup --yes` or install Softnet: {SOFTNET_INSTALL}")
}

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

    // Egress is only claimed when the backend can actually enforce it at a
    // boundary the sandboxed code cannot bypass (`caps.egress_filter`). A VM
    // backend without that capability has a NAT'd NIC the guest controls: LAN,
    // loopback-to-host and metadata endpoints would be reachable, so we fail
    // closed and print the exact install command instead of pretending.
    let offline_ok = caps.egress_filter || caps.offline_filter;
    // Apple container removes the guest NIC and disables DNS, but that is not
    // proof that every host/runtime service is offline. Keep the useful
    // offline-exec path while making the receipt warn instead of overclaiming.
    let apple_container_offline_request = backend_id == "container"
        && spec.net_mode == NetMode::None
        && caps.offline_filter
        && !caps.egress_filter;
    let net_status = if apple_container_offline_request {
        CheckStatus::Warn
    } else if (spec.net_mode == NetMode::None && offline_ok) || caps.egress_filter {
        CheckStatus::Pass
    } else {
        CheckStatus::Fail
    };
    let net_detail = match spec.net_mode {
        NetMode::None => {
            if apple_container_offline_request {
                "WARN: no container networks and DNS disabled; not proof that all host/runtime services are offline".into()
            } else if offline_ok {
                if caps.egress_filter {
                    "OFFLINE: zero outbound packets (boundary deny)".into()
                } else {
                    "OFFLINE: zero outbound packets (backend network none)".into()
                }
            } else {
                format!(
                    "NOT ENFORCED: this backend has no offline switch — Softnet is what makes the VM default-denied: {}",
                    softnet_fix(prereqs)
                )
            }
        }
        NetMode::Allowlist => {
            if caps.egress_filter {
                format!(
                    "READ-ONLY ALLOWLIST ({} domains) via capability proxy + LAN/METADATA BLOCKED{}",
                    spec.read_only_domains.len(),
                    gateway_caveat(caps)
                )
            } else {
                format!(
                    "NOT ENFORCED: LAN/metadata blocking needs Softnet — {}",
                    softnet_fix(prereqs)
                )
            }
        }
        NetMode::Nat => {
            if caps.egress_filter {
                format!(
                    "NAT via capability proxy + LAN/METADATA BLOCKED{}",
                    gateway_caveat(caps)
                )
            } else {
                format!(
                    "NOT ENFORCED: LAN/metadata blocking needs Softnet — {}",
                    softnet_fix(prereqs)
                )
            }
        }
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
            egress_filter: true,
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
            egress_filter: true,
            ..Default::default()
        };
        let report = evaluate(&s, &SanitizeReport::default(), &caps, &PrereqReport::ready(), &[], "tart");
        assert!(!report.passed);
        assert!(report.render().contains("requires --expose-lan"));
    }

    /// Softnet installed but unable to get root: the audit must name the SUID
    /// fix (the backend's own prereq hint), not tell the user to reinstall.
    #[test]
    fn egress_surfaces_the_suid_fix_when_softnet_is_installed_but_not_root() {
        let caps = BackendCaps {
            kernel_isolation: true,
            auto_localhost: true,
            egress_filter: false,
            ..Default::default()
        };
        let mut prereqs = PrereqReport::ready();
        prereqs.ok = false;
        prereqs.hints.push(
            "Softnet needs root to create its vmnet interface: give it the SUID bit with `sudo chown root:wheel '/opt/homebrew/bin/softnet' && sudo chmod u+s '/opt/homebrew/bin/softnet'` (or configure passwordless sudo)"
                .into(),
        );
        let mut s = spec();
        s.net_mode = NetMode::Allowlist;
        let report = evaluate(&s, &SanitizeReport::default(), &caps, &prereqs, &[], "tart");
        let rendered = report.render();
        assert!(!report.passed);
        assert!(rendered.contains("[FAIL] Egress"), "{rendered}");
        assert!(rendered.contains("chmod u+s"), "{rendered}");
        assert!(
            !rendered.contains("brew install openai/tools/softnet"),
            "must not tell the user to reinstall an installed Softnet: {rendered}"
        );
    }

    /// A VM backend whose NIC is not filtered must fail closed on every net
    /// mode, naming the exact Softnet install command — never claim containment.
    #[test]
    fn egress_fails_closed_without_a_boundary_filter_and_names_softnet() {
        let caps = BackendCaps {
            kernel_isolation: true,
            auto_localhost: true,
            egress_filter: false,
            ..Default::default()
        };
        for mode in [NetMode::None, NetMode::Allowlist, NetMode::Nat] {
            let mut s = spec();
            s.net_mode = mode;
            let report = evaluate(&s, &SanitizeReport::default(), &caps, &PrereqReport::ready(), &[], "tart");
            assert!(!report.passed, "net={mode:?} must fail closed without a filter");
            let rendered = report.render();
            assert!(rendered.contains("[FAIL] Egress"), "{rendered}");
            assert!(
                rendered.contains("brew install openai/tools/softnet"),
                "must print the exact install command: {rendered}"
            );
        }
    }

    #[test]
    fn apple_container_offline_is_not_a_host_wide_offline_claim() {
        let caps = BackendCaps {
            kernel_isolation: true,
            offline_filter: true,
            ..Default::default()
        };
        let mut s = spec();
        s.net_mode = NetMode::None;
        let report = evaluate(
            &s,
            &SanitizeReport::default(),
            &caps,
            &PrereqReport::ready(),
            &[],
            "container",
        );
        let rendered = report.render();
        assert!(rendered.contains("[WARN] Egress"), "{rendered}");
        assert!(rendered.contains("not proof"), "{rendered}");
        assert!(!rendered.contains("zero outbound packets"), "{rendered}");
    }

    #[test]
    fn egress_passes_with_a_boundary_filter_and_claims_no_caveat() {
        let caps = BackendCaps {
            kernel_isolation: true,
            egress_filter: true,
            ..Default::default()
        };
        let mut s = spec();
        s.net_mode = NetMode::Allowlist;
        s.read_only_domains = vec!["registry.npmjs.org".into(), "pypi.org".into()];
        let report = evaluate(&s, &SanitizeReport::default(), &caps, &PrereqReport::ready(), &[], "tart");
        assert!(report.passed, "{}", report.render());
        let rendered = report.render();
        assert!(rendered.contains("[PASS] Egress"), "{rendered}");
        assert!(rendered.contains("READ-ONLY ALLOWLIST (2 domains)"), "{rendered}");
        assert!(rendered.contains("LAN/METADATA BLOCKED"), "{rendered}");
    }
}
