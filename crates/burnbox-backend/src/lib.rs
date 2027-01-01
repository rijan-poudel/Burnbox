//! Hypervisor-neutral backend trait, concrete drivers, and fail-closed selection.

pub mod container;
pub mod mock;
pub mod seatbelt;
pub mod tart;
pub mod traits;

/// Tests in this crate run in parallel, but the fake-CLI tests temporarily
/// replace the process-wide `PATH`. Serialize those tests so one test cannot
/// restore the real path while another test is still invoking its shim.
#[cfg(test)]
pub(crate) static TEST_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub use container::ContainerBackend;
pub use mock::MockBackend;
pub use seatbelt::SeatbeltBackend;
pub use tart::{is_protected_base, TartBackend};
pub use traits::{
    ExecResult, GuestTransport, HypervisorBackend, InstanceHandle, SnapshotMeta,
};

use std::process::Command;
use std::sync::Arc;
use burnbox_core::types::{BackendSelection, NetMode, SandboxSpec, Tier};
use burnbox_core::Config;

pub const LIBKRUN_FUTURE: &str =
    "libkrun backend is a future engine, not implemented in Burnbox 0.2.4; use --backend auto, container, tart, or seatbelt";

/// The selected engine plus the one-line explanation shown in a run receipt.
pub struct BackendChoice {
    pub backend: Arc<dyn HypervisorBackend>,
    pub reason: String,
}

/// Selects the Phase 1 driver for a tier without duplicating VMM lifecycle logic.
/// This legacy helper is for explicitly tier-scoped tools such as `bench` and
/// the Tart-only warm pool.  User-facing run/audit selection uses
/// [`select_backend`].
pub fn backend_for(tier: Tier) -> Arc<dyn HypervisorBackend> {
    match tier {
        Tier::Lite => Arc::new(SeatbeltBackend::new()),
        Tier::Linux | Tier::Macos => Arc::new(TartBackend::new()),
    }
}

/// Resolves a requested backend without ever silently downgrading a VM tier to
/// Seatbelt.  `auto_container_allowed` is false when the run needs localhost
/// forwarding; automatic mode then keeps Tart+Softnet instead of selecting an
/// offline-only container that cannot serve the browser.
pub fn select_backend(
    spec: &SandboxSpec,
    _config: &Config,
    auto_container_allowed: bool,
) -> Result<BackendChoice, String> {
    let requested = spec.backend;
    if requested == BackendSelection::Libkrun {
        return Err(LIBKRUN_FUTURE.into());
    }

    let choice = match requested {
        BackendSelection::Libkrun => unreachable!("handled above"),
        BackendSelection::Seatbelt => {
            if spec.tier != Tier::Lite {
                return Err(format!(
                    "--backend seatbelt requires --tier lite; refusing to downgrade tier {} to process-level isolation",
                    spec.tier.as_str()
                ));
            }
            BackendChoice {
                backend: Arc::new(SeatbeltBackend::new()),
                reason: "explicit --backend seatbelt".into(),
            }
        }
        BackendSelection::Tart => {
            if spec.tier == Tier::Lite {
                return Err(
                    "--backend tart requires --tier linux or macos; use --tier lite for Seatbelt/bwrap"
                        .into(),
                );
            }
            BackendChoice {
                backend: Arc::new(TartBackend::new()),
                reason: "explicit --backend tart".into(),
            }
        }
        BackendSelection::Container => {
            if spec.tier != Tier::Linux {
                return Err(
                    "--backend container requires --tier linux; macOS VMs use --backend tart"
                        .into(),
                );
            }
            if spec.net_mode != NetMode::None {
                return Err(
                    "--backend container supports only --net none; use --backend tart for filtered egress"
                        .into(),
                );
            }
            if !auto_container_allowed {
                return Err(
                    "--backend container cannot provide localhost port forwarding; use --backend tart, or use --exec for a one-shot command"
                        .into(),
                );
            }
            BackendChoice {
                backend: Arc::new(ContainerBackend::new()),
                reason: "explicit --backend container (offline Linux only)".into(),
            }
        }
        BackendSelection::Auto => match spec.tier {
            Tier::Lite => BackendChoice {
                backend: Arc::new(SeatbeltBackend::new()),
                reason: "auto: lite tier uses Seatbelt/bwrap".into(),
            },
            Tier::Macos => BackendChoice {
                backend: Arc::new(TartBackend::new()),
                reason: "auto: macOS VM uses Tart+Softnet".into(),
            },
            Tier::Linux => {
                let container_ok = spec.net_mode == NetMode::None
                    && auto_container_allowed
                    && (spec.exec_cmd.is_some() || spec.dry_run)
                    && ContainerBackend::new().check_prereqs(spec, _config).ok;
                if container_ok {
                    BackendChoice {
                        backend: Arc::new(ContainerBackend::new()),
                        reason: "auto: healthy Apple container (offline Linux)".into(),
                    }
                } else {
                    let reason = if spec.net_mode != NetMode::None {
                        "auto: Tart+Softnet for filtered egress".to_string()
                    } else if !auto_container_allowed {
                        "auto: Tart+Softnet for localhost port forwarding".to_string()
                    } else if spec.exec_cmd.is_none() && !spec.dry_run {
                        "auto: Tart+Softnet for interactive runs".to_string()
                    } else {
                        "auto: Tart+Softnet (Apple container unavailable)".to_string()
                    };
                    BackendChoice {
                        backend: Arc::new(TartBackend::new()),
                        reason,
                    }
                }
            }
        },
    };
    Ok(choice)
}

/// VM-backed manifests need guest exports and their own cleanup driver.
pub fn is_vm_backend(id: &str) -> bool {
    matches!(id, "tart" | "container")
}

/// Deletes a named sandbox using the driver recorded in its manifest.
/// Unknown drivers fail closed instead of being sent to Tart.
pub fn stop_and_delete_named(
    backend_id: &str,
    name: &str,
    config: &Config,
) -> Result<(), String> {
    match backend_id {
        "tart" => tart::stop_and_delete_vm(name, config),
        "container" => container::stop_and_delete_with_config(name, config),
        "mock" | "seatbelt" => Ok(()),
        other => Err(format!("unknown sandbox backend '{other}'; refusing to delete '{name}'")),
    }
}

/// Read-only VM liveness probe used by warm-pool and GC code.
pub fn named_vm_alive(backend_id: &str, name: &str) -> bool {
    match backend_id {
        "tart" => {
            if !tart::which_path("tart").is_some() {
                return false;
            }
            Command::new("tart")
                .args(["ip", name, "--resolver", "agent", "--wait", "1"])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        }
        "container" => container::container_alive(name),
        "mock" => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use burnbox_core::types::Profile;
    use std::path::PathBuf;

    fn spec(tier: Tier, net: NetMode, backend: BackendSelection) -> SandboxSpec {
        let mut spec = burnbox_core::build_spec(
            "bb-select".into(),
            PathBuf::from("."),
            tier,
            Profile::Agent,
            &Config::builtin(),
            Some(net),
            vec![],
            vec![],
            false,
            Some(false),
            None,
            None,
            None,
            vec![],
            false,
            true,
            false,
            false,
            false,
            false,
            vec![],
            None,
            None,
        );
        spec.backend = backend;
        spec
    }

    #[test]
    fn future_libkrun_fails_before_constructing_a_backend() {
        let error = select_backend(
            &spec(Tier::Linux, NetMode::None, BackendSelection::Libkrun),
            &Config::builtin(),
            true,
        )
        .err()
        .expect("libkrun must fail closed");
        assert!(error.contains("future engine"), "{error}");
        assert!(error.contains("0.2.4"), "{error}");
    }

    #[test]
    fn auto_never_downgrades_a_linux_tier_to_seatbelt() {
        // Networked auto selection does not probe container and always keeps
        // the VM backend, regardless of what is installed on the host.
        let choice = select_backend(
            &spec(Tier::Linux, NetMode::Allowlist, BackendSelection::Auto),
            &Config::builtin(),
            true,
        )
        .unwrap();
        assert_eq!(choice.backend.id(), "tart");
        assert!(choice.reason.contains("Softnet"));
    }

    #[test]
    fn explicit_seatbelt_cannot_override_a_vm_tier() {
        let error = select_backend(
            &spec(Tier::Linux, NetMode::None, BackendSelection::Seatbelt),
            &Config::builtin(),
            true,
        )
        .err()
        .expect("seatbelt downgrade must be refused");
        assert!(error.contains("refusing to downgrade"), "{error}");
    }

    #[test]
    fn lite_auto_uses_the_requested_process_level_tier() {
        let choice = select_backend(
            &spec(Tier::Lite, NetMode::None, BackendSelection::Auto),
            &Config::builtin(),
            true,
        )
        .unwrap();
        assert_eq!(choice.backend.id(), "seatbelt");
    }

    #[test]
    fn container_prereqs_reject_networked_mode_before_host_probe() {
        let backend = ContainerBackend::new();
        let report = backend.check_prereqs(
            &spec(Tier::Linux, NetMode::Allowlist, BackendSelection::Container),
            &Config::builtin(),
        );
        assert!(!report.ok);
        assert!(report.hints.iter().any(|h| h.contains("--backend tart")));
    }
}
