//! `burnbox setup`: the one explicit command that prepares a host for
//! Tier 2/3. It is the *only* place Burnbox runs Homebrew, `sudo` (Softnet's
//! SUID bit) or `tart clone` — everything else only prints what to run.
//!
//! Without `--yes` it prints the plan and exits; nothing is executed.
//! `burnbox doctor` / `burnbox run` / `burnbox audit` remain read-only.

use crate::cli::SetupArgs;
use crate::ui;
use burnbox_backend::tart;
use burnbox_core::types::{BackendSelection, Tier};
use burnbox_core::Config;
use std::path::{Path, PathBuf};
use std::process::Command;

/// One executable step shown in the plan and run with `--yes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// Human description shown in the plan.
    pub what: String,
    /// Program + argv executed for the step.
    pub program: String,
    pub args: Vec<String>,
}

impl Step {
    fn brew_install(formula: &str) -> Self {
        Self {
            what: format!("install {formula} with Homebrew"),
            program: "brew".into(),
            args: vec!["install".into(), formula.into()],
        }
    }

    /// The two sudo calls that give an installed Softnet its SUID bit.
    fn softnet_suid(path: &Path) -> Vec<Self> {
        let p = path.display().to_string();
        vec![
            Self {
                what: format!("give Softnet root: chown root:wheel {p}"),
                program: "sudo".into(),
                args: vec!["chown".into(), "root:wheel".into(), p.clone()],
            },
            Self {
                what: format!("give Softnet root: chmod u+s {p}"),
                program: "sudo".into(),
                args: vec!["chmod".into(), "u+s".into(), p],
            },
        ]
    }

    /// Base-image download: delegates to `burnbox init --yes` so the disk-size
    /// warning and the alias logic live in one place.
    fn init_base(tier: Tier) -> Self {
        Self {
            what: format!("download the tier {} base image (~3 GB)", tier.as_str()),
            program: "<burnbox>".into(),
            args: vec![
                "init".into(),
                "--tier".into(),
                tier_flag(tier).into(),
                "--yes".into(),
            ],
        }
    }

    pub fn show(&self) -> String {
        if self.args == ["<softnet-suid>"] {
            return "sudo chown root:wheel <path-to-softnet> && sudo chmod u+s <path-to-softnet>"
                .to_string();
        }
        format!("{} {}", self.program, self.args.join(" "))
    }
}

fn tier_flag(tier: Tier) -> &'static str {
    match tier {
        Tier::Macos => "macos",
        Tier::Lite | Tier::Linux => "linux",
    }
}

/// Pure plan builder: given the current host facts, which steps remain?
///
/// Separated from execution so it is unit-testable with stubbed facts and is
/// what the default (plan-only) run prints verbatim.
pub fn plan_steps(
    is_macos: bool,
    tart_present: bool,
    softnet: &tart::SoftnetPriv,
    missing_bases: &[Tier],
) -> Vec<Step> {
    let mut steps = Vec::new();
    if !is_macos {
        // Tier 2/3 needs Tart, which is macOS-only in Phase 1.
        return steps;
    }
    if !tart_present {
        steps.push(Step::brew_install("openai/tools/tart"));
    }
    match softnet {
        tart::SoftnetPriv::NotInstalled => {
            steps.push(Step::brew_install("openai/tools/softnet"));
            // The binary's path only exists after the install; the executor
            // expands this marker into the two sudo calls (see `expand_late`).
            steps.push(Step {
                what: "give Softnet root: SUID bit on the freshly installed binary".into(),
                program: "sudo".into(),
                args: vec!["<softnet-suid>".into()],
            });
        }
        tart::SoftnetPriv::NeedsRoot { path } => steps.extend(Step::softnet_suid(path)),
        tart::SoftnetPriv::Setuid | tart::SoftnetPriv::PasswordlessSudo => {}
    }
    for tier in missing_bases {
        steps.push(Step::init_base(*tier));
    }
    steps
}

/// Expands the `<softnet-suid>` marker into the real sudo steps once Softnet
/// is installed, using the binary's actual path.
fn expand_late(steps: &[Step]) -> Result<Vec<Step>, String> {
    let mut out = Vec::new();
    for step in steps {
        if step.args == ["<softnet-suid>"] {
            let path = tart::which_path("softnet")
                .ok_or("softnet is still not on PATH after `brew install`")?;
            out.extend(Step::softnet_suid(&path));
        } else {
            out.push(step.clone());
        }
    }
    Ok(out)
}

fn which(bin: &str) -> Option<PathBuf> {
    std::env::var("PATH").ok().and_then(|path| {
        path.split(':')
            .map(|dir| Path::new(dir).join(bin))
            .find(|p| p.is_file())
    })
}

/// Tiers the user asked to prepare.
fn wanted_tiers(tier: Option<&str>) -> Vec<Tier> {
    match tier {
        Some("macos") => vec![Tier::Macos],
        Some("all") => vec![Tier::Linux, Tier::Macos],
        _ => vec![Tier::Linux],
    }
}

/// Runs a step, streaming its output. Returns Ok(()) or an error message.
/// The `<burnbox>` marker runs the current executable (so `burnbox setup`
/// works even when the binary is not on PATH yet).
fn run_step(step: &Step) -> Result<(), String> {
    let program = if step.program == "<burnbox>" {
        std::env::current_exe()
            .map_err(|e| format!("resolve current binary: {e}"))?
            .display()
            .to_string()
    } else {
        step.program.clone()
    };
    println!("  {} {}", ui::dim("$"), step.show());
    match Command::new(&program).args(&step.args).status() {
        Ok(s) if s.success() => Ok(()),
        Ok(s) => Err(format!("{} exited with {s}", step.show())),
        Err(e) => Err(format!("launch {program}: {e}")),
    }
}

/// Re-checks everything the plan was supposed to fix and returns the remaining
/// problems as human-readable lines (empty = host is ready).
fn verify(
    tiers: &[Tier],
    tart_present: bool,
    softnet: &tart::SoftnetPriv,
    config: &Config,
) -> Vec<String> {
    let mut problems = Vec::new();
    if !tart_present {
        problems.push(format!(
            "tart is still not on PATH — run: {}",
            tart::TART_INSTALL_CMD
        ));
    }
    match softnet {
        tart::SoftnetPriv::Setuid | tart::SoftnetPriv::PasswordlessSudo => {}
        tart::SoftnetPriv::NotInstalled => problems.push(format!(
            "softnet is still not on PATH — run: {}",
            tart::SOFTNET_INSTALL_CMD
        )),
        tart::SoftnetPriv::NeedsRoot { path } => problems.push(format!(
            "softnet still cannot get root — run: {}",
            tart::softnet_fix_cmd(path)
        )),
    }
    for tier in tiers {
        if !tart::base_installed(*tier, config) {
            problems.push(format!(
                "base image for tier {} is still missing — run: burnbox init --tier {} --yes",
                tier.as_str(),
                tier_flag(*tier)
            ));
        }
    }
    problems
}

/// Host facts used to render Apple container's setup plan without a Mac or a
/// real container CLI. `init_image` is known only after the service is healthy;
/// the executor discovers it with `system property list` at that point.
#[derive(Debug, Clone, Copy, Default)]
struct ContainerFacts {
    cli_present: bool,
    service_healthy: bool,
    image_present: bool,
    init_image_present: bool,
    kernel_present: bool,
}

/// Pure plan for Apple container's offline backend. Starting the service can
/// fetch the init image and prompt for a kernel, so the plan disables that
/// prompt and makes any required kernel/image downloads explicit.
fn container_plan(
    facts: ContainerFacts,
    image: &str,
    init_image: Option<&str>,
) -> Vec<Step> {
    let mut steps = Vec::new();
    if !facts.cli_present {
        steps.push(Step::brew_install("container"));
    }
    if !facts.service_healthy {
        steps.push(Step {
            what: "start the Apple container API service (may fetch the init image; kernel install disabled)".into(),
            program: "container".into(),
            args: vec![
                "system".into(),
                "start".into(),
                "--disable-kernel-install".into(),
            ],
        });
    }
    if !facts.init_image_present {
        if let Some(init_image) = init_image {
            steps.push(Step {
                what: format!("pull the configured init image {init_image} (network required)"),
                program: "container".into(),
                args: vec!["image".into(), "pull".into(), init_image.into()],
            });
        }
    }
    if !facts.kernel_present {
        steps.push(Step {
            what: "install the recommended default kernel (network required)".into(),
            program: "container".into(),
            args: vec![
                "system".into(),
                "kernel".into(),
                "set".into(),
                "--recommended".into(),
            ],
        });
    }
    if !facts.image_present {
        steps.push(Step {
            what: format!("pull the local OCI image {image} (network required)"),
            program: "container".into(),
            args: vec!["image".into(), "pull".into(), image.into()],
        });
    }
    steps
}

fn cmd_setup_container(args: &SetupArgs, config: &Config) -> i32 {
    if args.tier.as_deref().is_some_and(|t| t != "linux") {
        ui::err_line("--backend container supports --tier linux only; use --backend tart for macOS");
        return 2;
    }
    if !burnbox_backend::container::host_supports_container() {
        ui::err_line("Apple container requires Apple Silicon macOS 26 or later");
        println!("  {}", ui::dim("For other hosts, use --tier lite --net none or --backend tart on a supported Mac."));
        return 1;
    }
    let image = &config.images.container_base;
    if image.is_empty() || image.starts_with('-') || image.chars().any(char::is_whitespace) {
        ui::err_line("images.container_base is not a valid OCI image reference");
        return 2;
    }

    println!("{}", ui::bold("burnbox setup — Apple container (offline Linux)"));
    println!(
        "  {}",
        ui::yellow("create requests --network none and --no-dns; this is not a host-wide offline proof")
    );
    println!(
        "  {}",
        ui::dim("First setup may download the base image, configured init image, and default kernel. run/audit/doctor never install them.")
    );
    println!("  {}", ui::dim("Without --yes this prints a plan and changes nothing."));
    println!();

    let cli_present = which("container").is_some();
    let service_healthy = cli_present && burnbox_backend::container::container_health().is_ok();
    let dependencies = if service_healthy {
        match burnbox_backend::container::container_dependencies(image) {
            Ok(report) => Some(report),
            Err(e) => {
                ui::err_line(&format!("Apple container preflight: {e}"));
                return 1;
            }
        }
    } else {
        None
    };
    let facts = ContainerFacts {
        cli_present,
        service_healthy,
        image_present: dependencies
            .as_ref()
            .is_some_and(|report| report.base_image_present),
        init_image_present: dependencies
            .as_ref()
            .is_some_and(|report| report.init_image_present),
        kernel_present: dependencies
            .as_ref()
            .is_some_and(|report| report.kernel_present),
    };
    let init_image = dependencies.as_ref().map(|report| report.init_image.as_str());
    let steps = container_plan(facts, image, init_image);
    if steps.is_empty() && dependencies.as_ref().is_some_and(|report| report.ready()) {
        ui::ok_line("Apple container local dependencies are present");
        println!("  Offline exec is available; --network none is not a host-wide network guarantee.");
        println!("  Try: {}", ui::cyan("burnbox run . --tier linux --backend container --net none --exec \"echo hi\""));
        return 0;
    }

    println!("  {} Remaining steps:", ui::bold("Plan"));
    for (i, step) in steps.iter().enumerate() {
        println!("    {}. {}", i + 1, step.what);
        println!("       {}", ui::dim(&step.show()));
    }
    if !facts.service_healthy {
        println!("       {}", ui::dim("After the service starts, setup rechecks and pulls any still-missing configured init image."));
    }
    if !args.confirm {
        println!("\n  Re-run with {} to execute only these steps while online.", ui::cyan("burnbox setup --backend container --yes"));
        return 0;
    }
    if steps.iter().any(|s| s.program == "brew") && which("brew").is_none() {
        ui::err_line("Homebrew is not installed; install it first: https://brew.sh");
        return 1;
    }

    // Execute in dependency order. In particular, start the service before
    // asking it for the effective init-image reference; that reference may be
    // versioned and is not safely guessable from the CLI release number.
    if !facts.cli_present {
        if let Err(e) = run_step(&Step::brew_install("container")) {
            ui::err_line(&e);
            return 1;
        }
    }
    if !facts.service_healthy {
        let start = Step {
            what: "start the Apple container API service".into(),
            program: "container".into(),
            args: vec![
                "system".into(),
                "start".into(),
                "--disable-kernel-install".into(),
            ],
        };
        if let Err(e) = run_step(&start) {
            ui::err_line(&e);
            return 1;
        }
    }
    let mut current = match burnbox_backend::container::container_dependencies(image) {
        Ok(report) => report,
        Err(e) => {
            ui::err_line(&format!("Apple container preflight after service start: {e}"));
            return 1;
        }
    };
    if !current.init_image_present {
        let pull = Step {
            what: format!("pull the configured init image {}", current.init_image),
            program: "container".into(),
            args: vec!["image".into(), "pull".into(), current.init_image.clone()],
        };
        if let Err(e) = run_step(&pull) {
            ui::err_line(&e);
            return 1;
        }
    }
    if !current.kernel_present {
        let kernel = Step {
            what: "install the recommended default kernel".into(),
            program: "container".into(),
            args: vec![
                "system".into(),
                "kernel".into(),
                "set".into(),
                "--recommended".into(),
            ],
        };
        if let Err(e) = run_step(&kernel) {
            ui::err_line(&e);
            return 1;
        }
    }
    if !current.base_image_present {
        let pull = Step {
            what: format!("pull the local OCI image {image}"),
            program: "container".into(),
            args: vec!["image".into(), "pull".into(), image.clone()],
        };
        if let Err(e) = run_step(&pull) {
            ui::err_line(&e);
            return 1;
        }
    }

    current = match burnbox_backend::container::container_dependencies(image) {
        Ok(report) => report,
        Err(e) => {
            ui::err_line(&format!("Apple container is not ready after setup: {e}"));
            return 1;
        }
    };
    if !current.ready() {
        ui::err_line(&format!(
            "Apple container is not ready after setup; missing: {}",
            current.missing().join("; ")
        ));
        return 1;
    }
    ui::ok_line("Apple container setup complete — local offline dependencies are ready");
    0
}

pub fn cmd_setup(args: &SetupArgs) -> i32 {
    let config = Config::load().unwrap_or_else(|_| Config::builtin());
    let tiers = wanted_tiers(args.tier.as_deref());
    let is_macos = cfg!(target_os = "macos");
    if args.backend == BackendSelection::Container {
        return cmd_setup_container(args, &config);
    }
    if args.backend == BackendSelection::Libkrun {
        ui::err_line(burnbox_backend::LIBKRUN_FUTURE);
        return 2;
    }

    println!("{}", ui::bold("burnbox setup — one-time Tier 2/3 host setup"));
    println!(
        "  {}",
        ui::dim("The one command that may run Homebrew, sudo (Softnet's SUID bit) and `tart clone`.")
    );
    println!("{}", ui::dim("  Without --yes it only prints the plan."));
    println!();

    if !is_macos {
        // Tier 2/3 (Tart) is macOS-only in Phase 1. On Linux the only thing
        // setup can mean is Tier 1's `bwrap`, which comes from the distro.
        println!(
            "  {} Tier 2/3 needs Tart, which is macOS-only in Phase 1.",
            ui::yellow("!")
        );
        if which("bwrap").is_some() {
            ui::ok_line("Tier 1 is ready (bwrap found) — nothing to set up on Linux");
            println!(
                "  Try: {}",
                ui::cyan("burnbox run . --tier lite --net none --exec \"echo hi\"")
            );
            return 0;
        }
        ui::err_line("Tier 1 needs bubblewrap (bwrap) on Linux");
        println!("  {}", ui::dim("install it with your distro's package manager:"));
        println!("      {}", ui::cyan("sudo apt install bubblewrap"));
        println!("      {}", ui::cyan("sudo dnf install bubblewrap"));
        println!("      {}", ui::cyan("sudo pacman -S bubblewrap"));
        return 1;
    }

    let tart_present = which("tart").is_some();
    let softnet = tart::softnet_status();
    let missing_bases: Vec<Tier> = tiers
        .iter()
        .copied()
        .filter(|t| !tart::base_installed(*t, &config))
        .collect();
    let steps = plan_steps(is_macos, tart_present, &softnet, &missing_bases);

    if steps.is_empty() {
        ui::ok_line("host is already set up — nothing to do");
        return 0;
    }

    println!("  {} Remaining steps:", ui::bold("Plan"));
    for (i, s) in steps.iter().enumerate() {
        println!("    {}. {}", i + 1, s.what);
        println!("       {}", ui::dim(&s.show()));
    }
    println!();

    if !args.confirm {
        println!(
            "  Re-run with {} to execute them.",
            ui::cyan("burnbox setup --yes")
        );
        return 0;
    }

    if which("brew").is_none() && steps.iter().any(|s| s.program == "brew") {
        ui::err_line("Homebrew is not installed; install it first: https://brew.sh");
        return 1;
    }

    // Execute in order; stop on a failed brew step (the rest depend on it).
    let mut failed = false;
    let mut queued = steps.clone();
    while !queued.is_empty() {
        let step = queued.remove(0);
        if step.args == ["<softnet-suid>"] {
            match expand_late(std::slice::from_ref(&step)) {
                Ok(expanded) => {
                    queued.splice(0..0, expanded);
                }
                Err(e) => {
                    ui::err_line(&e);
                    failed = true;
                }
            }
            continue;
        }
        if let Err(e) = run_step(&step) {
            ui::err_line(&e);
            failed = true;
            if step.program == "brew" {
                break;
            }
        }
    }

    println!();
    let problems = verify(
        &tiers,
        which("tart").is_some(),
        &tart::softnet_status(),
        &config,
    );
    if failed || !problems.is_empty() {
        for p in &problems {
            ui::warn_line(p);
        }
        ui::err_line("setup finished with problems — see above");
        return 1;
    }
    ui::ok_line("setup complete — `burnbox doctor` should show all green");
    println!("  Try: {}", ui::cyan("burnbox run examples/hello-web --open"));
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use burnbox_backend::tart::SoftnetPriv;

    #[test]
    fn plan_is_empty_when_everything_is_ready() {
        assert!(plan_steps(true, true, &SoftnetPriv::Setuid, &[]).is_empty());
        assert!(plan_steps(true, true, &SoftnetPriv::PasswordlessSudo, &[]).is_empty());
    }

    #[test]
    fn plan_installs_tart_and_softnet_then_marks_the_suid_step() {
        let steps = plan_steps(true, false, &SoftnetPriv::NotInstalled, &[]);
        let shows: Vec<String> = steps.iter().map(Step::show).collect();
        assert_eq!(
            shows,
            vec![
                "brew install openai/tools/tart",
                "brew install openai/tools/softnet",
                "sudo chown root:wheel <path-to-softnet> && sudo chmod u+s <path-to-softnet>",
            ]
        );
    }

    #[test]
    fn plan_uses_the_installed_softnet_path_for_suid_steps() {
        let steps = plan_steps(
            true,
            true,
            &SoftnetPriv::NeedsRoot {
                path: PathBuf::from("/opt/homebrew/bin/softnet"),
            },
            &[],
        );
        let shows: Vec<String> = steps.iter().map(Step::show).collect();
        assert_eq!(
            shows,
            vec![
                "sudo chown root:wheel /opt/homebrew/bin/softnet",
                "sudo chmod u+s /opt/homebrew/bin/softnet",
            ]
        );
    }

    #[test]
    fn plan_downloads_only_missing_base_images() {
        let steps = plan_steps(true, true, &SoftnetPriv::Setuid, &[Tier::Linux]);
        let shows: Vec<String> = steps.iter().map(Step::show).collect();
        assert_eq!(shows, vec!["<burnbox> init --tier linux --yes"]);
    }

    #[test]
    fn plan_is_empty_off_macos() {
        assert!(
            plan_steps(false, false, &SoftnetPriv::NotInstalled, &[Tier::Linux]).is_empty()
        );
    }

    #[test]
    fn wanted_tiers_defaults_to_linux_and_handles_all() {
        assert_eq!(wanted_tiers(None), vec![Tier::Linux]);
        assert_eq!(wanted_tiers(Some("macos")), vec![Tier::Macos]);
        assert_eq!(wanted_tiers(Some("all")), vec![Tier::Linux, Tier::Macos]);
    }

    #[test]
    fn container_plan_is_read_only_until_explicit_confirmation() {
        let facts = ContainerFacts::default();
        let steps = container_plan(facts, "ubuntu:24.04", None);
        let shows: Vec<String> = steps.iter().map(Step::show).collect();
        assert_eq!(
            shows,
            vec![
                "brew install container",
                "container system start --disable-kernel-install",
                "container system kernel set --recommended",
                "container image pull ubuntu:24.04"
            ]
        );
        assert!(!shows.iter().any(|s| s.contains("sudo")));
        assert!(shows.iter().any(|s| s.contains("--disable-kernel-install")));

        let facts = ContainerFacts {
            cli_present: true,
            service_healthy: true,
            image_present: false,
            init_image_present: false,
            kernel_present: true,
        };
        let steps = container_plan(facts, "ubuntu:24.04", Some("vminit:test"));
        let shows: Vec<String> = steps.iter().map(Step::show).collect();
        assert_eq!(
            shows,
            vec![
                "container image pull vminit:test",
                "container image pull ubuntu:24.04"
            ]
        );

        let facts = ContainerFacts {
            cli_present: true,
            service_healthy: true,
            image_present: true,
            init_image_present: true,
            kernel_present: true,
        };
        assert!(container_plan(facts, "ubuntu:24.04", Some("vminit:test")).is_empty());
    }

}
