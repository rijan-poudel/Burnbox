//! Dependency-free command-line parser for the `burnbox` binary.

use burnbox_core::types::{BackendSelection, NetMode, Profile, Tier};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Run(RunArgs),
    Init(InitArgs),
    Setup(SetupArgs),
    Audit(AuditArgs),
    Doctor,
    Ls(LsArgs),
    Ports(Option<String>),
    Diff(Option<String>),
    Pull(PullArgs),
    Undo(Option<String>),
    Burn(BurnArgs),
    Gc(GcArgs),
    Mcp(McpArgs),
    McpHelp,
    Warm(WarmArgs),
    Bench(BenchArgs),
    Redteam(RedteamArgs),
    Help,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunArgs {
    pub target: Option<String>,
    pub tier: Option<Tier>,
    pub backend: BackendSelection,
    pub profile: Option<Profile>,
    pub net: Option<NetMode>,
    pub allow: Vec<String>,
    pub allow_upload: Vec<String>,
    pub gpu: bool,
    pub clipboard: Option<bool>,
    pub ports: Vec<u16>,
    pub open: bool,
    pub max_mem: Option<String>,
    pub max_cpus: Option<u32>,
    pub max_disk: Option<String>,
    pub keep: bool,
    pub dry_run: bool,
    pub exec: Option<String>,
    /// Command launched inside the sandbox for an interactive run (kept alive
    /// until Ctrl-C). Absent -> auto-detected from the target, or none.
    pub cmd: Option<String>,
    pub env: Vec<(String, String)>,
    pub include_deps: bool,
    pub expose_lan: bool,
    pub fast: bool,
    /// Print a per-phase millisecond breakdown of this run.
    pub timings: bool,
    /// Never claim a warm sandbox (always cold-boot).
    pub no_warm: bool,
    /// Bypass the lockfile dependency archive cache (including writes).
    pub no_cache: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InitArgs {
    pub tier: Option<String>,
    pub confirm: bool,
}

/// `burnbox setup`: the one explicit command allowed to run Homebrew installs,
/// `sudo chown/chmod` (Softnet's SUID bit) and `tart clone`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SetupArgs {
    pub tier: Option<String>,
    pub backend: BackendSelection,
    pub confirm: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditArgs {
    pub target: Option<String>,
    pub tier: Option<Tier>,
    pub backend: BackendSelection,
    pub profile: Option<Profile>,
    pub net: Option<NetMode>,
    pub allow: Vec<String>,
    pub allow_upload: Vec<String>,
    pub gpu: bool,
    pub clipboard: Option<bool>,
    pub max_cpus: Option<u32>,
    pub max_mem: Option<String>,
    pub include_deps: bool,
    pub fast: bool,
}

/// `burnbox ls [--json]`: human table by default, machine-readable with `--json`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LsArgs {
    pub json: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PullArgs {
    pub run_id: Option<String>,
    pub subpath: Option<String>,
    pub force: bool,
    /// Preview only: list what would be pulled, write nothing.
    pub dry_run: bool,
}

/// `burnbox mcp`: the stdio Model Context Protocol server for coding agents.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct McpArgs {
    pub max_sandboxes: Option<usize>,
    pub exec_timeout_secs: Option<u64>,
}

/// `burnbox warm`: keep a pre-booted Linux clone ready for `burnbox run`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarmArgs {
    pub count: usize,
    pub stop: bool,
    pub net: NetMode,
    pub backend: BackendSelection,
    /// `--tier` accepted for symmetry; only `linux` is poolable in Phase 1.
    pub tier: Option<Tier>,
}

impl Default for WarmArgs {
    fn default() -> Self {
        Self {
            count: 1,
            stop: false,
            net: NetMode::Allowlist,
            backend: BackendSelection::Auto,
            tier: None,
        }
    }
}

/// `burnbox bench`: measured cold-vs-warm latency and proxy round-trip.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BenchArgs {
    pub tier: Option<Tier>,
    /// Use the existing warm pool if present (never builds one implicitly).
    pub warm: bool,
}

/// `burnbox redteam [--tier linux] [--json]`: run the live isolation
/// scorecard in a disposable Linux sandbox.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RedteamArgs {
    pub tier: Option<Tier>,
    pub json: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BurnArgs {
    pub run_id: Option<String>,
    pub all: bool,
}

/// `burnbox gc [--burn-kept]` — reap crashed runs and dead warm sandboxes.
/// Plain `gc` NEVER touches a deliberately kept sandbox (`--keep`); pass
/// `--burn-kept` to burn those too.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GcArgs {
    pub burn_kept: bool,
}

pub const HELP_TEXT: &str = "\
burnbox — zero-trust ephemeral sandboxes for untrusted repos, build scripts, and AI agents

USAGE:
    burnbox run [TARGET] [OPTIONS]      Auto-route, audit, boot, auto-localhost, burn on exit
    burnbox audit [TARGET] [OPTIONS]    Pre-flight PASS/WARN/FAIL security receipt
    burnbox init [--tier linux|macos|all] [--yes]
                                        One-time base image setup with disk-size confirmation
    burnbox setup [--backend auto|tart|container] [--tier linux|macos|all] [--yes]
                                        One-time host setup. Tart installs Tart + Softnet and
                                        clones the base image; container prepares offline Linux.
                                        Prints the plan first; --yes executes explicit steps.
    burnbox doctor                      Check hardware, backends, disk, permissions
    burnbox ls [--json]                 List active/kept sandboxes, warm pool and disk usage
    burnbox ports [RUN_ID]              Live forwarded localhost URLs
    burnbox diff [RUN_ID]               Unified diff of changes made inside the sandbox
    burnbox pull [RUN_ID] [SUBPATH] [--force] [--dry-run]
                                        Copy reviewed changes back (with lossless backup);
                                        --dry-run previews without touching the host
    burnbox undo [RUN_ID]               Lossless rollback of the last `pull`
    burnbox burn [RUN_ID | --all]       Stop and delete ephemeral sandboxes (keeps base images)
    burnbox gc [--burn-kept]            Reap orphaned/crashed sandboxes and dead warm VMs
                                        (kept sandboxes are preserved; --burn-kept burns them)
    burnbox mcp [--max-sandboxes N] [--exec-timeout SECS]
                                        MCP server (JSON-RPC 2.0 over stdio) exposing
                                        audit, run, diff, pull, ports, ls, burn to agents
    burnbox warm [--count N] [--stop]   Keep N pre-booted, clean, secret-free Linux clones ready
                                        so `burnbox run` claims one in under a second
    burnbox bench [--tier lite|linux]   Measured cold vs warm latency and proxy round-trip
    burnbox redteam [--tier linux] [--json]
                                        Boot a disposable VM and run 7 live isolation checks
    burnbox help | --help | --version

RUN OPTIONS:
    --tier auto|lite|linux|macos        Override auto-detected tier
    --backend auto|container|tart|seatbelt
                                        Engine selection; container is offline Linux only.
                                        libkrun is reserved and fails as a future backend.
    --profile web|api|android|macos|interview|agent
    --net allowlist|nat|none            Default: allowlist (LAN/loopback/metadata always blocked)
    --allow DOMAIN                      Allow additional read-only (GET/HEAD) domain
                                        (bare host, `*.wildcard`, or a pasted URL)
    --allow-upload DOMAIN               Allow POST/PUT/PATCH/DELETE to a specific domain
    --gpu                               Request virtio-gpu/Venus acceleration (Tier 2)
    --clipboard off|on                  Default: off
    -p, --port PORT                     Pre-forward a specific guest port (repeatable)
    --open                              Open host browser once a web port responds
    --max-mem 4G --max-cpus 4 --max-disk 20G
    --keep                              Preserve delta overlay after exit
    --dry-run                           Print audit receipt, skipped secrets, execution plan
    --exec \"CMD\"                        Run command and exit (ideal for CI and agents)
    --cmd \"CMD\"                         Launch a long-running command inside the sandbox
                                        (e.g. --cmd \"npm run dev\"); sandbox stays up
                                        until Ctrl-C. Auto-detected when omitted.
    --env KEY=VAL                       Pass explicit safe env var (repeatable)
    --include-deps                      Include node_modules/target/.venv in the sync
    --expose-lan                        Bind port proxies on 0.0.0.0 (default: 127.0.0.1 only)
    --fast                              Prefer Tier 1 lite for a single script
    --timings                           Print per-phase milliseconds: audit, claim/boot,
                                        sync_in, first_exec, dependency_cache, burn
    --no-warm                           Never claim a warm sandbox (always cold-boot)
    --no-cache                          Bypass lockfile dependency archive reads and writes

MCP SERVER (`burnbox mcp`) — JSON-RPC 2.0 over stdio, newline-delimited:
    tools: audit, run, diff, pull, ports, ls, burn
    --max-sandboxes N                   Concurrent live sandbox cap (default 2, min 1)
    --exec-timeout SECS                 Wall-clock timeout for `run` (default 120, max 600)
    See `burnbox mcp --help` for the tool list, guardrails and client config.

WARM POOL (`burnbox warm`) — pre-booted Linux clones claimed by `burnbox run`:
    --count N                           Keep N warm sandboxes (default 1)
    --net allowlist|nat|none            Net posture to boot the warm VM with (default allowlist)
    --backend auto|tart|container       Warm driver; container requires --net none
    --stop                              Stop + delete every warm sandbox and orphaned claims
    A warm VM is a zero-mount, empty-workspace clone (`burnbox-warm-<hex>`) that
    never receives host files or secrets. `run --tier linux` claims a matching one
    automatically (logged as `[fast] claimed warm VM in Nms`); it then auto-burns
    on exit like any other sandbox. `burnbox ls` and `burnbox gc` know about them.

BENCH (`burnbox bench`) — measured, not estimated:
    --tier lite|linux                   Tier to measure (default: lite on Linux, linux on macOS)
    --warm                              Claim an existing warm VM instead of building one

DEPENDENCY CACHE — lockfile-keyed, verified archives:
    package-lock.json, pnpm-lock.yaml, yarn.lock, Cargo.lock
    Archives live under ~/.burnbox/cache/<hash>/ and are restored only when
    lockfile, package manager, tier/platform and sanitized source hashes match.
    Use --no-cache to bypass cache reads, writes and automatic install/build.
";

fn needs_value(flag: &str, args: &[String], i: &mut usize) -> Result<String, String> {
    if *i + 1 >= args.len() {
        return Err(format!("option '{flag}' requires a value"));
    }
    *i += 1;
    Ok(args[*i].clone())
}

fn parse_bool_flag(flag: &str, value: &str) -> Result<bool, String> {
    match value.to_ascii_lowercase().as_str() {
        "on" | "true" | "1" | "yes" => Ok(true),
        "off" | "false" | "0" | "no" => Ok(false),
        _ => Err(format!("option '{flag}' expects on|off, got '{value}'")),
    }
}

fn parse_port(value: &str) -> Result<u16, String> {
    let port: u16 = value
        .parse()
        .map_err(|_| format!("invalid port '{value}' (expected 1-65535)"))?;
    if port == 0 {
        return Err("port must be between 1 and 65535".into());
    }
    Ok(port)
}

pub fn parse(argv: &[String]) -> Result<Command, String> {
    if argv.is_empty() {
        return Ok(Command::Help);
    }
    let first = argv[0].as_str();
    let rest = &argv[1..];
    match first {
        "help" | "--help" | "-h" => Ok(Command::Help),
        "--version" | "-V" | "version" => Ok(Command::Help),
        "run" => parse_run(rest).map(Command::Run),
        "audit" => parse_audit(rest).map(Command::Audit),
        "init" => parse_init(rest).map(Command::Init),
        "setup" => parse_setup(rest).map(Command::Setup),
        "doctor" => Ok(Command::Doctor),
        "ls" | "list" => parse_ls(rest).map(Command::Ls),
        "ports" => Ok(Command::Ports(rest.first().cloned())),
        "diff" => Ok(Command::Diff(rest.first().cloned())),
        "pull" => parse_pull(rest).map(Command::Pull),
        "undo" => Ok(Command::Undo(rest.first().cloned())),
        "burn" => parse_burn(rest).map(Command::Burn),
        "gc" | "reap" => parse_gc(rest).map(Command::Gc),
        "warm" => parse_warm(rest).map(Command::Warm),
        "bench" => parse_bench(rest).map(Command::Bench),
        "redteam" => {
            if rest.iter().any(|a| a == "--help" || a == "-h") {
                Ok(Command::Help)
            } else {
                parse_redteam(rest).map(Command::Redteam)
            }
        }
        "mcp" => {
            if rest.iter().any(|a| a == "--help" || a == "-h") {
                Ok(Command::McpHelp)
            } else {
                parse_mcp(rest).map(Command::Mcp)
            }
        }
        other => Err(format!(
            "unknown command '{other}'. Run `burnbox --help` for usage."
        )),
    }
}

pub(crate) fn parse_backend(value: &str) -> Result<BackendSelection, String> {
    let backend = value.parse::<BackendSelection>()?;
    if backend == BackendSelection::Libkrun {
        return Err(burnbox_backend::LIBKRUN_FUTURE.into());
    }
    Ok(backend)
}

fn parse_run(args: &[String]) -> Result<RunArgs, String> {
    let mut out = RunArgs::default();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        let (flag, inline_value) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(v.to_string())),
            _ => (arg, None),
        };
        let mut take = |flag: &str| -> Result<String, String> {
            if let Some(v) = inline_value.clone() {
                Ok(v)
            } else {
                needs_value(flag, args, &mut i)
            }
        };
        match flag {
            "--tier" => {
                let v = take("--tier")?;
                out.tier = match v.to_ascii_lowercase().as_str() {
                    "auto" => None,
                    _ => Some(v.parse::<Tier>()?),
                };
            }
            "--backend" => out.backend = parse_backend(&take("--backend")?)?,
            "--profile" => out.profile = Some(take("--profile")?.parse::<Profile>()?),
            "--net" => out.net = Some(take("--net")?.parse::<NetMode>()?),
            "--allow" => out.allow.push(take("--allow")?),
            "--allow-upload" => out.allow_upload.push(take("--allow-upload")?),
            "--gpu" => out.gpu = true,
            "--clipboard" => {
                let v = take("--clipboard")?;
                out.clipboard = Some(parse_bool_flag("--clipboard", &v)?);
            }
            "-p" | "--port" => out.ports.push(parse_port(&take(flag)?)?),
            "--open" => out.open = true,
            "--max-mem" => out.max_mem = Some(take("--max-mem")?),
            "--max-cpus" => {
                let v = take("--max-cpus")?;
                out.max_cpus = Some(
                    v.parse::<u32>()
                        .map_err(|_| format!("invalid --max-cpus '{v}'"))?,
                );
            }
            "--max-disk" => out.max_disk = Some(take("--max-disk")?),
            "--keep" => out.keep = true,
            "--dry-run" => out.dry_run = true,
            "--exec" => out.exec = Some(take("--exec")?),
            "--cmd" => out.cmd = Some(take("--cmd")?),
            "--env" => {
                let v = take("--env")?;
                out.env.push(burnbox_safety::env::parse_env_arg(&v)?);
            }
            "--include-deps" => out.include_deps = true,
            "--expose-lan" => out.expose_lan = true,
            "--fast" => out.fast = true,
            "--no-fast" => out.fast = false,
            "--timings" => out.timings = true,
            "--no-warm" => out.no_warm = true,
            "--no-cache" => out.no_cache = true,
            "--cache" => out.no_cache = false,
            "--danger-mount-rw" | "--mount-rw" => {
                return Err(
                    "--danger-mount-rw is refused: Burnbox never mounts host directories — \
                     files cross one-way as a sanitized tar stream. Run `burnbox --help` for the \
                     supported options."
                        .into(),
                );
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown run option '{other}'"));
            }
            _ => {
                if out.target.is_some() {
                    return Err(format!("unexpected extra positional argument '{arg}'"));
                }
                out.target = Some(arg.to_string());
            }
        }
        i += 1;
    }
    Ok(out)
}

fn parse_audit(args: &[String]) -> Result<AuditArgs, String> {
    let mut out = AuditArgs::default();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        let (flag, inline_value) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(v.to_string())),
            _ => (arg, None),
        };
        let mut take = |flag: &str| -> Result<String, String> {
            if let Some(v) = inline_value.clone() {
                Ok(v)
            } else {
                needs_value(flag, args, &mut i)
            }
        };
        match flag {
            "--tier" => {
                let v = take("--tier")?;
                out.tier = match v.to_ascii_lowercase().as_str() {
                    "auto" => None,
                    _ => Some(v.parse::<Tier>()?),
                };
            }
            "--backend" => out.backend = parse_backend(&take("--backend")?)?,
            "--profile" => out.profile = Some(take("--profile")?.parse::<Profile>()?),
            "--net" => out.net = Some(take("--net")?.parse::<NetMode>()?),
            "--allow" => out.allow.push(take("--allow")?),
            "--allow-upload" => out.allow_upload.push(take("--allow-upload")?),
            "--gpu" => out.gpu = true,
            "--clipboard" => {
                let v = take("--clipboard")?;
                out.clipboard = Some(parse_bool_flag("--clipboard", &v)?);
            }
            "--max-cpus" => {
                let v = take("--max-cpus")?;
                out.max_cpus = Some(
                    v.parse::<u32>()
                        .map_err(|_| format!("invalid --max-cpus '{v}'"))?,
                );
            }
            "--max-mem" => out.max_mem = Some(take("--max-mem")?),
            "--include-deps" => out.include_deps = true,
            "--fast" => out.fast = true,
            "--no-fast" => out.fast = false,
            other if other.starts_with('-') => {
                return Err(format!("unknown audit option '{other}'"));
            }
            _ => {
                if out.target.is_some() {
                    return Err(format!("unexpected extra positional argument '{arg}'"));
                }
                out.target = Some(arg.to_string());
            }
        }
        i += 1;
    }
    Ok(out)
}

fn parse_init(args: &[String]) -> Result<InitArgs, String> {
    let mut out = InitArgs::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--tier" => {
                let v = needs_value("--tier", args, &mut i)?;
                match v.to_ascii_lowercase().as_str() {
                    "linux" | "macos" | "all" => out.tier = Some(v.to_ascii_lowercase()),
                    other => {
                        return Err(format!(
                            "invalid --tier '{other}' for init (expected linux|macos|all)"
                        ))
                    }
                }
            }
            "--yes" | "-y" => out.confirm = true,
            other => return Err(format!("unknown init option '{other}'")),
        }
        i += 1;
    }
    Ok(out)
}

fn parse_setup(args: &[String]) -> Result<SetupArgs, String> {
    let mut out = SetupArgs::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--tier" => {
                let v = needs_value("--tier", args, &mut i)?;
                match v.to_ascii_lowercase().as_str() {
                    "linux" | "macos" | "all" => out.tier = Some(v.to_ascii_lowercase()),
                    other => {
                        return Err(format!(
                            "invalid --tier '{other}' for setup (expected linux|macos|all)"
                        ))
                    }
                }
            }
            "--backend" => {
                let v = needs_value("--backend", args, &mut i)?;
                out.backend = parse_backend(&v)?;
            }
            "--yes" | "-y" => out.confirm = true,
            other => return Err(format!("unknown setup option '{other}'")),
        }
        i += 1;
    }
    Ok(out)
}

fn parse_ls(args: &[String]) -> Result<LsArgs, String> {
    let mut out = LsArgs::default();
    for arg in args {
        match arg.as_str() {
            "--json" => out.json = true,
            "-h" | "--help" => return Err("usage: burnbox ls [--json]".into()),
            other if other.starts_with('-') => {
                return Err(format!("unknown ls option '{other}'"));
            }
            other => return Err(format!("unexpected ls argument '{other}'")),
        }
    }
    Ok(out)
}

fn parse_pull(args: &[String]) -> Result<PullArgs, String> {
    let mut out = PullArgs::default();
    let mut positionals = Vec::new();
    for arg in args {
        match arg.as_str() {
            "--force" | "-f" => out.force = true,
            "--dry-run" | "--preview" => out.dry_run = true,
            other if other.starts_with('-') => return Err(format!("unknown pull option '{other}'")),
            other => positionals.push(other.to_string()),
        }
    }
    if positionals.len() > 2 {
        return Err("pull accepts at most [RUN_ID] [SUBPATH]".into());
    }
    let mut it = positionals.into_iter();
    out.run_id = it.next();
    out.subpath = it.next();
    Ok(out)
}

fn parse_burn(args: &[String]) -> Result<BurnArgs, String> {
    let mut out = BurnArgs::default();
    for arg in args {
        match arg.as_str() {
            "--all" | "-a" => out.all = true,
            other if other.starts_with('-') => return Err(format!("unknown burn option '{other}'")),
            other => {
                if out.run_id.is_some() {
                    return Err("burn accepts at most one RUN_ID".into());
                }
                out.run_id = Some(other.to_string());
            }
        }
    }
    Ok(out)
}

fn parse_gc(args: &[String]) -> Result<GcArgs, String> {
    let mut out = GcArgs::default();
    for a in args {
        match a.as_str() {
            "--burn-kept" => out.burn_kept = true,
            "--help" | "-h" => {
                return Err(
                    "gc [--burn-kept] — reap crashed runs, dead warm VMs, orphaned claims. \
                     Kept sandboxes (--keep) are preserved unless --burn-kept is given."
                        .into(),
                );
            }
            other => return Err(format!("unknown gc option '{other}'")),
        }
    }
    Ok(out)
}

fn parse_warm(args: &[String]) -> Result<WarmArgs, String> {
    let mut out = WarmArgs::default();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        let (flag, inline_value) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(v.to_string())),
            _ => (arg, None),
        };
        let mut take = |flag: &str| -> Result<String, String> {
            if let Some(v) = inline_value.clone() {
                Ok(v)
            } else {
                needs_value(flag, args, &mut i)
            }
        };
        match flag {
            "--count" | "-n" => {
                let v = take("--count")?;
                let n: usize = v
                    .parse()
                    .map_err(|_| format!("invalid --count '{v}' (expected 1-8)"))?;
                if n == 0 || n > 8 {
                    return Err("--count must be between 1 and 8".into());
                }
                out.count = n;
            }
            "--stop" => out.stop = true,
            "--net" => out.net = take("--net")?.parse::<NetMode>()?,
            "--backend" => out.backend = parse_backend(&take("--backend")?)?,
            "--tier" => out.tier = Some(take("--tier")?.parse::<Tier>()?),
            other if other.starts_with('-') => {
                return Err(format!("unknown warm option '{other}'"));
            }
            other => return Err(format!("unexpected warm argument '{other}'")),
        }
        i += 1;
    }
    Ok(out)
}

fn parse_redteam(args: &[String]) -> Result<RedteamArgs, String> {
    let mut out = RedteamArgs::default();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        let (flag, inline_value) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(v.to_string())),
            _ => (arg, None),
        };
        let mut take = |flag: &str| -> Result<String, String> {
            if let Some(v) = inline_value.clone() {
                Ok(v)
            } else {
                needs_value(flag, args, &mut i)
            }
        };
        match flag {
            "--tier" => {
                let value = take("--tier")?;
                let tier = if value.eq_ignore_ascii_case("auto") {
                    Tier::Linux
                } else {
                    value.parse::<Tier>()?
                };
                if tier != Tier::Linux {
                    return Err("redteam currently supports --tier linux only".into());
                }
                out.tier = Some(tier);
            }
            "--json" => out.json = true,
            other if other.starts_with('-') => {
                return Err(format!("unknown redteam option '{other}'"));
            }
            other => return Err(format!("unexpected redteam argument '{other}'")),
        }
        i += 1;
    }
    Ok(out)
}

fn parse_bench(args: &[String]) -> Result<BenchArgs, String> {
    let mut out = BenchArgs::default();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        let (flag, inline_value) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(v.to_string())),
            _ => (arg, None),
        };
        let mut take = |flag: &str| -> Result<String, String> {
            if let Some(v) = inline_value.clone() {
                Ok(v)
            } else {
                needs_value(flag, args, &mut i)
            }
        };
        match flag {
            "--tier" => out.tier = Some(take("--tier")?.parse::<Tier>()?),
            "--warm" => out.warm = true,
            other if other.starts_with('-') => {
                return Err(format!("unknown bench option '{other}'"));
            }
            other => return Err(format!("unexpected bench argument '{other}'")),
        }
        i += 1;
    }
    Ok(out)
}

pub const MCP_HELP_TEXT: &str = "\
burnbox mcp — Model Context Protocol server (JSON-RPC 2.0 over stdio, newline-delimited)

USAGE:
    burnbox mcp [--max-sandboxes N] [--exec-timeout SECS]

TOOLS (tools/list):
    audit   pre-flight PASS/WARN/FAIL receipt + structured verdict; never boots
    run     boot a sandbox, sync the sanitized target, run `exec` inside it
    diff    unified diff of changes inside the sandbox
    pull    copy reviewed changes back — preview only unless dry_run:false
    ports   forwarded http://localhost:... URLs
    ls      list sandboxes (id, status, tier, pid, liveness, target)
    burn    stop + delete a sandbox (base images are never touched)

OPTIONS:
    --max-sandboxes N      Concurrent live sandbox cap (default 2; minimum 1)
    --exec-timeout SECS    Wall-clock timeout for the `run` tool (default 120; max 600)

GUARDRAILS (enforced server-side, refused with a machine-readable code):
    - no host directory is ever mounted (danger_mount_rw is refused)
    - no LAN exposure (expose_lan is refused; port proxies bind 127.0.0.1 only)
    - the concurrent sandbox cap above (counts every live sandbox on this host,
      whether it was started by the server or by the CLI)
    - `pull` writes nothing unless the caller passes dry_run:false (the baseline
      conflict check and a lossless backup still apply when it does)
    - sandboxes the server created are burned on stdin EOF and on SIGINT/SIGTERM

CONFIG: add the server to your agent, e.g. .mcp.json:
    {\"mcpServers\":{\"burnbox\":{\"command\":\"burnbox\",\"args\":[\"mcp\"]}}}
";
fn parse_mcp(args: &[String]) -> Result<McpArgs, String> {
    let mut out = McpArgs::default();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        let (flag, inline_value) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(v.to_string())),
            _ => (arg, None),
        };
        let mut take = |flag: &str| -> Result<String, String> {
            if let Some(v) = inline_value.clone() {
                Ok(v)
            } else {
                needs_value(flag, args, &mut i)
            }
        };
        match flag {
            "--max-sandboxes" => {
                let v = take("--max-sandboxes")?;
                let n: usize = v
                    .parse()
                    .map_err(|_| format!("invalid --max-sandboxes '{v}'"))?;
                if n == 0 {
                    return Err("--max-sandboxes must be at least 1".into());
                }
                out.max_sandboxes = Some(n);
            }
            "--exec-timeout" => {
                let v = take("--exec-timeout")?;
                let n: u64 = v
                    .parse()
                    .map_err(|_| format!("invalid --exec-timeout '{v}' (seconds)"))?;
                if n == 0 {
                    return Err("--exec-timeout must be at least 1 second".into());
                }
                out.exec_timeout_secs = Some(n);
            }
            other => return Err(format!("unknown mcp option '{other}'")),
        }
        i += 1;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_run_flags() {
        let cmd = parse(&v(&[
            "run", "./repo", "--tier", "linux", "--profile", "agent", "--net", "nat",
            "--allow", "example.com", "--allow-upload", "upload.example.com", "--gpu",
            "--clipboard", "off", "-p", "3000", "--port", "8080", "--open", "--max-mem", "2G",
            "--max-cpus", "2", "--keep", "--dry-run", "--exec", "echo hi", "--env", "TZ=UTC",
        ]))
        .unwrap();
        let Command::Run(r) = cmd else {
            panic!("expected run command");
        };
        assert_eq!(r.target.as_deref(), Some("./repo"));
        assert_eq!(r.tier, Some(Tier::Linux));
        assert_eq!(r.backend, BackendSelection::Auto);
        assert_eq!(r.profile, Some(Profile::Agent));
        assert_eq!(r.net, Some(NetMode::Nat));
        assert_eq!(r.allow, vec!["example.com"]);
        assert_eq!(r.allow_upload, vec!["upload.example.com"]);
        assert_eq!(r.ports, vec![3000, 8080]);
        assert_eq!(r.max_mem.as_deref(), Some("2G"));
        assert_eq!(r.max_cpus, Some(2));
        assert_eq!(r.exec.as_deref(), Some("echo hi"));
        assert_eq!(r.env, vec![("TZ".to_string(), "UTC".to_string())]);
        assert!(r.keep && r.dry_run && r.open && r.gpu);
        assert_eq!(r.clipboard, Some(false));
    }

    #[test]
    fn parses_backend_selection_without_silently_accepting_future_engines() {
        let Command::Run(r) = parse(&v(&["run", ".", "--backend", "container"])).unwrap() else {
            panic!("expected run command");
        };
        assert_eq!(r.backend, BackendSelection::Container);
        let Command::Audit(a) = parse(&v(&["audit", ".", "--backend=tart"])).unwrap() else {
            panic!("expected audit command");
        };
        assert_eq!(a.backend, BackendSelection::Tart);
        let error = parse(&v(&["run", ".", "--backend", "libkrun"])).unwrap_err();
        assert!(error.contains("future engine"), "{error}");
    }

    #[test]
    fn rejects_bad_input() {
        assert!(parse(&v(&["nope"])).is_err());
        assert!(parse(&v(&["run", "--port", "0"])).is_err());
        assert!(parse(&v(&["run", "--port", "abc"])).is_err());
        assert!(parse(&v(&["run", "--net", "bogus"])).is_err());
        assert!(parse(&v(&["run", "--backend", "bogus"])).is_err());
        assert!(parse(&v(&["run", "--backend", "libkrun"])).is_err());
        assert!(parse(&v(&["run", "--clipboard", "maybe"])).is_err());
        assert!(parse(&v(&["run", "--env", "NOEQUALS"])).is_err());
        assert!(parse(&v(&["run", "--unknown"])).is_err());
        assert!(parse(&v(&["init", "--tier", "windows"])).is_err());
        assert!(parse(&v(&["run", "a", "b"])).is_err());
    }

    #[test]
    fn parses_setup_flags() {
        let Command::Setup(s) = parse(&v(&["setup"])).unwrap() else {
            panic!("expected setup command");
        };
        assert_eq!(s.tier, None);
        assert!(!s.confirm);
        let Command::Setup(s) = parse(&v(&["setup", "--tier", "all", "--yes"])).unwrap() else {
            panic!("expected setup command");
        };
        assert_eq!(s.tier.as_deref(), Some("all"));
        assert!(s.confirm);
        assert!(parse(&v(&["setup", "--tier", "windows"])).is_err());
        assert!(parse(&v(&["setup", "--bogus"])).is_err());
    }

    #[test]
    fn parses_gc_and_its_burn_kept_opt_in() {
        let Command::Gc(g) = parse(&v(&["gc"])).unwrap() else {
            panic!("expected gc");
        };
        assert!(!g.burn_kept);
        let Command::Gc(g) = parse(&v(&["gc", "--burn-kept"])).unwrap() else {
            panic!("expected gc");
        };
        assert!(g.burn_kept);
        // `reap` is an alias.
        let Command::Gc(g) = parse(&v(&["reap"])).unwrap() else {
            panic!("expected gc via reap alias");
        };
        assert!(!g.burn_kept);
        assert!(parse(&v(&["gc", "--nope"])).is_err());
    }

    #[test]
    fn parses_warm_and_bench_and_timings() {
        let Command::Warm(w) = parse(&v(&["warm"])).unwrap() else {
            panic!("expected warm");
        };
        assert_eq!(w.count, 1);
        assert!(!w.stop);
        assert_eq!(w.net, NetMode::Allowlist);
        let Command::Warm(w) = parse(&v(&["warm", "--count", "3", "--net", "none"])).unwrap() else {
            panic!("expected warm");
        };
        assert_eq!(w.count, 3);
        assert_eq!(w.net, NetMode::None);
        let Command::Warm(w) = parse(&v(&["warm", "--stop"])).unwrap() else {
            panic!("expected warm");
        };
        assert!(w.stop);
        assert!(parse(&v(&["warm", "--count", "0"])).is_err());
        assert!(parse(&v(&["warm", "--count", "99"])).is_err());
        assert!(parse(&v(&["warm", "--bogus"])).is_err());
        let Command::Bench(b) = parse(&v(&["bench"])).unwrap() else {
            panic!("expected bench");
        };
        assert_eq!(b.tier, None);
        assert!(!b.warm);
        let Command::Bench(b) = parse(&v(&["bench", "--tier", "linux", "--warm"])).unwrap() else {
            panic!("expected bench");
        };
        assert_eq!(b.tier, Some(Tier::Linux));
        assert!(b.warm);
        assert!(parse(&v(&["bench", "--tier", "nope"])).is_err());
        let Command::Run(r) = parse(&v(&["run", ".", "--timings", "--no-warm"])).unwrap() else {
            panic!("expected run");
        };
        assert!(r.timings);
        assert!(r.no_warm);
        let Command::Run(r) = parse(&v(&["run", "."])).unwrap() else {
            panic!("expected run");
        };
        assert!(!r.timings);
        assert!(!r.no_warm);
        assert!(!r.no_cache);
        let Command::Run(r) = parse(&v(&["run", ".", "--no-cache"])).unwrap() else {
            panic!("expected run");
        };
        assert!(r.no_cache);
    }

    #[test]
    fn parses_redteam_tier_json_and_rejects_other_tiers() {
        let Command::Redteam(r) = parse(&v(&["redteam"])).unwrap() else {
            panic!("expected redteam");
        };
        assert_eq!(r.tier, None);
        assert!(!r.json);
        let Command::Redteam(r) = parse(&v(&["redteam", "--tier", "linux", "--json"])).unwrap() else {
            panic!("expected redteam");
        };
        assert_eq!(r.tier, Some(Tier::Linux));
        assert!(r.json);
        assert!(parse(&v(&["redteam", "--tier", "lite"])).is_err());
        assert!(parse(&v(&["redteam", "--bogus"])).is_err());
        assert!(matches!(parse(&v(&["redteam", "--help"])).unwrap(), Command::Help));
    }

    #[test]
    fn help_text_documents_warm_bench_and_timings() {
        for needle in [
            "burnbox warm",
            "burnbox bench",
            "burnbox redteam",
            "--no-cache",
            "--timings",
            "--no-warm",
            "WARM POOL",
            "BENCH",
        ] {
            assert!(HELP_TEXT.contains(needle), "help text must mention {needle}");
        }
    }

    #[test]
    fn parses_mcp_subcommand_and_flags() {
        let Command::Mcp(m) = parse(&v(&["mcp"])).unwrap() else {
            panic!("expected mcp command");
        };
        assert_eq!(m.max_sandboxes, None);
        assert_eq!(m.exec_timeout_secs, None);
        let Command::Mcp(m) = parse(&v(&["mcp", "--max-sandboxes", "3", "--exec-timeout", "45"])).unwrap() else {
            panic!("expected mcp command");
        };
        assert_eq!(m.max_sandboxes, Some(3));
        assert_eq!(m.exec_timeout_secs, Some(45));
        let Command::Mcp(m) = parse(&v(&["mcp", "--max-sandboxes=1"])).unwrap() else {
            panic!("expected mcp command");
        };
        assert_eq!(m.max_sandboxes, Some(1));
        assert!(parse(&v(&["mcp", "--max-sandboxes", "0"])).is_err());
        assert!(parse(&v(&["mcp", "--exec-timeout", "0"])).is_err());
        assert!(parse(&v(&["mcp", "--bogus"])).is_err());
    }

    #[test]
    fn danger_mount_rw_and_expose_lan_are_refused_by_the_cli_parser() {
        // --danger-mount-rw is not an option at all: it is refused by name so
        // nobody can mistake the error for a typo.
        let err = parse(&v(&["run", ".", "--danger-mount-rw"])).unwrap_err();
        assert!(err.contains("--danger-mount-rw is refused"), "{err}");
        assert!(err.contains("never mounts host directories"), "{err}");
        let err = parse(&v(&["run", ".", "--mount-rw"])).unwrap_err();
        assert!(err.contains("refused"), "{err}");
        // --expose-lan is a real (documented) flag for the CLI, and MCP mode
        // never sets it — the MCP guardrail refuses the JSON argument.
        let Command::Run(r) = parse(&v(&["run", ".", "--expose-lan"])).unwrap() else {
            panic!()
        };
        assert!(r.expose_lan);
    }

    #[test]
    fn pull_accepts_dry_run_preview() {
        let Command::Pull(p) = parse(&v(&["pull", "bb-1", "--dry-run"])).unwrap() else {
            panic!()
        };
        assert!(p.dry_run);
        assert!(!p.force);
        let Command::Pull(p) = parse(&v(&["pull", "bb-1", "dist", "--force"])).unwrap() else {
            panic!()
        };
        assert!(!p.dry_run);
        assert!(p.force);
    }

    #[test]
    fn parses_subcommands() {
        assert_eq!(parse(&v(&["doctor"])).unwrap(), Command::Doctor);
        assert_eq!(parse(&v(&["ls"])).unwrap(), Command::Ls(LsArgs { json: false }));
        assert_eq!(
            parse(&v(&["ls", "--json"])).unwrap(),
            Command::Ls(LsArgs { json: true })
        );
        assert!(parse(&v(&["ls", "--json", "extra"])).is_err());
        assert!(parse(&v(&["ls", "--nope"])).is_err());
        assert!(parse(&v(&["list", "--json"])).is_ok());
        assert_eq!(parse(&v(&["ports", "bb-1"])).unwrap(), Command::Ports(Some("bb-1".into())));
        assert_eq!(parse(&v(&["diff"])).unwrap(), Command::Diff(None));
        let Command::Pull(p) = parse(&v(&["pull", "bb-1", "dist", "--force"])).unwrap() else {
            panic!()
        };
        assert_eq!(p.run_id.as_deref(), Some("bb-1"));
        assert_eq!(p.subpath.as_deref(), Some("dist"));
        assert!(p.force);
        let Command::Burn(b) = parse(&v(&["burn", "--all"])).unwrap() else {
            panic!()
        };
        assert!(b.all);
        let Command::Init(i) = parse(&v(&["init", "--tier", "all", "--yes"])).unwrap() else {
            panic!()
        };
        assert_eq!(i.tier.as_deref(), Some("all"));
        assert!(i.confirm);
        assert_eq!(parse(&v(&["help"])).unwrap(), Command::Help);
        assert_eq!(parse(&[]).unwrap(), Command::Help);
    }
}
