//! Shared domain types: tiers, profiles, specs, capability reports, and manifests.

use crate::util::Json;
use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;

/// Which isolation engine should serve a sandbox.
///
/// `Auto` is resolved by the backend registry using the host, tier, and network
/// posture. `Libkrun` is parsed deliberately so a future backend fails with an
/// actionable message instead of looking like a typo.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BackendSelection {
    #[default]
    Auto,
    Container,
    Tart,
    Seatbelt,
    Libkrun,
}

impl BackendSelection {
    pub fn as_str(self) -> &'static str {
        match self {
            BackendSelection::Auto => "auto",
            BackendSelection::Container => "container",
            BackendSelection::Tart => "tart",
            BackendSelection::Seatbelt => "seatbelt",
            BackendSelection::Libkrun => "libkrun",
        }
    }

    pub fn choices() -> &'static str {
        "auto|container|tart|seatbelt|libkrun"
    }
}

impl fmt::Display for BackendSelection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

impl FromStr for BackendSelection {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "auto" => Ok(BackendSelection::Auto),
            "container" => Ok(BackendSelection::Container),
            "tart" => Ok(BackendSelection::Tart),
            "seatbelt" => Ok(BackendSelection::Seatbelt),
            "libkrun" => Ok(BackendSelection::Libkrun),
            _ => Err(format!(
                "unknown backend '{s}' (expected {})",
                BackendSelection::choices()
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tier {
    Lite,
    Linux,
    Macos,
}

impl Tier {
    pub fn as_str(self) -> &'static str {
        match self {
            Tier::Lite => "lite",
            Tier::Linux => "linux",
            Tier::Macos => "macos",
        }
    }
    pub fn all() -> &'static [Tier] {
        &[Tier::Lite, Tier::Linux, Tier::Macos]
    }
    pub fn choices() -> &'static str {
        "lite|linux|macos"
    }
    pub fn backend_id(self) -> &'static str {
        match self {
            Tier::Lite => "seatbelt",
            Tier::Linux | Tier::Macos => "tart",
        }
    }
    pub fn description(self) -> &'static str {
        match self {
            Tier::Lite => "Tier 1 lite (<50ms, process-level sandbox)",
            Tier::Linux => "Tier 2 Linux microVM (separate kernel)",
            Tier::Macos => "Tier 3 macOS desktop VM (separate kernel)",
        }
    }
}

impl fmt::Display for Tier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // `pad` so width/alignment flags (`{:<8}`) work; `write_str` ignores them.
        f.pad(self.as_str())
    }
}

impl FromStr for Tier {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "lite" => Ok(Tier::Lite),
            "linux" => Ok(Tier::Linux),
            "macos" => Ok(Tier::Macos),
            _ => Err(format!("unknown tier '{s}' (expected {})", Tier::choices())),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Profile {
    Web,
    Api,
    Android,
    Macos,
    Interview,
    Agent,
}

impl Profile {
    pub fn as_str(self) -> &'static str {
        match self {
            Profile::Web => "web",
            Profile::Api => "api",
            Profile::Android => "android",
            Profile::Macos => "macos",
            Profile::Interview => "interview",
            Profile::Agent => "agent",
        }
    }
    pub fn all() -> &'static [Profile] {
        &[
            Profile::Web,
            Profile::Api,
            Profile::Android,
            Profile::Macos,
            Profile::Interview,
            Profile::Agent,
        ]
    }
    pub fn choices() -> &'static str {
        "web|api|android|macos|interview|agent"
    }
}

impl fmt::Display for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

impl FromStr for Profile {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "web" => Ok(Profile::Web),
            "api" => Ok(Profile::Api),
            "android" => Ok(Profile::Android),
            "macos" => Ok(Profile::Macos),
            "interview" => Ok(Profile::Interview),
            "agent" => Ok(Profile::Agent),
            _ => Err(format!(
                "unknown profile '{s}' (expected {})",
                Profile::choices()
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetMode {
    None,
    Allowlist,
    Nat,
}

impl NetMode {
    pub fn as_str(self) -> &'static str {
        match self {
            NetMode::None => "none",
            NetMode::Allowlist => "allowlist",
            NetMode::Nat => "nat",
        }
    }
    pub fn choices() -> &'static str {
        "allowlist|nat|none"
    }
    pub fn summary(self) -> &'static str {
        match self {
            NetMode::None => "OFFLINE (zero outbound packets)",
            NetMode::Allowlist => "READ-ONLY ALLOWLIST + LAN BLOCKED",
            NetMode::Nat => "NAT + LAN/LOOPBACK/METADATA BLOCKED",
        }
    }
}

impl fmt::Display for NetMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

impl FromStr for NetMode {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "none" => Ok(NetMode::None),
            "allowlist" => Ok(NetMode::Allowlist),
            "nat" => Ok(NetMode::Nat),
            _ => Err(format!("unknown net mode '{s}' (expected {})", NetMode::choices())),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BackendCaps {
    pub gpu: bool,
    pub balloon: bool,
    pub snapshots: bool,
    pub nested_virt: bool,
    pub gui: bool,
    pub clipboard: bool,
    pub auto_localhost: bool,
    pub kernel_isolation: bool,
    /// The backend can enforce the egress policy at a boundary the sandboxed
    /// code cannot bypass (Tier 1: Seatbelt/bwrap deny all outbound except the
    /// capability proxy; Tier 2: Softnet packet filter blocks every non-global
    /// IPv4 destination). Without this the audit must not claim egress is
    /// contained.
    pub egress_filter: bool,
    /// A backend can request an offline boundary without providing filtered
    /// online egress. For Apple container this means no guest networks (plus
    /// `--no-dns` in the driver), not proof that every host/runtime service is
    /// offline; the audit must retain that caveat.
    pub offline_filter: bool,
}

impl BackendCaps {
    pub fn describe(&self) -> String {
        let mut items = Vec::new();
        items.push(if self.kernel_isolation {
            "separate-kernel"
        } else {
            "process-level"
        });
        if self.gpu {
            items.push("gpu");
        }
        if self.balloon {
            items.push("balloon");
        }
        if self.snapshots {
            items.push("snapshots");
        }
        if self.nested_virt {
            items.push("nested-virt");
        }
        if self.gui {
            items.push("gui");
        }
        if self.auto_localhost {
            items.push("auto-localhost");
        }
        if self.egress_filter {
            items.push("netfilter");
        } else if self.offline_filter {
            items.push("offline");
        }
        items.join(", ")
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrereqReport {
    pub ok: bool,
    pub missing: Vec<String>,
    pub warnings: Vec<String>,
    pub hints: Vec<String>,
}

impl PrereqReport {
    pub fn ready() -> Self {
        Self {
            ok: true,
            ..Default::default()
        }
    }
    pub fn fail(missing: impl Into<String>, hint: impl Into<String>) -> Self {
        Self {
            ok: false,
            missing: vec![missing.into()],
            hints: vec![hint.into()],
            warnings: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SandboxSpec {
    pub id: String,
    pub target: PathBuf,
    pub tier: Tier,
    /// Requested engine. `Auto` is resolved once when the run plan is built.
    pub backend: BackendSelection,
    pub profile: Profile,
    pub net_mode: NetMode,
    pub allow_domains: Vec<String>,
    pub allow_upload_domains: Vec<String>,
    pub read_only_domains: Vec<String>,
    pub gpu: bool,
    pub clipboard: bool,
    pub auto_burn: bool,
    pub max_mem: String,
    pub max_cpus: u32,
    pub max_disk: String,
    pub ports: Vec<u16>,
    pub preferred_web_ports: Vec<u16>,
    pub poll_interval_ms: u64,
    pub keep: bool,
    pub dry_run: bool,
    pub open_browser: bool,
    pub include_deps: bool,
    pub expose_lan: bool,
    pub fast: bool,
    pub env: Vec<(String, String)>,
    pub exec_cmd: Option<String>,
    pub host_bind: IpAddr,
    pub egress_token: String,
    pub workdir: PathBuf,
    pub egress_log: PathBuf,
    pub proxy_addr: Option<SocketAddr>,
}

impl SandboxSpec {
    pub fn host_bind_str(&self) -> String {
        self.host_bind.to_string()
    }
    pub fn preferred_host_port(&self, guest_port: u16) -> Option<u16> {
        if self.preferred_web_ports.contains(&guest_port) {
            Some(guest_port)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
}

impl CheckStatus {
    pub fn tag(self) -> &'static str {
        match self {
            CheckStatus::Pass => "PASS",
            CheckStatus::Warn => "WARN",
            CheckStatus::Fail => "FAIL",
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuditCheck {
    pub label: String,
    pub status: CheckStatus,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct AuditReport {
    pub checks: Vec<AuditCheck>,
    pub skipped_secrets: Vec<String>,
    pub scrubbed_files: Vec<String>,
    pub passed: bool,
}

impl AuditReport {
    pub fn render(&self) -> String {
        let mut out = String::from("Burnbox Pre-flight Audit Receipt\n");
        for check in &self.checks {
            out.push_str(&format!(
                "[{}] {:<24} {}\n",
                check.status.tag(),
                check.label,
                check.detail
            ));
        }
        out.push_str(&format!(
            "[{}] {:<24} {}\n",
            if self.passed { "PASS" } else { "FAIL" },
            "VERDICT",
            if self.passed {
                "isolation invariants hold; safe to boot"
            } else {
                "refusing to boot (fail closed)"
            }
        ));
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunStatus {
    Running,
    Kept,
    Burned,
}

impl fmt::Display for RunStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            RunStatus::Running => "running",
            RunStatus::Kept => "kept",
            RunStatus::Burned => "burned",
        })
    }
}

impl FromStr for RunStatus {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "running" => Ok(RunStatus::Running),
            "kept" => Ok(RunStatus::Kept),
            "burned" => Ok(RunStatus::Burned),
            _ => Err(format!("unknown run status '{s}'")),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RunManifest {
    pub id: String,
    pub target: PathBuf,
    pub tier: Tier,
    pub profile: Profile,
    pub backend: String,
    pub pid: u32,
    pub created_at: String,
    pub keep: bool,
    pub status: RunStatus,
    pub workdir: PathBuf,
    pub host_bind: IpAddr,
    pub forwarded_ports: Vec<(u16, SocketAddr)>,
    pub egress_token: String,
    pub parent: Option<String>,
    /// The backend VM name when it differs from `burnbox-<id>` (e.g. a claimed
    /// warm VM keeps its pool name `burnbox-warm-<hex>`). `None` → derived.
    pub vm_name: Option<String>,
}

impl RunManifest {
    /// The VM name to stop/delete for this run. Normally `burnbox-<id>`; a
    /// claimed warm sandbox keeps its pool name (`burnbox-warm-<hex>`).
    pub fn vm_name(&self) -> String {
        match &self.vm_name {
            Some(name) if !name.is_empty() => name.clone(),
            _ => format!("burnbox-{}", self.id),
        }
    }

    pub fn to_json(&self) -> String {
        let mut map = BTreeMap::new();
        map.insert("id".into(), Json::Str(self.id.clone()));
        map.insert("target".into(), Json::Str(self.target.display().to_string()));
        map.insert("tier".into(), Json::Str(self.tier.as_str().into()));
        map.insert("profile".into(), Json::Str(self.profile.as_str().into()));
        map.insert("backend".into(), Json::Str(self.backend.clone()));
        map.insert("pid".into(), Json::Num(self.pid as i64));
        map.insert("created_at".into(), Json::Str(self.created_at.clone()));
        map.insert("keep".into(), Json::Bool(self.keep));
        map.insert("status".into(), Json::Str(self.status.to_string()));
        map.insert("workdir".into(), Json::Str(self.workdir.display().to_string()));
        map.insert("host_bind".into(), Json::Str(self.host_bind.to_string()));
        map.insert(
            "forwarded_ports".into(),
            Json::Arr(
                self.forwarded_ports
                    .iter()
                    .map(|(g, a)| {
                        let mut m = BTreeMap::new();
                        m.insert("guest".into(), Json::Num(*g as i64));
                        m.insert("host".into(), Json::Str(a.to_string()));
                        Json::Obj(m)
                    })
                    .collect(),
            ),
        );
        map.insert("egress_token".into(), Json::Str(self.egress_token.clone()));
        map.insert(
            "parent".into(),
            match &self.parent {
                Some(p) => Json::Str(p.clone()),
                None => Json::Null,
            },
        );
        if let Some(vm) = &self.vm_name {
            map.insert("vm_name".into(), Json::Str(vm.clone()));
        }
        Json::Obj(map).to_json_string()
    }

    pub fn from_json(s: &str) -> Result<Self, String> {
        let v = Json::parse(s)?;
        let req = |key: &str| -> Result<&str, String> {
            v.get(key)
                .and_then(Json::as_str)
                .ok_or_else(|| format!("manifest missing string field '{key}'"))
        };
        let pid = v
            .get("pid")
            .and_then(Json::as_i64)
            .ok_or("manifest missing pid")? as u32;
        let keep = v.get("keep").and_then(Json::as_bool).unwrap_or(false);
        let host_bind = req("host_bind")?
            .parse::<IpAddr>()
            .map_err(|e| e.to_string())?;
        let status = req("status")?.parse::<RunStatus>()?;
        let mut forwarded_ports = Vec::new();
        if let Some(arr) = v.get("forwarded_ports").and_then(Json::as_arr) {
            for item in arr {
                if let (Some(g), Some(a)) = (
                    item.get("guest").and_then(Json::as_i64),
                    item.get("host").and_then(Json::as_str),
                ) {
                    if let Ok(addr) = a.parse::<SocketAddr>() {
                        forwarded_ports.push((g as u16, addr));
                    }
                }
            }
        }
        Ok(Self {
            id: req("id")?.into(),
            target: PathBuf::from(req("target")?),
            tier: req("tier")?.parse()?,
            profile: req("profile")?.parse()?,
            backend: req("backend")?.into(),
            pid,
            created_at: req("created_at")?.into(),
            keep,
            status,
            workdir: PathBuf::from(req("workdir")?),
            host_bind,
            forwarded_ports,
            egress_token: req("egress_token")?.into(),
            parent: v
                .get("parent")
                .and_then(Json::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            vm_name: v
                .get("vm_name")
                .and_then(Json::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
        })
    }

    pub fn url_for(&self, guest_port: u16) -> String {
        let host_port = self
            .forwarded_ports
            .iter()
            .find(|(g, _)| *g == guest_port)
            .map(|(_, a)| a.port())
            .unwrap_or(guest_port);
        let host = match self.host_bind {
            IpAddr::V4(ip) if ip == Ipv4Addr::LOCALHOST => "localhost".to_string(),
            other => other.to_string(),
        };
        format!("http://{host}:{host_port}")
    }
}

/// Lifecycle of a pre-booted warm sandbox in the pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WarmStatus {
    /// Booting or not yet confirmed ready; not claimable.
    Booting,
    /// Booted, guest agent answering, zero workspace content, claimable by one run.
    Ready,
    /// Claimed by a run identifier (`claimed_by`); no longer claimable.
    Claimed,
}

impl fmt::Display for WarmStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // `pad` (not `write_str`) so width/alignment flags like `{:<8}` work —
        // `write_str` ignores them and misaligned the `burnbox ls` table.
        f.pad(match self {
            WarmStatus::Booting => "booting",
            WarmStatus::Ready => "ready",
            WarmStatus::Claimed => "claimed",
        })
    }
}

impl FromStr for WarmStatus {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "booting" => Ok(WarmStatus::Booting),
            "ready" => Ok(WarmStatus::Ready),
            "claimed" => Ok(WarmStatus::Claimed),
            _ => Err(format!("unknown warm status '{s}'")),
        }
    }
}

/// Manifest for one pooled warm sandbox under `state/warm/<id>.json`.
///
/// A warm sandbox is a pre-booted, offline (`--net none`), zero-mount Linux
/// clone with an empty workspace: no host files, no secrets, no egress. It
/// exists only so `burnbox run` can claim it and skip the boot wait. The
/// owning `burnbox warm` process holds `pid`; when that pid dies the manifest
/// is an orphan and `burnbox gc` reclaims it (VM + workdir + manifest).
#[derive(Debug, Clone)]
pub struct WarmManifest {
    /// Pool id, e.g. `warm-1a2b3c4d`. The Tart VM is `burnbox-warm-<id>`.
    pub id: String,
    pub tier: Tier,
    pub backend: String,
    /// Network posture the VM was booted with. Only `none` vs online matters:
    /// an offline (`--net none`) run never claims an online warm VM.
    pub net: crate::types::NetMode,
    /// Creator pid (informational; the process that built this warm VM).
    /// Liveness is decided by probing the VM's guest agent, not this pid.
    pub pid: u32,
    pub created_at: String,
    pub status: WarmStatus,
    pub workdir: PathBuf,
    /// Run id that claimed this sandbox, if any.
    pub claimed_by: Option<String>,
}

impl WarmManifest {
    /// The Tart VM name for this warm sandbox. Pool ids already carry the
    /// `warm-` prefix, so the VM is `burnbox-warm-<hex>` (matching the
    /// `burnbox-<id>` convention every other sandbox uses).
    pub fn vm_name(&self) -> String {
        if self.id.starts_with("warm-") {
            format!("burnbox-{}", self.id)
        } else {
            format!("burnbox-warm-{}", self.id)
        }
    }

    pub fn to_json(&self) -> String {
        let mut map = BTreeMap::new();
        map.insert("id".into(), Json::Str(self.id.clone()));
        map.insert("tier".into(), Json::Str(self.tier.as_str().into()));
        map.insert("backend".into(), Json::Str(self.backend.clone()));
        map.insert("net".into(), Json::Str(self.net.as_str().into()));
        map.insert("pid".into(), Json::Num(self.pid as i64));
        map.insert("created_at".into(), Json::Str(self.created_at.clone()));
        map.insert("status".into(), Json::Str(self.status.to_string()));
        map.insert("workdir".into(), Json::Str(self.workdir.display().to_string()));
        map.insert(
            "claimed_by".into(),
            match &self.claimed_by {
                Some(p) => Json::Str(p.clone()),
                None => Json::Null,
            },
        );
        Json::Obj(map).to_json_string()
    }

    pub fn from_json(s: &str) -> Result<Self, String> {
        let v = Json::parse(s)?;
        let req = |key: &str| -> Result<&str, String> {
            v.get(key)
                .and_then(Json::as_str)
                .ok_or_else(|| format!("warm manifest missing string field '{key}'"))
        };
        let pid = v.get("pid").and_then(Json::as_i64).unwrap_or(0) as u32;
        let net = v
            .get("net")
            .and_then(Json::as_str)
            .map(|s| s.parse::<crate::types::NetMode>())
            .transpose()?
            .unwrap_or(crate::types::NetMode::Allowlist);
        Ok(Self {
            id: req("id")?.into(),
            tier: req("tier")?.parse()?,
            backend: req("backend")?.into(),
            net,
            pid,
            created_at: req("created_at")?.into(),
            status: req("status")?.parse()?,
            workdir: PathBuf::from(req("workdir")?),
            claimed_by: v
                .get("claimed_by")
                .and_then(Json::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
        })
    }
}

pub fn new_warm_id() -> String {
    format!("warm-{}", crate::util::short_random_hex())
}

pub fn default_warm_workdir(id: &str) -> Result<PathBuf, String> {
    Ok(crate::util::burnbox_home()?
        .join("state")
        .join("warm")
        .join(id))
}

pub fn new_run_id() -> String {
    format!(
        "bb-{}-{}",
        crate::util::now_iso8601().replace(['-', ':', 'T', 'Z'], ""),
        crate::util::short_random_hex()
    )
}

pub fn default_workdir(id: &str) -> Result<PathBuf, String> {
    Ok(crate::util::burnbox_home()?
        .join("state")
        .join("runs")
        .join(id))
}

pub fn relative_display(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enums_parse_and_display() {
        assert_eq!("LITE".parse::<Tier>().unwrap(), Tier::Lite);
        assert_eq!(Tier::Linux.to_string(), "linux");
        assert_eq!("ANDROID".parse::<Profile>().unwrap(), Profile::Android);
        assert_eq!("none".parse::<NetMode>().unwrap(), NetMode::None);
        assert!("auto".parse::<Tier>().is_err());
        assert!("bogus".parse::<Profile>().is_err());
    }

    #[test]
    fn display_honors_width_and_alignment_flags() {
        // Regression: `write_str` in a Display impl ignores `{:<8}` and
        // silently misaligned the `burnbox ls` tables.
        assert_eq!(format!("{:<8}|", WarmStatus::Ready), "ready   |");
        assert_eq!(format!("{:<8}|", RunStatus::Running), "running |");
        assert_eq!(format!("{:<8}|", Tier::Linux), "linux   |");
        assert_eq!(format!("{:<8}|", NetMode::Allowlist), "allowlist|");
        assert_eq!(format!("{:<10}|", Profile::Interview), "interview |");
        assert_eq!(format!("{:>8}|", Tier::Lite), "    lite|");
        assert_eq!(format!("{:^7}|", RunStatus::Kept), " kept  |");
    }

    #[test]
    fn manifest_json_roundtrip() {
        let m = RunManifest {
            id: "bb-1".into(),
            target: PathBuf::from("/tmp/my app"),
            tier: Tier::Linux,
            profile: Profile::Web,
            backend: "tart".into(),
            pid: 1234,
            created_at: "2026-12-30T12:00:00Z".into(),
            keep: true,
            status: RunStatus::Kept,
            workdir: PathBuf::from("/home/u/.burnbox/state/runs/bb-1"),
            host_bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
            forwarded_ports: vec![(3000, "127.0.0.1:13000".parse().unwrap())],
            egress_token: "abcd".into(),
            parent: Some("bb-0".into()),
            vm_name: None,
        };
        let parsed = RunManifest::from_json(&m.to_json()).unwrap();
        assert_eq!(parsed.id, m.id);
        assert_eq!(parsed.forwarded_ports, m.forwarded_ports);
        assert_eq!(parsed.url_for(3000), "http://localhost:13000");
        assert_eq!(parsed.status, RunStatus::Kept);
    }
}
