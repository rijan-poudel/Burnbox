//! Burnbox core: shared types, config, profiles, router, and offline primitives.

pub mod config;
pub mod profiles;
pub mod procstream;
pub mod router;
pub mod types;
pub mod util;

pub use config::Config;
pub use profiles::{domain_in_list, domain_matches, for_profile, build_spec, ProfileSpec};
pub use router::{detect as detect_route, resolve as resolve_route, RouteDecision};
pub use types::{
    AuditCheck, AuditReport, BackendCaps, CheckStatus, NetMode, PrereqReport, Profile, RunManifest,
    RunStatus, SandboxSpec, Tier, WarmManifest, WarmStatus,
};
