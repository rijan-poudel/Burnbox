//! Burnbox zero-trust boundary: secret sanitization, env filtering, symlink-fenced
//! deletion, pre-flight audit, and reviewed pull/undo.

pub mod audit;
pub mod env;
pub mod pull;
pub mod safefs;
pub mod sanitizer;

pub use audit::evaluate as evaluate_audit;
pub use env::{filter_env, is_sensitive, parse_env_arg};
pub use pull::{compute_diff, pull_changes, render_diff, undo, validate_rel_path};
pub use safefs::{is_within, remove_under};
pub use sanitizer::{sanitize_to_tar, scan, scrub_git_config, SanitizeOptions, SanitizeReport};
