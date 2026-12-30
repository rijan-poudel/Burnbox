//! Burnbox networking: capability-scoped egress, localhost auto-proxy, and port watching.

pub mod egress;
pub mod portmap;
pub mod portwatch;

pub use egress::{
    blocked_cidrs, extract_token, is_blocked_ip, normalize_host, Cidr, EgressPolicy, ProxyHandle,
    BLOCKED_CIDRS,
};
pub use portmap::{ForwardResult, LoopbackBridge, PortBridge, PortMap};
pub use portwatch::{parse_proc_net_tcp, read_listening_ports, PortWatcher, DEFAULT_IGNORE_PORTS};
