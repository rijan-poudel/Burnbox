//! Hypervisor-neutral backend trait and concrete Phase 1 drivers.

pub mod mock;
pub mod seatbelt;
pub mod tart;
pub mod traits;

pub use mock::MockBackend;
pub use seatbelt::SeatbeltBackend;
pub use tart::{is_protected_base, TartBackend};
pub use traits::{
    ExecResult, GuestTransport, HypervisorBackend, InstanceHandle, SnapshotMeta,
};

use std::sync::Arc;
use burnbox_core::types::Tier;

/// Selects the Phase 1 driver for a tier without duplicating VMM lifecycle logic.
pub fn backend_for(tier: Tier) -> Arc<dyn HypervisorBackend> {
    match tier {
        Tier::Lite => Arc::new(SeatbeltBackend::new()),
        Tier::Linux | Tier::Macos => Arc::new(TartBackend::new()),
    }
}
