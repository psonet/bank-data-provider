//! Instance-level state shared between the store layer and the API (RFC-0012).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Whether this instance has been quarantined (RFC-0012 stage 3).
///
/// Set once by the instance heartbeat when its store record was written by
/// another holder of the same instance id (a clone or a restored snapshot
/// of a running guest) or disappeared (a store rollback). The transaction
/// service refuses syncs while it is set; the flag is sticky until the
/// process restarts.
#[derive(Clone, Debug, Default)]
pub struct Quarantine(Arc<AtomicBool>);

impl Quarantine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_quarantined(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    pub fn quarantine(&self) {
        self.0.store(true, Ordering::Release);
    }
}
