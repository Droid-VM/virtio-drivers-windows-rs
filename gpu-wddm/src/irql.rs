//! IRQL helpers for state that is shared between PASSIVE-level callers and
//! the flip-timer DPC.
//!
//! A plain `SpinMutex` is not enough when a PASSIVE-level holder can be
//! preempted by a DPC on the same CPU: the DPC would spin forever for a lock
//! that can never be released. Raising to DISPATCH_LEVEL around the critical
//! section blocks the DPC on the same CPU for the duration of the lock.
//!
//! This helper must only be used at IRQL <= DISPATCH_LEVEL. The DIRQL entry
//! points (notably DxgkDdiSetVidPnSourceAddress) must not touch any lock that
//! uses this helper; they hand work to the DPC instead (see PendingScanout).

use core::marker::PhantomData;

use wdk::wdm::{KfLowerIrql, KfRaiseIrql, DISPATCH_LEVEL, KIRQL};

/// Raises IRQL to DISPATCH_LEVEL and restores the previous level on drop.
#[must_use]
pub struct DispatchIrql {
    old_irql: KIRQL,
    /// The guard restores the IRQL of the thread that raised it, so it must
    /// never move to another thread.
    _not_send: PhantomData<*mut ()>,
}

impl DispatchIrql {
    #[inline]
    pub fn raise() -> Self {
        Self {
            old_irql: unsafe { KfRaiseIrql(DISPATCH_LEVEL as _) },
            _not_send: PhantomData,
        }
    }
}

impl Drop for DispatchIrql {
    #[inline]
    fn drop(&mut self) {
        unsafe { KfLowerIrql(self.old_irql) };
    }
}
