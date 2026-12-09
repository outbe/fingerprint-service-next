//! The consensus-backed [`DkgAgreement`] over the **unified FS log** (step 4 of the plane
//! unification, `docs/unified-plane-architecture.md`).
//!
//! Implements the [`DkgAgreement`](fp_state::management::DkgAgreement) contract by bridging to the
//! always-on [`FsStore`](crate::fs_store::FsStore) via its [`FsMailbox`]: a node proposes its
//! qualified set by submitting a `FsCommand::AgreeQualifiedLogs`, then awaits the
//! consensus-finalized canonical set for the round via [`FsMailbox::dkg_qualified`]. No
//! `remove_agreed` step is needed — the `FsStore` mempool self-prunes a command once it is applied.
//!
//! ## Outer deadline (Stage 5)
//!
//! [`agree`](FsConsensusAgreement::agree) is bounded by a `clock.sleep(timeout)`: it returns
//! a **retryable** [`AgreementError::Timeout`] instead of looping on the applied-height ping
//! forever. The one-shot boot DKG (behind `mesh_warmup`) could tolerate an unbounded wait,
//! but the recurring proactive-reshare driver cannot — a single boundary consensus hiccup
//! would otherwise hang generation rollover for good. The boot passes a generous timeout
//! (today's near-unbounded behavior); the reshare driver passes a bound with margin over one
//! real agreement round so a wedged boundary is surfaced and retried at the next boundary.

use std::time::Duration;

use commonware_runtime::Clock;
use commonware_utils::channel::mpsc;
use fp_core::PsoFpV1;
use fp_state::fs::FsCommand;
use fp_state::management::{AgreementError, DkgAgreement, QualifiedLogs};
use futures::FutureExt;

use crate::fs_store::FsMailbox;

/// A [`DkgAgreement`] backed by the always-on unified FS Simplex actor: submit the proposed
/// qualified set as a totally-ordered command and read back the one set consensus finalized
/// for the round, bounded by an outer `timeout` so a boundary that never finalizes is
/// surfaced (retryably) rather than hanging.
pub struct FsConsensusAgreement<E: Clock> {
    handle: FsMailbox<PsoFpV1>,
    clock: E,
    timeout: Duration,
}

// Manual `Clone` (the runtime context `E` and the handle are `Clone`; deriving would
// needlessly demand it via the marker).
impl<E: Clock + Clone> Clone for FsConsensusAgreement<E> {
    fn clone(&self) -> Self {
        Self {
            handle: self.handle.clone(),
            clock: self.clock.clone(),
            timeout: self.timeout,
        }
    }
}

impl<E: Clock> FsConsensusAgreement<E> {
    /// Bridge over a node's FS actor handle (submit + poll finalized state), bounded by
    /// `timeout`. Use a generous `timeout` at the boot call site (one-shot, behind warmup) and
    /// a tighter one — margin over a real agreement round — for the recurring reshare driver.
    pub fn new(handle: FsMailbox<PsoFpV1>, clock: E, timeout: Duration) -> Self {
        Self {
            handle,
            clock,
            timeout,
        }
    }
}

impl<E: Clock> DkgAgreement for FsConsensusAgreement<E> {
    async fn agree(
        &self,
        round: u64,
        mine: QualifiedLogs<PsoFpV1>,
    ) -> Result<QualifiedLogs<PsoFpV1>, AgreementError> {
        // Subscribe BEFORE submitting so no finalization ping slips between the submit and
        // the first wait.
        let pings = match self.handle.subscribe().await {
            Some(p) => p,
            None => {
                return Err(AgreementError::Abandoned(format!(
                    "FS consensus closed before DKG round {round}"
                )))
            }
        };
        self.handle.submit(FsCommand::AgreeQualifiedLogs {
            round,
            qualified: mine,
        });
        self.await_agreed(round, pings).await
    }

    async fn learn(&self, round: u64) -> Result<QualifiedLogs<PsoFpV1>, AgreementError> {
        // The same wait as `agree`, with nothing submitted: only a set another node proposed
        // can be agreed for this node to learn.
        let pings = match self.handle.subscribe().await {
            Some(p) => p,
            None => {
                return Err(AgreementError::Abandoned(format!(
                    "FS consensus closed before DKG round {round}"
                )))
            }
        };
        self.await_agreed(round, pings).await
    }
}

impl<E: Clock> FsConsensusAgreement<E> {
    /// Wait for the finalized canonical set of `round`, re-checked on every applied-height
    /// ping, bounded by the outer `timeout`.
    async fn await_agreed(
        &self,
        round: u64,
        mut pings: mpsc::Receiver<(u64, u64)>,
    ) -> Result<QualifiedLogs<PsoFpV1>, AgreementError> {
        // Outer deadline: pinned once, re-polled each iteration. A boundary that never
        // finalizes returns a retryable `Timeout` instead of blocking on the ping stream
        // forever (a recurring reshare must not hang generation rollover on one hiccup).
        let deadline = self.clock.sleep(self.timeout).fuse();
        futures::pin_mut!(deadline);
        loop {
            // Check first: another node's submission may already have been agreed.
            if let Some(set) = self.handle.dkg_qualified(round).await {
                return Ok(set);
            }
            let next_ping = pings.recv().fuse();
            futures::pin_mut!(next_ping);
            // Unbiased `select!` (not the house `select_biased!`): a 2-way deadline-vs-ping
            // race where either winner is re-checked next iteration, so bias is immaterial.
            futures::select! {
                _ = deadline => return Err(AgreementError::Timeout(round)),
                ping = next_ping => {
                    if ping.is_none() {
                        return Err(AgreementError::Abandoned(format!(
                            "FS consensus closed before agreeing DKG round {round}"
                        )));
                    }
                }
            }
        }
    }
}
