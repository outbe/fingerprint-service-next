//! Block-budget + idle-pace policy for the [`FsStore`](super::actor::FsStore) front actor:
//! how many pending commands a proposed block may carry (the p2p-frame budget) and the
//! residual pace an idle leader applies between empty heartbeat blocks.

use std::time::Duration;

use commonware_codec::EncodeSize;

use fp_core::FpSuite;
use fp_state::dedup::StoreContext;
use fp_state::fs::FsCommand;

use super::actor::FsStore;
use crate::engine::FsBlk;
use commonware_runtime::Spawner;

/// Target **minimum interval between committed blocks** for the idle always-on plane, enforced
/// as a *residual* pace measured from the last finalized-block commit (post-commit state) — see
/// the actor's `Build` handler + [`FsMailbox::propose`](super::ingress::FsMailbox). An empty
/// heartbeat block is paced to at most one per interval, but only by the time REMAINING since
/// the last commit: a slow or loaded leader (already ≥ this interval past its last commit —
/// exactly the thermally-throttled case that caused the old fixed-700ms-in-`propose`
/// view-change storm) paces **zero** and is never delayed, so the pace can no longer be spent
/// against the followers' `leader_timeout` (2s). Command-carrying blocks always pace zero.
/// Canonical commonware nodes (alto) have no idle throttle; we keep this residual only to avoid
/// busy-spinning empty blocks at network speed.
pub const IDLE_PACE_INTERVAL: Duration = Duration::from_millis(700);

/// Reserve for the block header (embedded context + parent/digest + height) and the commands
/// `Vec` length prefix — everything a block encodes on top of the command bytes (actual ≈ 200 B;
/// rounded up generously). Subtracted from [`MAX_BLOCK_BYTES`] when budgeting commands.
pub const BLOCK_HEADER_OVERHEAD: usize = 4 * 1024;

/// Maximum encoded size of a proposed block, kept safely below the authenticated-p2p frame
/// limit ([`fp_types::MAX_MSG`], 1 MiB) — the marshal/broadcast codec wraps the block with a
/// little framing on the wire, so a margin is reserved. A leader drains its pending mempool
/// only until the running block size would cross this, leaving the remainder for the next block.
/// Without the cap, a burst of concurrent claims aggregates into one > `MAX_MSG` block that the
/// p2p layer rejects mid-broadcast (crashing the peer) — the throughput-load failure mode.
pub const MAX_BLOCK_BYTES: usize = fp_types::MAX_MSG as usize - 64 * 1024;

impl<S: FpSuite, E: StoreContext + Spawner> FsStore<S, E> {
    /// Select a prefix of the pending mempool (submit order) whose combined encoded size keeps the
    /// proposed block within [`MAX_BLOCK_BYTES`]. Draining the *entire* mempool was the
    /// throughput-load crash: a burst of concurrent claims aggregates into one block whose on-wire
    /// size exceeds [`fp_types::MAX_MSG`], which the authenticated-p2p layer rejects mid-broadcast
    /// (panicking the peer). Capping per block leaves the remainder for the next block — natural
    /// backpressure that a slow leader spreads over its next leader turns; the sync claim/seal
    /// waiters still resolve once their command is finalized, just a few rounds later. At least one
    /// command is always taken so the mempool head can never wedge; a lone command that alone
    /// exceeds the budget is surfaced (a client sent an over-large batch that should be chunked
    /// client-side / at the gRPC seam) and still sent, so that claim makes progress.
    pub(crate) fn select_block_commands(&self) -> Vec<FsCommand<S>> {
        let budget = MAX_BLOCK_BYTES.saturating_sub(BLOCK_HEADER_OVERHEAD);
        let mut commands = Vec::new();
        let mut used = 0usize;
        for (_, c) in &self.pending {
            let sz = c.encode_size();
            if commands.is_empty() {
                // Always take the head; only warn if it alone busts the budget (rare — a giant batch).
                if sz > budget {
                    tracing::warn!(
                        cmd_bytes = sz,
                        budget,
                        "fs single command exceeds the per-block budget; sending anyway (chunk client-side)"
                    );
                }
            } else if used + sz > budget {
                break;
            }
            used += sz;
            commands.push(c.clone());
        }
        commands
    }

    /// The idle residual pace for a freshly-built `block`: `ZERO` for a command-carrying block,
    /// else [`IDLE_PACE_INTERVAL`] minus the time already elapsed since the last commit — so a
    /// leader that is slow/loaded (already ≥ the interval past its last commit) paces zero and
    /// is never delayed, while a fast idle leader waits the small remainder to avoid busy-spin.
    pub(crate) fn idle_pace(&self, block: &FsBlk<S>) -> Duration {
        if !block.commands.is_empty() {
            return Duration::ZERO;
        }
        let elapsed = self.clock.current().duration_since(self.last_finalized_at).unwrap_or_default();
        IDLE_PACE_INTERVAL.saturating_sub(elapsed)
    }
}

#[cfg(test)]
mod tests {
    use super::super::actor::FsStore;
    use super::super::applier::{ApplierMailbox, FsApplier};
    use super::*;
    use crate::genesis::{fs_genesis_block, fs_genesis_context};
    use commonware_cryptography::Digestible;
    use commonware_runtime::{deterministic, Runner, Supervisor};
    use commonware_utils::channel::mpsc;
    use fp_core::PsoFpV1;
    use fp_state::dedup::{ClaimEntry, DedupConfig, LoaderContext, TimeAnchor};
    use fp_state::fs::FsState;

    /// A burst of large claim batches must NOT aggregate into one block that exceeds the
    /// authenticated-p2p frame limit (`fp_types::MAX_MSG`) — the throughput-load crash
    /// (`message too large: 1600308 > 1048576`). `build` caps the block to the budget and
    /// leaves the remainder pending for the next block.
    #[test]
    fn build_caps_block_to_p2p_frame_limit() {
        deterministic::Runner::default().start(|context| async move {
            let state = FsState::<PsoFpV1, deterministic::Context>::open(
                context.child("state"),
                DedupConfig::new(TimeAnchor::new(0, 1), "fsm-cap"),
            )
            .await
            .unwrap()
            .recover(0)
            .await
            .unwrap();
            let genesis = fs_genesis_block::<PsoFpV1>().digest();
            // The applier is constructed (unstarted) only to mirror the engine's wiring; this
            // test never applies a block.
            let (applier_mailbox, applier_rx) = ApplierMailbox::channel();
            let (to_front, from_applier) = mpsc::unbounded_channel();
            let _applier =
                FsApplier::new(context.child("fs_applier"), state, applier_rx, to_front);
            let (mut store, _handle) =
                FsStore::new(context.child("store"), applier_mailbox, from_applier, genesis);

            // 40 claim batches of 1000 entries (~64 KB each, ~2.5 MB total) — far over the 1 MiB
            // frame. Mirrors the throughput test's 48 concurrent 1000-tx claims piling up.
            const BATCHES: usize = 40;
            const PER_BATCH: usize = 1_000;
            for b in 0..BATCHES {
                let claims = (0..PER_BATCH)
                    .map(|i| ClaimEntry::new([b as u8; 32], LoaderContext::new([i as u8; 32])))
                    .collect();
                store.push(FsCommand::ClaimBatch { fs_epoch: 0, claims });
            }

            let block = store.build(None, fs_genesis_context());
            let size = block.encode_size();
            // The built block fits the p2p frame (with the reserved framing margin) ...
            assert!(
                size <= MAX_BLOCK_BYTES,
                "block {size} B must stay within the {MAX_BLOCK_BYTES} B budget (< {} B frame)",
                fp_types::MAX_MSG
            );
            // ... the cap engaged (not all 40 batches fit) so a remainder is left for the next
            // block, and at least one command is always taken (the head can't wedge).
            assert!(block.commands.len() < BATCHES, "the cap must leave a remainder for the next block");
            assert!(!block.commands.is_empty(), "at least one command is always taken");
        });
    }
}
