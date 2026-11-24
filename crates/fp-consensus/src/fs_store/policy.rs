//! Block-budget + idle-pace policy for the [`FsStore`](super::actor::FsStore) front actor:
//! how many pending commands a proposed block may carry (the p2p-frame budget) and the
//! residual pace an idle leader applies between empty heartbeat blocks.
//!
//! The decisions themselves are **pure free functions** of their inputs
//! ([`select_block_commands`], [`idle_pace`]) so they are table-testable without a runtime;
//! the [`FsStore`] methods below are thin wrappers that gather the inputs (mempool contents,
//! elapsed-since-commit) and delegate.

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

// The budget geometry, checked at compile time: the block cap sits under the p2p frame limit,
// and the header reserve leaves a positive command budget.
const _: () = assert!(MAX_BLOCK_BYTES < fp_types::MAX_MSG as usize);
const _: () = assert!(BLOCK_HEADER_OVERHEAD < MAX_BLOCK_BYTES);

/// Select a prefix of `pending` (submit order) whose combined encoded size stays within
/// `budget` bytes. Draining the *entire* mempool was the throughput-load crash: a burst of
/// concurrent claims aggregates into one block whose on-wire size exceeds
/// [`fp_types::MAX_MSG`], which the authenticated-p2p layer rejects mid-broadcast (panicking
/// the peer). Capping per block leaves the remainder for the next block — natural
/// backpressure that a slow leader spreads over its next leader turns; the sync claim/seal
/// waiters still resolve once their command is finalized, just a few rounds later. At least
/// one command is always taken so the mempool head can never wedge; a lone command that alone
/// exceeds the budget is surfaced (a client sent an over-large batch that should be chunked
/// client-side / at the gRPC seam) and still sent, so that claim makes progress.
///
/// Pure: a deterministic function of the command sizes and the budget.
pub(crate) fn select_block_commands<'a, S: FpSuite + 'a>(
    pending: impl IntoIterator<Item = &'a FsCommand<S>>,
    budget: usize,
) -> Vec<FsCommand<S>> {
    let mut commands = Vec::new();
    let mut used = 0usize;
    for c in pending {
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

/// A [`std::time::SystemTime`] as Unix seconds (saturating at 0 for a pre-epoch clock) —
/// the one conversion the leader's stamp and the verifier's drift bound share.
pub(crate) fn unix_secs(t: std::time::SystemTime) -> u64 {
    t.duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The idle residual pace for a freshly-built block: `ZERO` for a command-carrying block,
/// else [`IDLE_PACE_INTERVAL`] minus the time already elapsed since the last commit — so a
/// leader that is slow/loaded (already ≥ the interval past its last commit) paces zero and
/// is never delayed, while a fast idle leader waits the small remainder to avoid busy-spin.
///
/// Pure: a deterministic function of `(has_commands, elapsed_since_commit)` — the clock read
/// producing `elapsed_since_commit` stays with the caller.
pub(crate) fn idle_pace(has_commands: bool, elapsed_since_commit: Duration) -> Duration {
    if has_commands {
        return Duration::ZERO;
    }
    IDLE_PACE_INTERVAL.saturating_sub(elapsed_since_commit)
}

impl<S: FpSuite, E: StoreContext + Spawner> FsStore<S, E> {
    /// Wrapper over the pure [`select_block_commands`]: feeds it the pending mempool (submit
    /// order) and the [`MAX_BLOCK_BYTES`]-minus-[`BLOCK_HEADER_OVERHEAD`] budget.
    pub(crate) fn select_block_commands(&self) -> Vec<FsCommand<S>> {
        select_block_commands(
            self.pending
                .iter()
                .filter(|(id, _)| !self.proposed.contains_key(id))
                .map(|(_, c)| c),
            MAX_BLOCK_BYTES.saturating_sub(BLOCK_HEADER_OVERHEAD),
        )
    }

    /// Wrapper over the pure [`idle_pace`]: reads the clock to compute the elapsed time since
    /// the last commit, then delegates.
    ///
    /// NOTE(integrator): the clock read still lives here (not in the actor's `Build` handler)
    /// because lifting it means editing `actor.rs`; when the actor is next touched, move the
    /// `clock.current()`/`last_finalized_at` subtraction to the call site and pass the elapsed
    /// `Duration` so this wrapper dissolves into the pure fn.
    pub(crate) fn idle_pace(&self, block: &FsBlk<S>) -> Duration {
        let elapsed = self
            .clock
            .current()
            .duration_since(self.last_finalized_at)
            .unwrap_or_default();
        idle_pace(!block.commands.is_empty(), elapsed)
    }
}

#[cfg(test)]
mod tests {
    use super::super::actor::FsStore;
    use super::super::applier::{ApplierMailbox, FsApplier};
    use super::*;
    use crate::genesis::{fs_genesis_block, fs_genesis_context};
    use commonware_codec::Encode;
    use commonware_cryptography::Digestible;
    use commonware_runtime::{deterministic, Runner, Supervisor};
    use commonware_utils::channel::mpsc;
    use fp_canonical::Calendar;
    use fp_core::PsoFpV1;
    use fp_state::dedup::{ClaimEntry, DedupConfig, LoaderContext};

    /// The production calendar at genesis 0 — the unit-test deployment calendar.
    const CAL: Calendar = Calendar::production(0);
    use fp_state::fs::FsState;

    /// A `ClaimBatch` command with `n` claims, tagged so distinct commands are distinguishable.
    fn claim_batch(tag: u8, n: usize) -> FsCommand<PsoFpV1> {
        let claims = (0..n)
            .map(|i| ClaimEntry::new([tag; 32], LoaderContext::new([(i % 251) as u8; 32])))
            .collect();
        FsCommand::ClaimBatch {
            fs_epoch: 0,
            claims,
        }
    }

    /// `FsCommand` has no `PartialEq` (deliberately — wire identity is the codec's), so the
    /// tables compare selections by encoded bytes: the selection must be exactly the
    /// submit-order prefix of `pending` of length `want`.
    fn assert_is_prefix(
        selected: &[FsCommand<PsoFpV1>],
        pending: &[FsCommand<PsoFpV1>],
        want: usize,
        note: &str,
    ) {
        assert_eq!(selected.len(), want, "{note}");
        for (i, (s, p)) in selected.iter().zip(pending).enumerate() {
            assert_eq!(
                s.encode(),
                p.encode(),
                "{note}: index {i} must match the submit-order prefix"
            );
        }
    }

    // ── block budget: table tests over the pure `select_block_commands` ────────────────────

    /// Empty mempool → empty selection (an idle leader proposes a heartbeat block), at any
    /// budget including zero.
    #[test]
    fn budget_empty_mempool_selects_nothing() {
        let pending: [FsCommand<PsoFpV1>; 0] = [];
        for budget in [0usize, 1, MAX_BLOCK_BYTES] {
            let selected = select_block_commands(&pending, budget);
            assert!(
                selected.is_empty(),
                "budget {budget}: empty mempool must select nothing"
            );
        }
    }

    /// The always-take-head no-wedge rule: a head command that alone exceeds the budget is
    /// STILL taken (else the mempool wedges forever), and nothing after it fits — the
    /// oversized head consumes the whole block.
    #[test]
    fn budget_oversized_head_is_always_taken_alone() {
        let head = claim_batch(1, 100);
        let next = claim_batch(2, 1);
        let head_sz = head.encode_size();
        let pending = [head.clone(), next];

        // Budget strictly below the head's own size — head still selected, alone.
        for budget in [0usize, 1, head_sz - 1] {
            let selected = select_block_commands(&pending, budget);
            assert_is_prefix(
                &selected,
                &pending,
                1,
                &format!("budget {budget}: oversized head taken alone"),
            );
            assert_eq!(
                selected[0].encode(),
                head.encode(),
                "budget {budget}: the HEAD is what's taken"
            );
        }
    }

    /// Exact-fit boundary: a budget of exactly the summed sizes takes everything; one byte
    /// less drops the last command; a budget of exactly the head's size takes just the head.
    #[test]
    fn budget_exact_fit_boundary() {
        let a = claim_batch(1, 3);
        let b = claim_batch(2, 5);
        let (sa, sb) = (a.encode_size(), b.encode_size());
        let pending = [a.clone(), b.clone()];

        let cases: &[(usize, usize, &str)] = &[
            (sa + sb, 2, "exact fit takes both"),
            (sa + sb - 1, 1, "one byte short drops the tail"),
            (sa, 1, "budget == head size takes exactly the head"),
            (sa + sb + 1, 2, "slack above exact fit changes nothing"),
        ];
        for &(budget, want, note) in cases {
            let selected = select_block_commands(&pending, budget);
            assert_is_prefix(
                &selected,
                &pending,
                want,
                &format!("budget {budget}: {note}"),
            );
        }
    }

    /// Budget split across many small commands: the selection is the longest prefix that fits,
    /// in submit order, leaving the remainder for the next block.
    #[test]
    fn budget_splits_across_many_small_commands() {
        let pending: Vec<_> = (0..10u8).map(|t| claim_batch(t, 2)).collect();
        let each = pending[0].encode_size();
        assert!(
            pending.iter().all(|c| c.encode_size() == each),
            "uniform sizes for the table"
        );

        let cases: &[(usize, usize, &str)] = &[
            (each * 10, 10, "everything fits exactly"),
            (each * 10 + 5, 10, "everything fits with slack"),
            (each * 3 + each / 2, 3, "3.5 commands of budget → 3 taken"),
            (each * 7 - 1, 6, "one byte under 7 → 6 taken"),
            (each, 1, "single-command budget"),
        ];
        for &(budget, want, note) in cases {
            let selected = select_block_commands(&pending, budget);
            assert_is_prefix(
                &selected,
                &pending,
                want,
                &format!("budget {budget}: {note}"),
            );
        }
    }

    /// Header-overhead accounting vs the p2p frame cap, at the REAL production budget
    /// (`MAX_BLOCK_BYTES − BLOCK_HEADER_OVERHEAD`; the `budget < cap < MAX_MSG` geometry is a
    /// compile-time `const` assert at module level): a selection at that budget is maximal —
    /// adding the next pending command would cross it.
    #[test]
    fn budget_header_overhead_accounting_at_the_real_budget() {
        let budget = MAX_BLOCK_BYTES - BLOCK_HEADER_OVERHEAD;

        // 40 × ~64 KiB batches (~2.5 MiB total) — the throughput-load shape.
        let pending: Vec<_> = (0..40u8).map(|t| claim_batch(t, 1_000)).collect();
        let selected = select_block_commands(&pending, budget);

        assert!(!selected.is_empty(), "at least one command is always taken");
        assert!(
            selected.len() < pending.len(),
            "the cap must engage and leave a remainder"
        );
        let used: usize = selected.iter().map(|c| c.encode_size()).sum();
        assert!(
            used <= budget,
            "selected {used} B must fit the {budget} B command budget"
        );
        let next = pending[selected.len()].encode_size();
        assert!(
            used + next > budget,
            "selection must be maximal — the next command would cross the budget"
        );
    }

    // ── idle pace: table test over the pure `idle_pace` ────────────────────────────────────

    /// The residual-pace table: full interval at zero elapsed, the exact remainder mid-window,
    /// zero at/beyond the window (a slow leader is never delayed), zero on saturation, and
    /// zero for any command-carrying block regardless of elapsed.
    #[test]
    fn idle_pace_residual_table() {
        let cases: &[(bool, Duration, Duration, &str)] = &[
            (
                false,
                Duration::ZERO,
                IDLE_PACE_INTERVAL,
                "zero elapsed → full residual interval",
            ),
            (
                false,
                Duration::from_millis(300),
                Duration::from_millis(400),
                "mid-window → exact remainder",
            ),
            (
                false,
                Duration::from_millis(699),
                Duration::from_millis(1),
                "one ms before the edge",
            ),
            (
                false,
                IDLE_PACE_INTERVAL,
                Duration::ZERO,
                "exactly at the window edge → zero",
            ),
            (
                false,
                Duration::from_secs(5),
                Duration::ZERO,
                "beyond the window → never delayed",
            ),
            (
                false,
                Duration::MAX,
                Duration::ZERO,
                "saturation → zero, no overflow",
            ),
            (
                true,
                Duration::ZERO,
                Duration::ZERO,
                "command-carrying block → zero even at zero elapsed",
            ),
            (
                true,
                Duration::from_millis(300),
                Duration::ZERO,
                "command-carrying block → zero mid-window",
            ),
        ];
        for &(has_commands, elapsed, want, note) in cases {
            assert_eq!(idle_pace(has_commands, elapsed), want, "{note}");
        }
    }

    // ── wrapper wiring: the real actor path at the real constants ──────────────────────────

    /// A burst of large claim batches must NOT aggregate into one block that exceeds the
    /// authenticated-p2p frame limit (`fp_types::MAX_MSG`) — the throughput-load crash
    /// (`message too large: 1600308 > 1048576`). `build` caps the block to the budget and
    /// leaves the remainder pending for the next block.
    #[test]
    fn build_caps_block_to_p2p_frame_limit() {
        deterministic::Runner::default().start(|context| async move {
            let state = FsState::<PsoFpV1, deterministic::Context>::open(
                context.child("state"),
                DedupConfig::new("fsm-cap"),
            )
            .await
            .unwrap()
            .recover(0)
            .await
            .unwrap();
            let genesis = fs_genesis_block::<PsoFpV1>(&CAL).digest();
            // The applier is constructed (unstarted) only to mirror the engine's wiring; this
            // test never applies a block.
            let (applier_mailbox, applier_rx) = ApplierMailbox::channel();
            let (to_front, from_applier) = mpsc::unbounded_channel();
            let _applier = FsApplier::new(
                context.child("fs_applier"),
                state,
                CAL,
                applier_rx,
                to_front,
            );
            let (mut store, _handle) = FsStore::new(
                context.child("store"),
                applier_mailbox,
                from_applier,
                genesis,
                CAL.genesis_secs,
            );

            // 40 claim batches of 1000 entries (~64 KB each, ~2.5 MB total) — far over the 1 MiB
            // frame. Mirrors the throughput test's 48 concurrent 1000-tx claims piling up.
            const BATCHES: usize = 40;
            const PER_BATCH: usize = 1_000;
            for b in 0..BATCHES {
                let claims = (0..PER_BATCH)
                    .map(|i| ClaimEntry::new([b as u8; 32], LoaderContext::new([i as u8; 32])))
                    .collect();
                store.push(FsCommand::ClaimBatch {
                    fs_epoch: 0,
                    claims,
                });
            }

            let block = store.build(None, fs_genesis_context(&CAL));
            let size = block.encode_size();
            // The built block fits the p2p frame (with the reserved framing margin) ...
            assert!(
                size <= MAX_BLOCK_BYTES,
                "block {size} B must stay within the {MAX_BLOCK_BYTES} B budget (< {} B frame)",
                fp_types::MAX_MSG
            );
            // ... the cap engaged (not all 40 batches fit) so a remainder is left for the next
            // block, and at least one command is always taken (the head can't wedge).
            assert!(
                block.commands.len() < BATCHES,
                "the cap must leave a remainder for the next block"
            );
            assert!(
                !block.commands.is_empty(),
                "at least one command is always taken"
            );
        });
    }
}
