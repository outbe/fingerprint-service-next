//! # fp-types — shared FS constants, type aliases + the dedup outcome vocabulary
//!
//! The single source of truth for what the FS binaries (`node-full`, `node-light`)
//! previously duplicated with "must match" comments: the p2p **namespaces**, the multiplexed
//! **channel ids**, and the shared **suite** type alias. Centralizing them here
//! mirrors alto's `types/` crate (`NAMESPACE` + channel/epoch consts + aliases) and
//! makes the "must match" invariant a compile-time fact instead of a hand-kept comment.
//!
//! [`dedup`] holds the dedup **outcome vocabulary** (`ClaimEntry`/`ClaimOutcome`/
//! `ClaimStatus`/`LoaderContext`/`SealHandle`/`SealRecord`) so transport-facing crates can
//! speak it without an fp-state (and thus commonware-storage/runtime) dependency.
//!
//! Otherwise only the truly-shared *constants* + *aliases* live here; the consensus block
//! (`FsBlock`) stays in `fp-consensus`. This crate deliberately depends on nothing heavier
//! than `fp-core` + `commonware-codec` — it is the leaf every plane can share.

pub mod dedup;

/// The authenticated-p2p handshake namespace for the whole FS mesh (DKG, Evaluate,
/// directory, and the unified FS consensus data plane). Every peer — full or light — must
/// use the identical value to authenticate into the mesh.
pub const P2P_NAMESPACE: &[u8] = b"pso-fp-fs-p2p-v1";

/// The Simplex/marshal certificate namespace for the always-on unified FS consensus plane.
/// Only full nodes (which run consensus) use this.
///
/// Renamed (`DEDUP_NAMESPACE`) + rebyted (`b"pso-fp-fs-dedup-v1"`) 2026-08-03 under the
/// no-fleet freedom; the value is frozen at first production deployment.
pub const FS_NAMESPACE: &[u8] = b"pso-fp-fs-v1";

// ----- Multiplexed p2p channel ids (shared across the binaries; MUST match) -----
//
// The full registry: 8 contiguous ids, 0–7, constantinople-style. One DKG channel (the
// boot/reshare split and its historical id gaps were erased in the Phase 6 fresh-genesis
// renumber). Adding a channel is a hard-rule violation (§10.1): a new wire payload is a
// new frame kind on an existing channel.

/// Distributed DKG (Feldman–Desmedt over p2p) — **every** ceremony rides this one channel:
/// gen-0 boot rounds, proactive reshares, and epoch-rollover DKGs alike.
///
/// One channel is safe because there is **one owner**: the keyring driver runs every
/// ceremony through the persistent `KeyringDkgChannel` primitive (fresh receiver per round)
/// and serializes its own rounds, tagging every frame with the packed
/// [`key_round`]`(epoch, generation)` namespace and rejecting frames for a round it is not
/// running. That single-owner serialization + `key_round` tagging is the cross-round
/// isolation story that previously justified a second id (`DKG_RESHARE_CHANNEL` = 10,
/// deleted in the Phase 6 merge, when boot's raw one-shot receiver still consumed this
/// channel directly).
pub const DKG_CHANNEL: u64 = 0;
/// OPRF `Evaluate` (gateway → nodes; the hot data-plane path).
pub const EVAL_CHANNEL: u64 = 1;
/// `GetEpoch` directory service — a light node fetches the finalized
/// `(PK_e, committee incl. ed25519 keys, window, sharing)` record here.
pub const DIRECTORY_CHANNEL: u64 = 2;
/// Unified FS Simplex vote channel.
pub const FS_VOTE_CHANNEL: u64 = 3;
/// Unified FS Simplex certificate channel.
pub const FS_CERT_CHANNEL: u64 = 4;
/// Unified FS Simplex resolver channel.
pub const FS_RESOLVER_CHANNEL: u64 = 5;
/// Unified FS marshal block-backfill channel.
pub const FS_BACKFILL_CHANNEL: u64 = 6;
/// Unified FS buffered block-broadcast channel.
pub const FS_BROADCAST_CHANNEL: u64 = 7;

/// Maximum authenticated-p2p frame size (1 MiB).
pub const MAX_MSG: u32 = 1 << 20;
// ----- Per-channel inbound quotas, messages/second (shared across the binaries; MUST match).
// Differentiated per channel (alto validator/main.rs style): the request-driven DKG and the hot
// OPRF Evaluate path stay high; the always-on FS-consensus channels get lower steady quotas so a
// flood on one channel can't starve the Simplex timers. `NonZeroU32` so binaries can feed
// `Quota::per_second` directly.
//
// Each value is a rate AND a size. `Quota::per_second(n)` bursts `n`, and commonware-p2p
// 2026.9 sizes every channel's inbound mailbox at `node.max_peers_per_set x burst`,
// PREALLOCATED (2026.7 took the capacity as an argument instead — a flat 256 — which is why
// these numbers used to cost nothing). That mailbox is a DROP threshold, not backpressure:
// the peer actor enqueues non-blocking and the overflow policy rejects at capacity
// (`Inbound::handle` returns `false`), so a frame arriving at a full mailbox is silently
// discarded — deliberate upstream, as blocking would stall the same read loop that services
// keep-alive pings. The quota is the actual backpressure: exceeding it sleeps that peer's
// read loop. Raising one of these raises resident memory on every node; see
// `fp_bin::mesh::DEFAULT_MAX_PEERS_PER_SET` for the measurements. -----

use std::num::NonZeroU32;

/// DKG / reshare dealing (bursty during a round only).
pub const DKG_QUOTA_PER_S: NonZeroU32 = NonZeroU32::new(1_024).unwrap();
/// OPRF `Evaluate` — the hot data plane.
pub const EVAL_QUOTA_PER_S: NonZeroU32 = NonZeroU32::new(10_000).unwrap();
/// Occasional `GetEpoch` directory fetch.
pub const DIRECTORY_QUOTA_PER_S: NonZeroU32 = NonZeroU32::new(128).unwrap();
/// Simplex vote channel.
pub const VOTE_QUOTA_PER_S: NonZeroU32 = NonZeroU32::new(128).unwrap();
/// Simplex certificate channel.
pub const CERT_QUOTA_PER_S: NonZeroU32 = NonZeroU32::new(128).unwrap();
/// Simplex resolver channel.
pub const RESOLVER_QUOTA_PER_S: NonZeroU32 = NonZeroU32::new(128).unwrap();
/// Marshal block backfill (catch-up only).
pub const BACKFILL_QUOTA_PER_S: NonZeroU32 = NonZeroU32::new(32).unwrap();
/// Buffered block broadcast (~1 per block).
pub const BROADCAST_QUOTA_PER_S: NonZeroU32 = NonZeroU32::new(16).unwrap();

/// The DKG/agreement round for `(epoch, generation)`: `(epoch << 32) | generation`.
///
/// Agreement rounds stay a flat `u64` on the wire, but a flat namespace collides once
/// multiple epochs run DKGs concurrently: boot historically used round `0`, reshares used
/// `round = generation`, and an epoch-`e+1` rollover DKG would need a round of its own —
/// `key_round(0, 0) == 0 == reshare generation 0`. Packing the epoch into the high 32 bits
/// keeps every `(epoch, generation)` pair collision-free with **no wire change**; it does
/// require a coordinated upgrade (old and new nodes disagree on round numbers).
///
/// Every caller that picks a DKG/agreement round — boot DKGs, reshares, rollover DKGs —
/// MUST derive it through this helper, or two rounds can bleed into each other on the
/// shared agreement log.
pub const fn key_round(epoch: u32, generation: u32) -> u64 {
    (epoch as u64) << 32 | generation as u64
}

/// The bit that marks the **attestation lane** of a DKG round in the agreement / transcript
/// namespace. One ceremony deals two independent polynomials per `(epoch, generation)` — the
/// OPRF key `k_e` and the attestation key `s_e` — and each lane pins its own qualified-log
/// set and persists its own transcripts, so the attestation lane's agreement round is
/// [`att_round`]`(key_round(epoch, generation))`. Epochs are week numbers, so bit 63 of the
/// packed id is never an epoch bit; [`round_epoch`] masks it back off.
pub const ATT_LANE_BIT: u64 = 1 << 63;

/// The attestation lane's agreement / transcript round for a base [`key_round`].
pub const fn att_round(round: u64) -> u64 {
    round | ATT_LANE_BIT
}

/// The epoch a round id (either lane) belongs to — the inverse of [`key_round`]'s packing
/// with the lane bit ignored.
pub const fn round_epoch(round: u64) -> u32 {
    ((round & !ATT_LANE_BIT) >> 32) as u32
}

/// The production OPRF suite: BLS12-381 MinSig, `N3f1`, BN254 Poseidon2 finalization.
pub type Suite = fp_core::PsoFpV1;

// NOTE (Phase 6): the `Scheme` alias (ed25519 Simplex certificate scheme) was deleted — it
// had zero consumers (fp-consensus/bin name `commonware_consensus::simplex::scheme::ed25519`
// directly) and its `commonware-consensus` dependency was the only thing dragging the
// commonware storage/runtime subtree into this crate's cone, defeating the leaf-crate
// purpose of hosting [`dedup`] here.

/// Cooperative tokio worker threads for the FS binaries (shared by `node-full` and
/// `node-light`). 4 (not the default 2): the always-on FS consensus engine's ~8 async loops
/// must not starve the latency-sensitive OPRF gather + gRPC handler sharing this pool. NOT
/// `available_parallelism` — that would oversubscribe against the process-wide rayon OPRF
/// pool and the tokio blocking pool (where the CPU-bound BLS verifies run).
pub const RUNTIME_WORKER_THREADS: usize = 4;

#[cfg(test)]
mod tests {
    use super::key_round;

    /// Distinct `(epoch, generation)` pairs map to distinct rounds — the collision-freedom
    /// the packed namespace exists for. The legacy flat rounds are the epoch-0 slice
    /// (`key_round(0, g) == g`), so the packing is backward-readable for epoch 0.
    #[test]
    fn key_round_is_collision_free() {
        let pairs = [
            (0u32, 0u32),
            (0, 1),
            (0, 2),
            (1, 0),
            (1, 1),
            (2907, 0),
            (2907, 1),
            (2908, 0),
            (i32::MAX as u32, u32::MAX),
        ];
        let rounds: Vec<u64> = pairs.iter().map(|&(e, g)| key_round(e, g)).collect();
        for (i, a) in rounds.iter().enumerate() {
            for (j, b) in rounds.iter().enumerate() {
                assert_eq!(
                    i == j,
                    a == b,
                    "key_round{:?} vs key_round{:?}",
                    pairs[i],
                    pairs[j]
                );
                assert_ne!(
                    *a,
                    super::att_round(*b),
                    "the attestation lane never collides with a base round"
                );
            }
        }
        for &(e, g) in &pairs {
            assert_eq!(super::round_epoch(key_round(e, g)), e);
            assert_eq!(
                super::round_epoch(super::att_round(key_round(e, g))),
                e,
                "the lane bit is not an epoch bit"
            );
        }
        // The epoch-0 slice matches the legacy flat rounds (boot round 0, reshare round = g).
        assert_eq!(key_round(0, 0), 0);
        assert_eq!(key_round(0, 7), 7);
        // Adjacent epochs never collide even at generation extremes.
        assert_ne!(key_round(1, 0), key_round(0, u32::MAX));
    }
}
