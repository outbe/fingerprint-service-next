//! # fp-types — shared FS constants + type aliases
//!
//! The single source of truth for what the FS binaries (`node-full`, `node-light`)
//! previously duplicated with "must match" comments: the p2p **namespaces**, the multiplexed
//! **channel ids**, and the shared **scheme / suite** type aliases. Centralizing them here
//! mirrors alto's `types/` crate (`NAMESPACE` + channel/epoch consts + `Scheme` aliases) and
//! makes the "must match" invariant a compile-time fact instead of a hand-kept comment.
//!
//! Only the truly-shared *constants* + *aliases* live here; the consensus block
//! (`FsBlock`) stays in `fp-consensus`.

/// The authenticated-p2p handshake namespace for the whole FS mesh (DKG, Evaluate,
/// directory, and the unified FS consensus data plane). Every peer — full or light — must
/// use the identical value to authenticate into the mesh.
pub const P2P_NAMESPACE: &[u8] = b"pso-fp-fs-p2p-v1";

/// The Simplex/marshal certificate namespace for the always-on unified FS consensus plane.
/// Only full nodes (which run consensus) use this.
///
/// NOT frozen: the bytes rename to an FS-plane namespace in Phase 2 of the refactoring
/// plan (fresh genesis each deployment — no compatibility constraint on the value).
pub const DEDUP_NAMESPACE: &[u8] = b"pso-fp-fs-dedup-v1";

// ----- Multiplexed p2p channel ids (shared across the binaries; MUST match) -----

/// Distributed DKG (Feldman–Desmedt over p2p) — the one-shot generation-0 birth.
pub const DKG_CHANNEL: u64 = 0;
/// OPRF `Evaluate` (gateway → nodes; the hot data-plane path).
pub const EVAL_CHANNEL: u64 = 1;
/// Proactive-reshare DKG (Feldman–Desmedt, `previous`-carrying) — a **dedicated, persistent**
/// channel so the recurring reshare driver can own it for the process lifetime and hand each
/// round a fresh receiver (the boot DKG's `DKG_CHANNEL` receiver is consumed once). Every full
/// node must agree on this id, exactly as `DKG_CHANNEL`.
pub const DKG_RESHARE_CHANNEL: u64 = 10;
/// `GetEpoch` directory service — a light node fetches the finalized
/// `(PK_e, committee incl. ed25519 keys, window, sharing)` record here.
pub const DIRECTORY_CHANNEL: u64 = 2;
/// Unified FS Simplex vote channel.
pub const DEDUP_VOTE_CHANNEL: u64 = 5;
/// Unified FS Simplex certificate channel.
pub const DEDUP_CERT_CHANNEL: u64 = 6;
/// Unified FS Simplex resolver channel.
pub const DEDUP_RESOLVER_CHANNEL: u64 = 7;
/// Unified FS marshal block-backfill channel.
pub const DEDUP_BACKFILL_CHANNEL: u64 = 8;
/// Unified FS buffered block-broadcast channel.
pub const DEDUP_BROADCAST_CHANNEL: u64 = 9;

/// Maximum authenticated-p2p frame size (1 MiB).
pub const MAX_MSG: u32 = 1 << 20;
/// Per-channel inbound mailbox capacity — a DROP threshold, not backpressure (verified
/// against commonware-p2p 2026.7, `authenticated/lookup`): each registered channel gets a
/// bounded mailbox of this size; the peer actor enqueues inbound frames non-blocking and
/// the channel's overflow policy rejects at capacity (`Inbound::handle` returns `false`),
/// so a frame arriving at a full mailbox is silently discarded — deliberate upstream, as
/// blocking would stall the same read loop that services keep-alive pings. The per-channel
/// quota (below) is the actual backpressure: exceeding it sleeps that peer's read loop.
pub const BACKLOG: usize = 256;

// ----- Per-channel inbound quotas, messages/second (shared across the binaries; MUST match).
// Differentiated per channel (alto validator/main.rs style): the request-driven DKG and the hot
// OPRF Evaluate path stay high; the always-on FS-consensus channels get lower steady quotas so a
// flood on one channel can't starve the Simplex timers. `NonZeroU32` so binaries can feed
// `Quota::per_second` directly. -----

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

/// The production OPRF suite: BLS12-381 MinSig, `N3f1`, BN254 Poseidon2 finalization.
pub type Suite = fp_core::PsoFpV1;

/// The Simplex/marshal certificate scheme (ed25519) — the FS validator set's signing scheme.
pub type Scheme = commonware_consensus::simplex::scheme::ed25519::Scheme;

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
        let pairs =
            [(0u32, 0u32), (0, 1), (0, 2), (1, 0), (1, 1), (2907, 0), (2907, 1), (2908, 0), (u32::MAX, u32::MAX)];
        let rounds: Vec<u64> = pairs.iter().map(|&(e, g)| key_round(e, g)).collect();
        for (i, a) in rounds.iter().enumerate() {
            for (j, b) in rounds.iter().enumerate() {
                assert_eq!(i == j, a == b, "key_round{:?} vs key_round{:?}", pairs[i], pairs[j]);
            }
        }
        // The epoch-0 slice matches the legacy flat rounds (boot round 0, reshare round = g).
        assert_eq!(key_round(0, 0), 0);
        assert_eq!(key_round(0, 7), 7);
        // Adjacent epochs never collide even at generation extremes.
        assert_ne!(key_round(1, 0), key_round(0, u32::MAX));
    }
}
