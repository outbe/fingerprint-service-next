//! The p2p channel registry's usage side: quotas + registration.
//!
//! The ids, quota values and `MAX_MSG` live in `fp-types` (the single source of
//! truth — see `docs/channels.md` §1); this module is the ONE place they are turned into
//! registered channels: [`NodeChannels::register_all`].

use commonware_p2p::authenticated::lookup;
use commonware_runtime::Quota;

use fp_core::ed25519::{PrivateKey, PublicKey};
use fp_types::{
    DKG_CHANNEL, EVAL_CHANNEL, FS_BACKFILL_CHANNEL, FS_BROADCAST_CHANNEL, FS_CERT_CHANNEL,
    FS_RESOLVER_CHANNEL, FS_VOTE_CHANNEL,
};

/// The binaries' runtime context — every actor the engine spawns is a child of it.
pub type Ctx = commonware_runtime::tokio::Context;
/// One registered p2p channel: the `(sender, receiver)` pair `Network::register` returns.
pub type P2pChannel = (lookup::Sender<PublicKey, Ctx>, lookup::Receiver<PublicKey>);
/// The authenticated-lookup network the node runs its ONE peer on.
pub type Net = lookup::Network<Ctx, PrivateKey>;

/// Differentiated per-channel quotas — the shared `fp_types::*_QUOTA_PER_S` values, alto validator/main.rs style: the request-driven DKG
/// and the hot OPRF Evaluate path stay high; the always-on FS-consensus channels get lower
/// steady quotas so a flood on one channel can't starve the Simplex timers.
pub struct ChannelQuotas {
    /// THE DKG channel — every ceremony (gen-0 boot, rollover, reshare; request-driven).
    pub dkg: Quota,
    /// The hot OPRF Evaluate path (node + gateway sides).
    pub eval: Quota,
    /// Simplex votes (always-on FS consensus).
    pub vote: Quota,
    /// Simplex certificates.
    pub cert: Quota,
    /// Simplex resolver.
    pub resolver: Quota,
    /// Marshal block backfill.
    pub backfill: Quota,
    /// Buffered-block broadcast.
    pub broadcast: Quota,
}

impl ChannelQuotas {
    /// The production quota set (the `fp_types` constants, verbatim).
    pub fn new() -> Self {
        Self {
            dkg: Quota::per_second(fp_types::DKG_QUOTA_PER_S),
            eval: Quota::per_second(fp_types::EVAL_QUOTA_PER_S),
            vote: Quota::per_second(fp_types::VOTE_QUOTA_PER_S),
            cert: Quota::per_second(fp_types::CERT_QUOTA_PER_S),
            resolver: Quota::per_second(fp_types::RESOLVER_QUOTA_PER_S),
            backfill: Quota::per_second(fp_types::BACKFILL_QUOTA_PER_S),
            broadcast: Quota::per_second(fp_types::BROADCAST_QUOTA_PER_S),
        }
    }
}

impl Default for ChannelQuotas {
    fn default() -> Self {
        Self::new()
    }
}

/// The five FS-plane channels (Simplex vote/cert/resolver + marshal backfill + block
/// broadcast) — registered on the node peer, consumed together by the unified FS engine.
pub struct DedupChannels {
    /// Simplex vote channel (3).
    pub vote: P2pChannel,
    /// Simplex certificate channel (4).
    pub cert: P2pChannel,
    /// Simplex resolver channel (5).
    pub resolver: P2pChannel,
    /// Marshal block-backfill channel (6).
    pub backfill: P2pChannel,
    /// Buffered-block broadcast channel (7).
    pub broadcast: P2pChannel,
}

/// Every channel a FULL node's one p2p peer owns — the whole registry (DKG 0 /
/// Evaluate 1 / FS plane 3–7 — see `docs/channels.md`).
pub struct NodeChannels {
    /// THE DKG channel (0) — owned by the keyring driver for the process lifetime; carries
    /// EVERY ceremony (gen-0 boot, rollover, reshare) with per-round `key_round` frame
    /// tagging as the cross-round isolation (the Phase 6 0+10 merge).
    pub dkg: P2pChannel,
    /// OPRF Evaluate channel (1) — the merged actor's ONE channel (`"Q"`, `"S"` and `"C"`).
    pub eval: P2pChannel,
    /// The FS-plane channels (3–7) for the unified FS engine.
    pub dedup: DedupChannels,
}

impl NodeChannels {
    /// Register every channel a full node's identity can receive on — all of which are
    /// really consumed, including the three the always-on Simplex emits with
    /// `Recipients::All` (votes 3, certs 4, buffered blocks 7), which the FS engine drains.
    /// That is what makes one identity per host safe: an unregistered channel would make
    /// commonware reject the frame as `InvalidChannel` and tear down the whole connection,
    /// taking the `Evaluate` link down with it.
    pub fn register_all(net: &mut Net, quotas: &ChannelQuotas) -> Self {
        Self {
            dkg: net.register(DKG_CHANNEL, quotas.dkg),
            eval: net.register(EVAL_CHANNEL, quotas.eval),
            dedup: DedupChannels {
                vote: net.register(FS_VOTE_CHANNEL, quotas.vote),
                cert: net.register(FS_CERT_CHANNEL, quotas.cert),
                resolver: net.register(FS_RESOLVER_CHANNEL, quotas.resolver),
                backfill: net.register(FS_BACKFILL_CHANNEL, quotas.backfill),
                broadcast: net.register(FS_BROADCAST_CHANNEL, quotas.broadcast),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The no-new-channels gate: the registered set is exactly these ids. Id 2 (the
    /// retired p2p directory) stays unused so the remaining ids never move.
    #[test]
    fn registry_ids_are_frozen() {
        let registered = [
            DKG_CHANNEL,
            EVAL_CHANNEL,
            FS_VOTE_CHANNEL,
            FS_CERT_CHANNEL,
            FS_RESOLVER_CHANNEL,
            FS_BACKFILL_CHANNEL,
            FS_BROADCAST_CHANNEL,
        ];
        assert_eq!(registered, [0, 1, 3, 4, 5, 6, 7]);
    }
}
