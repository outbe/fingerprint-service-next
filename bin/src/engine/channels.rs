//! The p2p channel registry's usage side: quotas + registration, shared by both binaries.
//!
//! The ids, quota values, `MAX_MSG` and `BACKLOG` live in `fp-types` (the single source of
//! truth — see `docs/channels.md` §1); this module is the ONE place they are turned into
//! registered channels, so `node-full` and `node-light` can never diverge on them. The
//! full-node set is [`NodeChannels::register_all`]; the light-node set is
//! [`LightChannels::register`] plus the [`drain_fs_plane`] sinks.

use commonware_p2p::authenticated::lookup;
use commonware_p2p::Receiver as _;
use commonware_runtime::{Quota, Spawner, Supervisor};

use fp_core::ed25519::{PrivateKey, PublicKey};
use fp_types::{
    BACKLOG, DIRECTORY_CHANNEL, DKG_CHANNEL, EVAL_CHANNEL, FS_BACKFILL_CHANNEL,
    FS_BROADCAST_CHANNEL, FS_CERT_CHANNEL, FS_RESOLVER_CHANNEL, FS_VOTE_CHANNEL,
};

/// The binaries' runtime context — every actor the engine spawns is a child of it.
pub type Ctx = commonware_runtime::tokio::Context;
/// One registered p2p channel: the `(sender, receiver)` pair `Network::register` returns.
pub type P2pChannel = (lookup::Sender<PublicKey, Ctx>, lookup::Receiver<PublicKey>);
/// The authenticated-lookup network both binaries run their ONE peer on.
pub type Net = lookup::Network<Ctx, PrivateKey>;

/// Differentiated per-channel quotas — the shared `fp_types::*_QUOTA_PER_S` values (single
/// source of truth for both binaries), alto validator/main.rs style: the request-driven DKG
/// and the hot OPRF Evaluate path stay high; the always-on FS-consensus channels get lower
/// steady quotas so a flood on one channel can't starve the Simplex timers.
pub struct ChannelQuotas {
    /// THE DKG channel — every ceremony (gen-0 boot, rollover, reshare; request-driven).
    pub dkg: Quota,
    /// The hot OPRF Evaluate path (node + gateway sides).
    pub eval: Quota,
    /// GetEpoch directory serving.
    pub directory: Quota,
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
            directory: Quota::per_second(fp_types::DIRECTORY_QUOTA_PER_S),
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

/// Every channel a FULL node's one p2p peer owns — the whole 8-id registry (DKG 0 /
/// Evaluate 1 / directory 2 / FS plane 3–7 — see `docs/channels.md`).
pub struct NodeChannels {
    /// THE DKG channel (0) — owned by the keyring driver for the process lifetime; carries
    /// EVERY ceremony (gen-0 boot, rollover, reshare) with per-round `key_round` frame
    /// tagging as the cross-round isolation (the Phase 6 0+10 merge).
    pub dkg: P2pChannel,
    /// OPRF Evaluate channel (1) — the merged actor's ONE channel (`"Q"`, `"S"` and `"C"`).
    pub eval: P2pChannel,
    /// GetEpoch directory channel (2).
    pub directory: P2pChannel,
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
            dkg: net.register(DKG_CHANNEL, quotas.dkg, BACKLOG),
            eval: net.register(EVAL_CHANNEL, quotas.eval, BACKLOG),
            directory: net.register(DIRECTORY_CHANNEL, quotas.directory, BACKLOG),
            dedup: DedupChannels {
                vote: net.register(FS_VOTE_CHANNEL, quotas.vote, BACKLOG),
                cert: net.register(FS_CERT_CHANNEL, quotas.cert, BACKLOG),
                resolver: net.register(FS_RESOLVER_CHANNEL, quotas.resolver, BACKLOG),
                backfill: net.register(FS_BACKFILL_CHANNEL, quotas.backfill, BACKLOG),
                broadcast: net.register(FS_BROADCAST_CHANNEL, quotas.broadcast, BACKLOG),
            },
        }
    }
}

/// The two channels a LIGHT node actively uses: Evaluate (fan-out to the committee) and
/// directory (GetEpoch fetch). The FS-plane channels it must merely *survive* are handled
/// by [`drain_fs_plane`].
pub struct LightChannels {
    /// OPRF Evaluate channel (1).
    pub eval: P2pChannel,
    /// GetEpoch directory channel (2).
    pub directory: P2pChannel,
}

impl LightChannels {
    /// Register a light node's two active channels with the SAME ids + quotas a full node
    /// uses (compile-time shared via `fp-types` and [`ChannelQuotas`]).
    pub fn register(net: &mut Net, quotas: &ChannelQuotas) -> Self {
        Self {
            eval: net.register(EVAL_CHANNEL, quotas.eval, BACKLOG),
            directory: net.register(DIRECTORY_CHANNEL, quotas.directory, BACKLOG),
        }
    }
}

/// Register the five FS-plane channels (3–7) as no-op DRAIN sinks on a light node's peer.
///
/// A light node is a full member of the committee's ONE tracked mesh — that is the only way
/// it can dial or be dialed — so every full node's always-on FS plane reaches it: Simplex
/// emits votes (3) and certificates (4) and the marshal proposes blocks (7) with
/// `Recipients::All`, which the router fans out to every *connected* peer with no
/// primary/secondary filter, and the marshal's resolver (5) / backfill (6) address peers
/// drawn from the same `Provider` (the p2p oracle), which knows the light node too.
/// A receiving peer builds its rate-limiter map ONLY from the channels it registered, so an
/// unregistered channel is `Error::InvalidChannel` and tears down the WHOLE connection —
/// taking the Evaluate link with it, at the Simplex vote rate, forever. Registering the five
/// FS-plane channels as no-op drain sinks lets a stray frame be discarded instead. The
/// quotas mirror the full node's so a burst is throttled identically rather than dropped.
/// (DKG 0 / directory 2 are addressed with `Recipients::One`/`Some` to committee members
/// only, so they never reach a light node and need no drain.)
pub fn drain_fs_plane(ctx: &Ctx, net: &mut Net, quotas: &ChannelQuotas) {
    for (label, channel, quota) in [
        ("drain_vote", FS_VOTE_CHANNEL, quotas.vote),
        ("drain_cert", FS_CERT_CHANNEL, quotas.cert),
        ("drain_resolver", FS_RESOLVER_CHANNEL, quotas.resolver),
        ("drain_backfill", FS_BACKFILL_CHANNEL, quotas.backfill),
        ("drain_broadcast", FS_BROADCAST_CHANNEL, quotas.broadcast),
    ] {
        let (_drain_tx, mut drain_rx) = net.register(channel, quota, BACKLOG);
        ctx.child(label).spawn(move |_| async move {
            while drain_rx.recv().await.is_ok() {}
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The §10.1 **no-new-channels** artifact: the registered set is EXACTLY the literal
    /// ids `{0, 1, 2, 3, 4, 5, 6, 7}` — 8 contiguous ids, constantinople-style, one DKG
    /// channel (the Phase 6 0+10 merge; renumbered under the fresh-genesis freedom).
    ///
    /// The literals are deliberate: this test is the drift gate between the three copies of
    /// the registry — the `fp-types` constant block, this module's registration calls
    /// (`NodeChannels::register_all` registers each constant exactly once, enforced by the
    /// compiler + this set equality), and the `docs/channels.md` rows (keyed by these ids).
    /// Adding a p2p channel is a hard-rule violation: a new wire payload is a new frame
    /// kind on an existing channel. If this assertion is in your diff, the design is wrong.
    #[test]
    fn registry_is_exactly_ids_zero_through_seven() {
        let registered = [
            DKG_CHANNEL,
            EVAL_CHANNEL,
            DIRECTORY_CHANNEL,
            FS_VOTE_CHANNEL,
            FS_CERT_CHANNEL,
            FS_RESOLVER_CHANNEL,
            FS_BACKFILL_CHANNEL,
            FS_BROADCAST_CHANNEL,
        ];
        assert_eq!(registered, [0, 1, 2, 3, 4, 5, 6, 7], "the p2p channel registry is frozen at ids 0-7 (§10.1: no new channels; ids live only in fp-types)");
    }
}
