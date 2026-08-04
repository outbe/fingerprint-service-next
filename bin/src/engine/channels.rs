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
    BACKLOG, DIRECTORY_CHANNEL, DKG_CHANNEL, DKG_RESHARE_CHANNEL, EVAL_CHANNEL,
    FS_BACKFILL_CHANNEL, FS_BROADCAST_CHANNEL, FS_CERT_CHANNEL, FS_RESOLVER_CHANNEL,
    FS_VOTE_CHANNEL,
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
    /// Gen-0 DKG + the recurring keyring channel (both request-driven).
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

/// The five dedup-plane channels (Simplex vote/cert/resolver + marshal backfill + block
/// broadcast) — registered on the node peer, consumed together by the unified FS engine.
pub struct DedupChannels {
    /// Simplex vote channel (5).
    pub vote: P2pChannel,
    /// Simplex certificate channel (6).
    pub cert: P2pChannel,
    /// Simplex resolver channel (7).
    pub resolver: P2pChannel,
    /// Marshal block-backfill channel (8).
    pub backfill: P2pChannel,
    /// Buffered-block broadcast channel (9).
    pub broadcast: P2pChannel,
}

/// Every channel a FULL node's one p2p peer owns (DKG 0 / Evaluate 1 / directory 2 /
/// FS plane 5–9 / reshare 10 — see `docs/channels.md`).
pub struct NodeChannels {
    /// Gen-0 boot DKG channel (0) — handed to the keyring driver's boot half
    /// (`BootParams`), which serves each serialized gen-0 round a fresh receiver.
    pub dkg: P2pChannel,
    /// Persistent keyring channel (10) — owned by the keyring driver for the process
    /// lifetime (rollover + reshare rounds).
    pub reshare: P2pChannel,
    /// OPRF Evaluate channel (1) — the merged actor's ONE channel (`"Q"`, `"S"` and `"C"`).
    pub eval: P2pChannel,
    /// GetEpoch directory channel (2).
    pub directory: P2pChannel,
    /// The dedup-plane channels (5–9) for the unified FS engine.
    pub dedup: DedupChannels,
}

impl NodeChannels {
    /// Register every channel a full node's identity can receive on — all of which are
    /// really consumed, including the three the always-on Simplex emits with
    /// `Recipients::All` (votes 5, certs 6, buffered blocks 9), which the FS engine drains.
    /// That is what makes one identity per host safe: an unregistered channel would make
    /// commonware reject the frame as `InvalidChannel` and tear down the whole connection,
    /// taking the `Evaluate` link down with it.
    pub fn register_all(net: &mut Net, quotas: &ChannelQuotas) -> Self {
        Self {
            dkg: net.register(DKG_CHANNEL, quotas.dkg, BACKLOG),
            reshare: net.register(DKG_RESHARE_CHANNEL, quotas.dkg, BACKLOG),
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

/// Register the five FS-plane channels (5–9) as no-op DRAIN sinks on a light node's peer.
///
/// A light node is a full member of the committee's ONE tracked mesh — that is the only way
/// it can dial or be dialed — so every full node's always-on FS plane reaches it: Simplex
/// emits votes (5) and certificates (6) and the marshal proposes blocks (9) with
/// `Recipients::All`, which the router fans out to every *connected* peer with no
/// primary/secondary filter, and the marshal's resolver (7) / backfill (8) address peers
/// drawn from the same `Provider` (the p2p oracle), which knows the light node too.
/// A receiving peer builds its rate-limiter map ONLY from the channels it registered, so an
/// unregistered channel is `Error::InvalidChannel` and tears down the WHOLE connection —
/// taking the Evaluate link with it, at the Simplex vote rate, forever. Registering the five
/// dedup-plane channels as no-op drain sinks lets a stray frame be discarded instead. The
/// quotas mirror the full node's so a burst is throttled identically rather than dropped.
/// (DKG 0 / reshare 10 / directory 2 are addressed with `Recipients::One`/`Some` to
/// committee members only, so they never reach a light node and need no drain.)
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
