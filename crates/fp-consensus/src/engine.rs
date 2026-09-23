//! [`FsEngine`] — the assembled unified-FS validator: `Deferred`/`Marshaled` +
//! `marshal::Actor` + buffered broadcast + the Simplex `Engine`, as a struct with
//! [`FsEngine::new`] (assemble) + [`FsEngine::start`] (spawn), mirroring alto's
//! `chain/src/engine.rs`. The automaton wraps our
//! [`FsMailbox`](crate::fs_store::ingress::FsMailbox) in `Deferred`, so `verify()` is a fast
//! `true` and marshal parks-on-miss + backfills the parent/height ancestry instead of
//! verifying inline. Also home to the engine's assembly config: [`FsEngineConfig`] (the
//! per-deployment inputs) and [`FsEngineTuning`] (mailbox depths, Simplex timeouts,
//! freezer/archive sizing — defaults carry the production values) — grouped so the
//! cross-constraints are visible in one place.

use std::num::{NonZeroU16, NonZeroU64, NonZeroUsize};
use std::time::Duration;

use commonware_broadcast::buffered;
use commonware_consensus::marshal::core::{Actor as MarshalActor, Mailbox as MarshalMailbox};
use commonware_consensus::marshal::standard::{Deferred, Standard};
use commonware_consensus::marshal::{resolver, Config as MarshalConfig, Start};
use commonware_consensus::simplex::scheme::ed25519 as ed_scheme;
use commonware_consensus::simplex::types::{
    Activity as SimplexActivity, Context as SimplexContext, Finalization,
};
use commonware_consensus::types::{Epoch, FixedEpocher, ViewDelta};
use commonware_consensus::{Reporter, Reporters};
// 2026.7 split the old `Scheme` trait in two: `Verifier` (the verification surface, which
// now owns `certificate_codec_config_unbounded`) and `Scheme: Verifier` (the signing
// surface). We only call the former here.
use commonware_actor::Feedback;
use commonware_cryptography::certificate::{ConstantProvider, Verifier as _};
use commonware_cryptography::ed25519::PublicKey;
use commonware_cryptography::sha256::Digest;
use commonware_cryptography::Digestible;
use commonware_p2p::utils::mux::{Builder as _, Muxer};
use commonware_p2p::{Blocker, Provider, Receiver as P2pReceiver, Sender as P2pSender};
use commonware_parallel::Sequential;
use commonware_runtime::buffer::paged::CacheRef;
use commonware_runtime::{Handle, Spawner, Supervisor};
use commonware_storage::archive::immutable;
use commonware_utils::channel::mpsc;
use rand_core::CryptoRng;

use fp_state::dedup::{ApplyError, StoreContext};
use fp_state::fs::{MgmtRestore, UnrecoveredFsState};

use crate::block::FsBlock;
use crate::fs_store::applier::{ApplierMailbox, FsApplier};
use crate::fs_store::{FsMailbox, FsStore};
use crate::genesis::fs_genesis_block;
use crate::rotation::Rotor;

/// The Simplex/marshal certificate scheme (ed25519), same validator set as L2.
pub(crate) type Sch = ed_scheme::Scheme;
/// The consensus context carried inline in each block (so the `Deferred` automaton can
/// recover + match it on restart / Byzantine-withhold certification).
pub(crate) type FsContext = SimplexContext<Digest, PublicKey>;
/// The unified FS consensus block (commands inline; `Digest`/`Commitment` = sha256). The
/// block embeds its proposal [`FsContext`] — required by `Deferred`, which verifies the
/// embedded context against the consensus context before voting.
pub type FsBlk<S> = FsBlock<S, Digest, FsContext>;
/// The marshal `Variant` for the FS block (standard, non-erasure-coded).
pub(crate) type FsVariant<S> = Standard<FsBlk<S>>;
/// The consensus `Activity` reported by Simplex (notarizations / finalizations).
type FsActivity = SimplexActivity<Sch, Digest>;
/// Our automaton/relay: the [`FsMailbox`] wrapped in `Deferred` (== alto's `Marshaled`),
/// which defers verification to marshal (fast `true` + park-on-miss backfill of the parent).
pub(crate) type Marshaled<S, E> = Deferred<E, Sch, FsMailbox<S>, FsBlk<S>, FixedEpocher>;
/// The consensus reporter fan-out (alto `engine.rs`): the marshal mailbox is the one real
/// sink; the second slot is a typed no-op placeholder kept for alignment + future sinks.
pub(crate) type FsReporter<S> =
    Reporters<FsActivity, MarshalMailbox<Sch, FsVariant<S>>, Option<NoopReporter>>;
/// The marshal actor over the FS block/variant (aliased to keep the [`FsEngine`] field readable).
type FsMarshalActor<S, E> = MarshalActor<
    E,
    FsVariant<S>,
    ConstantProvider<Sch, Epoch>,
    immutable::Archive<E, Digest, Finalization<Sch, Digest>>,
    immutable::Archive<E, Digest, FsBlk<S>>,
    FixedEpocher,
    Sequential,
>;
/// The marshal block-backfill resolver tuple (request receiver + resolver mailbox).
type ResolverTuple = (
    resolver::handler::Receiver<Digest>,
    resolver::p2p::Mailbox<Digest, PublicKey>,
);

/// A no-op consensus [`Reporter`] occupying the second slot of the [`FsReporter`] fan-out.
/// We have exactly one real consumer (the marshal mailbox), but adopt alto's `Reporters`
/// tuple shape so a second sink (e.g. an indexer/pusher) can be added without rewiring.
#[derive(Clone)]
pub(crate) struct NoopReporter;

impl Reporter for NoopReporter {
    type Activity = FsActivity;
    fn report(&mut self, _activity: Self::Activity) -> Feedback {
        Feedback::Ok
    }
}

/// Outstanding un-acked block dispatches marshal allows the application. `1` is what makes
/// the applier's serial one-block-at-a-time apply the natural bound (no separate applier
/// backpressure needed): marshal never dispatches block `H+1` before `H` is acked durable.
///
/// Deliberately a `const`, not an [`FsEngineTuning`] knob: the whole `fs_store` ack protocol
/// (and its channel-bound rustdoc) is written against `1`.
const MAX_PENDING_ACKS: usize = 1;

/// Per-deployment assembly inputs to [`FsEngine::new`] — the values that differ per node /
/// per deployment. The long-lived *resources* (runtime context, signing scheme, the opened
/// state, peer provider, blocker, and the backfill p2p channel pair) stay explicit
/// parameters; this struct packs only data.
pub struct FsEngineConfig {
    /// This node's public identity (buffered broadcast + backfill resolver).
    pub me: PublicKey,
    /// The deployment calendar (`genesis_secs`, `day_secs`) — consensus-binding: it is
    /// folded into the genesis digest (the Simplex/marshal floor), so a node with a
    /// divergent calendar cannot join; it stamps the genesis block's timestamp and is the
    /// applier's block-timestamp → consensus-day mapping (`docs/consensus-time.md`).
    pub calendar: fp_canonical::Calendar,
    /// Whether to read the management half's durable snapshot back. Not a tuning knob — see
    /// `UnrecoveredFsState::recover_with`: restoring the directory while the DKG share is
    /// still non-durable leaves a node stuck rather than served, so the binaries pass `Skip`
    /// until that lands, and the state tests pass `Restore` to keep the path honest.
    pub mgmt: MgmtRestore,
    /// Blocks per Simplex epoch (the `FixedEpocher` period).
    pub blocks_per_epoch: NonZeroU64,
    /// Storage partition prefix — namespaces every durable artifact of this engine
    /// (archives, marshal, Simplex journal).
    pub partition_prefix: String,
    /// Engine tuning; [`FsEngineTuning::default`] carries the production values.
    pub tuning: FsEngineTuning,
}

impl FsEngineConfig {
    /// Pack the per-deployment inputs with the default (production) [`FsEngineTuning`].
    pub fn new(
        me: PublicKey,
        calendar: fp_canonical::Calendar,
        mgmt: MgmtRestore,
        blocks_per_epoch: NonZeroU64,
        partition_prefix: String,
    ) -> Self {
        Self {
            me,
            calendar,
            mgmt,
            blocks_per_epoch,
            partition_prefix,
            tuning: FsEngineTuning::default(),
        }
    }
}

/// [`FsEngine`] tuning (mailbox depths, Simplex timeouts, resolver pacing, freezer/archive
/// sizing). [`Default`] carries the production values; grouped as one struct so the
/// cross-constraints stay visible in one place.
#[derive(Clone, Debug)]
pub struct FsEngineTuning {
    /// Actor mailbox depth for every engine component (buffer / resolver / marshal / Simplex).
    pub mailbox_size: NonZeroUsize,
    /// Simplex leader timeout. MUST stay **greater than**
    /// [`IDLE_PACE_INTERVAL`](crate::fs_store::policy::IDLE_PACE_INTERVAL) (the residual
    /// idle pace can never be allowed to eat a whole leader turn) and `≤` the certification
    /// timeout (the alto pairing).
    pub leader_timeout: Duration,
    /// Simplex certification timeout. Must be STRICTLY greater than `leader_timeout` —
    /// commonware 2026.9's `Config::assert` panics on equality, where it previously allowed
    /// it.
    pub certification_timeout: Duration,
    /// Simplex per-view retry after a timed-out round.
    pub timeout_retry: Duration,
    /// Simplex resolver fetch timeout.
    pub fetch_timeout: Duration,
    /// Simplex activity window (views) before a validator is considered inactive.
    pub activity_timeout_views: u64,
    /// Simplex skip window (views) for a persistently-silent leader.
    pub skip_timeout_views: u64,
    /// Concurrent Simplex resolver fetches.
    pub fetch_concurrent: NonZeroUsize,
    /// Marshal backfill resolver pacing: initial delay before the first request.
    pub resolver_initial: Duration,
    /// Marshal backfill resolver pacing: per-request timeout.
    pub resolver_timeout: Duration,
    /// Marshal backfill resolver pacing: retry interval after a failed fetch.
    pub resolver_fetch_retry: Duration,
    /// Marshal repair batch bound.
    pub max_repair: NonZeroUsize,
    /// Value-blob target size for the two immutable archives (`-fbh-*`, `-fb-*`). The freezer
    /// opens a fresh section — a *pair* of blobs, index + value — once a section reaches this,
    /// and neither archive is prunable, so every section ever opened is a file that stays for
    /// the life of the data directory. At the 1 KiB lifted from upstream's doctest a
    /// finalization certificate rotated on nearly every block: ~10^5 inodes/node/day, which
    /// exhausted a 10 GiB ext4 volume's 655,360-inode table at a quarter of its bytes. The
    /// default is upstream's own `DEFAULT_VALUE_TARGET_SIZE` (10 MiB).
    pub freezer_value_target_size: u64,
    /// Write-buffer size for the archive/marshal journals. The default (64 KiB) sits above
    /// the Append floor (`page_size * 2` = 2048): 1024 was under it, so the runtime bumped it
    /// on every blob-open (the recurring "buffer capacity too low" WARN) and flushed pages far
    /// more often — extra `spawn_blocking` write syscalls per block on the shared runtime.
    pub write_buffer: NonZeroUsize,
    /// Replay-buffer size for the archive/marshal journals.
    pub replay_buffer: NonZeroUsize,
    /// Items per archive section (immutable archives + marshal's prunable ones).
    pub items_per_section: NonZeroU64,
    /// Replay-buffer size for each per-epoch Simplex voter journal.
    pub simplex_replay_buffer: NonZeroUsize,
    /// Write-buffer size for each per-epoch Simplex voter journal.
    pub simplex_write_buffer: NonZeroUsize,
}

impl Default for FsEngineTuning {
    /// The production values (byte-for-byte the constants this struct replaced).
    fn default() -> Self {
        Self {
            mailbox_size: NonZeroUsize::new(1024).unwrap(),
            leader_timeout: Duration::from_secs(2),
            // Strictly greater than the leader timeout: 2026.9 asserts the inequality.
            certification_timeout: Duration::from_secs(3),
            timeout_retry: Duration::from_secs(10),
            fetch_timeout: Duration::from_secs(1),
            activity_timeout_views: 10,
            skip_timeout_views: 5,
            fetch_concurrent: NonZeroUsize::new(4).unwrap(),
            resolver_initial: Duration::from_millis(500),
            resolver_timeout: Duration::from_secs(1),
            resolver_fetch_retry: Duration::from_secs(2),
            max_repair: NonZeroUsize::new(50).unwrap(),
            freezer_value_target_size: 10 * 1024 * 1024,
            write_buffer: NonZeroUsize::new(64 * 1024).unwrap(),
            replay_buffer: NonZeroUsize::new(64 * 1024).unwrap(),
            items_per_section: NonZeroU64::new(4096).unwrap(),
            simplex_replay_buffer: NonZeroUsize::new(1024 * 1024).unwrap(),
            simplex_write_buffer: NonZeroUsize::new(1024 * 1024).unwrap(),
        }
    }
}

/// Build one immutable-archive [`immutable::Config`]. The two archives differ ONLY in their
/// partition infix (`fbh` = finalizations-by-height, `fb` = finalized blocks) and their value
/// codec config; every other knob is shared engine tuning.
fn archive_config<C>(
    partition_prefix: &str,
    infix: &str,
    codec_config: C,
    page_cache: &CacheRef,
    tuning: &FsEngineTuning,
) -> immutable::Config<C> {
    immutable::Config {
        metadata_partition: format!("{partition_prefix}-{infix}-meta"),
        freezer_table_partition: format!("{partition_prefix}-{infix}-tbl"),
        freezer_table_initial_size: 64,
        freezer_table_resize_frequency: 10,
        freezer_table_resize_chunk_size: 10,
        freezer_key_partition: format!("{partition_prefix}-{infix}-key"),
        freezer_key_page_cache: page_cache.clone(),
        freezer_value_partition: format!("{partition_prefix}-{infix}-val"),
        freezer_value_target_size: tuning.freezer_value_target_size,
        freezer_value_compression: None,
        ordinal_partition: format!("{partition_prefix}-{infix}-ord"),
        items_per_section: tuning.items_per_section,
        codec_config,
        replay_buffer: tuning.replay_buffer,
        freezer_key_write_buffer: tuning.write_buffer,
        freezer_value_write_buffer: tuning.write_buffer,
        ordinal_write_buffer: tuning.write_buffer,
    }
}

/// One always-on **unified FS** validator: the [`FsStore`] actor + the marshal subsystem +
/// the Simplex `Engine`, assembled by [`FsEngine::new`] and spawned by [`FsEngine::start`]
/// (mirroring alto `chain/src/engine.rs`). The automaton is our [`FsMailbox`] wrapped in
/// `Deferred` (== alto's `Marshaled`): `verify` returns fast and marshal parks-on-miss +
/// backfills the parent ancestry. Five p2p channels, as the dedup engine.
///
/// The engine must be started **before** any DKG ceremony (the keyring's
/// [`DkgRound`](crate::keyring::DkgRound) executor), since the DKG agreement seam blocks
/// on it.
pub struct FsEngine<S, E, NP, BL>
where
    S: fp_core::FpSuite,
    E: StoreContext + Spawner + Supervisor + CryptoRng,
    NP: Provider<PublicKey = PublicKey>,
    BL: Blocker<PublicKey = PublicKey> + Sync,
{
    fs_handle: FsMailbox<S>,
    store_actor: FsStore<S, E>,
    /// The ordered applier — the sole owner of the recovered state. Constructed in
    /// [`FsEngine::new`] and spawned explicitly by [`FsEngine::start`] as the last listed
    /// handle (no hidden components).
    applier: FsApplier<S, E>,
    buffer: buffered::Engine<E, PublicKey, FsBlk<S>, NP>,
    buffer_mailbox: buffered::Mailbox<PublicKey, FsBlk<S>>,
    marshal: FsMarshalActor<S, E>,
    marshaled: Marshaled<S, E>,
    /// The per-epoch Simplex lifecycle (unified-plane §5 step 7): spawns one consensus
    /// instance per `FixedEpocher` epoch and rotates it at each finalized boundary.
    rotor: Rotor<S, E, BL>,
    /// Context the three channel [`Muxer`]s (vote / cert / resolver) are built under at
    /// [`FsEngine::start`] — held here because `new` consumes the assembly context but
    /// the muxers can only exist once the runtime channel pairs arrive.
    mux_context: E,
    /// Mailbox depth for the channel muxers (mirrors [`FsEngineTuning::mailbox_size`]).
    mux_mailbox_size: usize,
    resolver_tuple: ResolverTuple,
}

impl<S, E, NP, BL> FsEngine<S, E, NP, BL>
where
    S: fp_core::FpSuite,
    E: StoreContext + Spawner + Supervisor + CryptoRng,
    NP: Provider<PublicKey = PublicKey>,
    BL: Blocker<PublicKey = PublicKey> + Sync,
{
    /// Assemble all components (buffer, marshal archives + actor, the `Deferred` automaton,
    /// and the Simplex engine) without spawning any of them. The marshal block-backfill
    /// resolver is built here from `backfill` (its `init` yields the receiver + mailbox tuple
    /// at construction), so only the four runtime channels remain for [`FsEngine::start`].
    /// The per-deployment data (identity, epoch period, partitions, tuning) rides in
    /// [`FsEngineConfig`]; the long-lived resources stay explicit parameters.
    ///
    /// It also **recovers** `state` — the one step that must sit between marshal's `init` and
    /// the application actor, because it needs marshal's durable cursor (step `(5b)`). The
    /// `Err` is that recovery's: a local store fault, including the deliberate halt when the
    /// dedup store finds acked data no checkpoint vouches for. Do not boot past it.
    pub async fn new<PS, PR>(
        context: E,
        scheme: Sch,
        state: UnrecoveredFsState<S, E>,
        peer_provider: NP,
        blocker: BL,
        config: FsEngineConfig,
        backfill: (PS, PR),
    ) -> Result<Self, ApplyError>
    where
        PS: P2pSender<PublicKey = PublicKey>,
        PR: P2pReceiver<PublicKey = PublicKey>,
    {
        let FsEngineConfig {
            me,
            calendar,
            mgmt,
            blocks_per_epoch,
            partition_prefix,
            tuning,
        } = config;
        let genesis_block = fs_genesis_block::<S>(&calendar);
        let genesis_digest = genesis_block.digest();

        let page_cache = CacheRef::from_pooler(
            &context,
            NonZeroU16::new(1024).unwrap(),
            NonZeroUsize::new(10).unwrap(),
        );

        // (2) buffered block-gossip engine.
        let (buffer, buffer_mailbox) = buffered::Engine::<_, PublicKey, FsBlk<S>, _>::new(
            context.child("broadcast"),
            buffered::Config {
                public_key: me.clone(),
                mailbox_size: tuning.mailbox_size,
                deque_size: 10,
                priority: false,
                codec_config: (),
                peer_provider: peer_provider.clone(),
            },
        );

        // (3) marshal block-backfill resolver (built here — `init` consumes the backfill
        // channel and returns the (request receiver, resolver mailbox) tuple).
        let resolver_tuple: ResolverTuple = resolver::p2p::init(
            context.child("resolver"),
            resolver::p2p::Config {
                public_key: me.clone(),
                peer_provider: peer_provider.clone(),
                blocker: blocker.clone(),
                mailbox_size: tuning.mailbox_size,
                timeout: tuning.resolver_timeout,
                fetch_retry_timeout: tuning.resolver_fetch_retry,
                priority_requests: false,
                priority_responses: false,
            },
            backfill,
        );

        // (4) durable archives: finalizations-by-height + finalized-blocks — the same
        // [`archive_config`] tuning, differing only in partition infix + value codec.
        let finalizations: immutable::Archive<E, Digest, Finalization<Sch, Digest>> =
            immutable::Archive::init(
                context.child("finalizations"),
                archive_config(
                    &partition_prefix,
                    "fbh",
                    Sch::certificate_codec_config_unbounded(),
                    &page_cache,
                    &tuning,
                ),
            )
            .await
            .expect("init finalizations archive");

        let blocks: immutable::Archive<E, Digest, FsBlk<S>> = immutable::Archive::init(
            context.child("blocks"),
            archive_config(&partition_prefix, "fb", (), &page_cache, &tuning),
        )
        .await
        .expect("init blocks archive");

        // (5) marshal actor. Its third return value is the DURABLE processed cursor — the last
        // height it acked before this boot, or `None` if it never acked one.
        // 2026.9 returns a `Floor` (durable height + round bounds); only the height is used.
        let (marshal, marshal_mailbox, floor): (_, MarshalMailbox<Sch, FsVariant<S>>, _) =
            MarshalActor::init(
                context.child("marshal"),
                finalizations,
                blocks,
                MarshalConfig {
                    provider: ConstantProvider::<Sch, Epoch>::new(scheme.clone()),
                    epocher: FixedEpocher::new(blocks_per_epoch),
                    start: Start::Genesis(genesis_block),
                    partition_prefix: partition_prefix.clone(),
                    mailbox_size: tuning.mailbox_size,
                    view_retention: ViewDelta::new(10),
                    prunable_items_per_section: tuning.items_per_section,
                    page_cache: page_cache.clone(),
                    replay_buffer: tuning.replay_buffer,
                    key_write_buffer: tuning.write_buffer,
                    value_write_buffer: tuning.write_buffer,
                    block_codec_config: (),
                    max_repair: tuning.max_repair,
                    max_pending_acks: NonZeroUsize::new(MAX_PENDING_ACKS).unwrap(),
                    strategy: Sequential,
                },
            )
            .await;

        // (5b) The application store, recovered against marshal's cursor. Marshal resumes at
        // `cursor + 1` and NEVER re-delivers an acked block, so that height is exactly what the
        // dedup store needs to tell "un-acked bytes from a crash before the first checkpoint"
        // (discard — the replay recreates them) from "acked bytes whose checkpoint metadata was
        // lost" (halt — nothing will ever deliver them again). Hence the ordering: the store is
        // opened by the caller, recovered HERE (after marshal, before the applier exists), and
        // only then handed to the actor that applies blocks to it.
        let resume_height = floor.height().map_or(0, |h| h.get().saturating_add(1));
        // Whether the management snapshot is read back is the CALLER's call (see
        // `FsEngineConfig::mgmt`): it is always written, but restoring it while the DKG share is
        // non-durable makes a restarted node stuck rather than served.
        let state = state.recover_with(resume_height, mgmt).await?;
        // The applier owns `state` and runs on its own task — spawned explicitly by
        // [`FsEngine::start`] as the last listed handle — so heavy applies never block the
        // front actor's propose/submit path. The front actor takes the applier's typed
        // mailbox + the completion-report receiver.
        let (applier_mailbox, applier_rx) = ApplierMailbox::channel();
        // UNBOUNDED: carries one `ApplyDone` per applied block, and applies are serialized
        // one-at-a-time by marshal's ack protocol (`MAX_PENDING_ACKS` = 1), so occupancy never
        // exceeds the front actor's drain lag (~1).
        let (to_front, from_applier) = mpsc::unbounded_channel();
        let store_context = context.child("fs_store");
        let applier = FsApplier::new(
            store_context.child("fs_applier"),
            state,
            calendar,
            applier_rx,
            to_front,
        );
        let (store_actor, fs_handle) = FsStore::new(
            store_context,
            applier_mailbox,
            from_applier,
            genesis_digest,
            calendar.genesis_secs,
        );

        // (6) Deferred (== alto `Marshaled`): provides Automaton/Relay from our Application,
        // defers verify to marshal (park-on-miss backfill), and forwards finalized
        // Update<FsBlk> to our Reporter (the FsMailbox).
        let marshaled = Deferred::new(
            context.child("marshaled"),
            fs_handle.clone(),
            marshal_mailbox.clone(),
            FixedEpocher::new(blocks_per_epoch),
        );

        // (7) the per-epoch Simplex lifecycle: instead of ONE engine pinned to epoch 0,
        // the rotor derives the epoch + certified root from marshal's finalized tip and
        // runs one Simplex instance per `FixedEpocher` epoch, rotating at each finalized
        // boundary (unified-plane §5 step 7 — see `crate::rotation`). It packs every
        // epoch-independent ingredient here; the per-epoch subchannels come from the
        // muxers `start` builds over the vote/cert/resolver runtime channels.
        let mux_mailbox_size = tuning.mailbox_size.get();
        let rotor = Rotor::new(
            context.child("rotor"),
            scheme,
            blocker,
            marshaled.clone(),
            marshal_mailbox.clone(),
            FixedEpocher::new(blocks_per_epoch),
            tuning,
            page_cache,
            partition_prefix,
            genesis_digest,
        );

        Ok(Self {
            fs_handle,
            store_actor,
            applier,
            buffer,
            buffer_mailbox,
            marshal,
            marshaled,
            rotor,
            mux_context: context.child("fs_mux"),
            mux_mailbox_size,
            resolver_tuple,
        })
    }

    /// Spawn all components in the canonical alto order — **buffer → marshal → application
    /// (the [`FsStore`] actor) → consensus** — so enqueued events from consensus on restart
    /// can always be handled (the application is live before consensus produces activity),
    /// avoiding a startup deadlock (alto `engine.rs:428-444`) — then the ordered
    /// [`FsApplier`](crate::fs_store::applier::FsApplier) (the state owner; its mailbox
    /// buffers until it drains, so listing it last cannot stall the others). "Consensus"
    /// here is the channel muxers plus the rotor, which spawns (and rotates) the
    /// actual per-epoch Simplex instances — see `crate::rotation`. Returns the
    /// [`FsMailbox`] and the eight spawned handles (keep alive; never abort).
    ///
    /// The four `(sender, receiver)` pairs are the FS-plane p2p channels the caller registered
    /// (node-full's channel-registration site), ids + quotas from `fp_types`:
    /// `vote` = `FS_VOTE_CHANNEL` (3, `VOTE_QUOTA_PER_S`), `certificate` =
    /// `FS_CERT_CHANNEL` (4, `CERT_QUOTA_PER_S`), `resolver_simplex` =
    /// `FS_RESOLVER_CHANNEL` (5, `RESOLVER_QUOTA_PER_S`), `broadcast` =
    /// `FS_BROADCAST_CHANNEL` (7, `BROADCAST_QUOTA_PER_S`). The fifth FS channel —
    /// `FS_BACKFILL_CHANNEL` (6, `BACKFILL_QUOTA_PER_S`) — was already consumed by
    /// [`FsEngine::new`] as `backfill` (the marshal block-backfill resolver).
    ///
    /// The vote / cert / resolver channels are wrapped in per-epoch subchannel
    /// [`Muxer`]s here (frames gain a varint subchannel prefix on the wire — see
    /// `docs/channels.md` §1); the broadcast channel stays unmuxed (the buffered
    /// block-gossip engine is epoch-agnostic).
    pub fn start(
        self,
        vote: (
            impl P2pSender<PublicKey = PublicKey>,
            impl P2pReceiver<PublicKey = PublicKey>,
        ),
        certificate: (
            impl P2pSender<PublicKey = PublicKey>,
            impl P2pReceiver<PublicKey = PublicKey>,
        ),
        resolver_simplex: (
            impl P2pSender<PublicKey = PublicKey>,
            impl P2pReceiver<PublicKey = PublicKey>,
        ),
        broadcast: (
            impl P2pSender<PublicKey = PublicKey>,
            impl P2pReceiver<PublicKey = PublicKey>,
        ),
    ) -> (FsMailbox<S>, Vec<Handle<()>>) {
        // Per-epoch subchannel muxers over the three Simplex channels. The vote muxer
        // carries the backup channel: unrouted subchannel traffic (an epoch we are not
        // running) is the rotor's catch-up wake-up. Each muxer's demux loop runs as its
        // own task so its stop signal is the runtime's, not any single epoch's.
        let (vote_mux, vote_handle, backup) = {
            let (muxer, handle, backup) = Muxer::builder(
                self.mux_context.child("vote_mux"),
                vote.0,
                vote.1,
                self.mux_mailbox_size,
            )
            .with_backup()
            .build();
            let run = self
                .mux_context
                .child("vote_mux_task")
                .spawn(move |_| async move {
                    if let Err(e) = muxer.run().await {
                        tracing::warn!(err = ?e, "fs vote muxer stopped");
                    }
                });
            (handle, run, backup)
        };
        let (cert_mux, cert_handle) = {
            let (muxer, handle) = Muxer::new(
                self.mux_context.child("cert_mux"),
                certificate.0,
                certificate.1,
                self.mux_mailbox_size,
            );
            let run = self
                .mux_context
                .child("cert_mux_task")
                .spawn(move |_| async move {
                    if let Err(e) = muxer.run().await {
                        tracing::warn!(err = ?e, "fs cert muxer stopped");
                    }
                });
            (handle, run)
        };
        let (resolver_mux, resolver_handle) = {
            let (muxer, handle) = Muxer::new(
                self.mux_context.child("resolver_mux"),
                resolver_simplex.0,
                resolver_simplex.1,
                self.mux_mailbox_size,
            );
            let run = self
                .mux_context
                .child("resolver_mux_task")
                .spawn(move |_| async move {
                    if let Err(e) = muxer.run().await {
                        tracing::warn!(err = ?e, "fs resolver muxer stopped");
                    }
                });
            (handle, run)
        };

        // `vec!` elements evaluate left-to-right, so this fixes the canonical alto order:
        // buffer → marshal (drives the `Deferred` automaton + finalized-block delivery to
        // the FsMailbox) → application (the FS state actor, live BEFORE consensus) → the
        // three channel muxers → the rotor (which spawns the per-epoch Simplex instances)
        // — then the ordered applier as the last listed handle.
        let handles = vec![
            self.buffer.start(broadcast),
            self.marshal
                .start(self.marshaled, self.buffer_mailbox, self.resolver_tuple),
            self.store_actor.start(),
            vote_handle,
            cert_handle,
            resolver_handle,
            self.rotor.start((vote_mux, backup), cert_mux, resolver_mux),
            self.applier.start(),
        ];
        (self.fs_handle, handles)
    }
}
