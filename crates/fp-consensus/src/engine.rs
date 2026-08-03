//! [`FsEngine`] — the assembled unified-FS validator: `Deferred`/`Marshaled` +
//! `marshal::Actor` + buffered broadcast + the Simplex `Engine`, as a struct with
//! [`FsEngine::new`] (assemble) + [`FsEngine::start`] (spawn), mirroring alto's
//! `chain/src/engine.rs`. The automaton wraps our
//! [`FsMailbox`](crate::fs_store::ingress::FsMailbox) in `Deferred`, so `verify()` is a fast
//! `true` and marshal parks-on-miss + backfills the parent/height ancestry instead of
//! verifying inline. Also home to the engine's tuning constants (mailbox depths, Simplex
//! timeouts, freezer/archive sizing) — grouped so the cross-constraints are visible in one
//! place.

use std::num::{NonZeroU16, NonZeroU64, NonZeroUsize};
use std::time::Duration;

use commonware_broadcast::buffered;
use commonware_consensus::marshal::core::{Actor as MarshalActor, Mailbox as MarshalMailbox};
use commonware_consensus::marshal::standard::{Deferred, Standard};
use commonware_consensus::marshal::{resolver, Config as MarshalConfig, Start};
use commonware_consensus::simplex::elector::RoundRobin;
use commonware_consensus::simplex::scheme::ed25519 as ed_scheme;
use commonware_consensus::simplex::types::{Activity as SimplexActivity, Context as SimplexContext, Finalization};
use commonware_consensus::simplex::{Config as SimplexConfig, Engine as SimplexEngine, Floor, ForwardingPolicy};
use commonware_consensus::types::{Epoch, FixedEpocher, Height, ViewDelta};
use commonware_consensus::{Reporter, Reporters};
// 2026.7 split the old `Scheme` trait in two: `Verifier` (the verification surface, which
// now owns `certificate_codec_config_unbounded`) and `Scheme: Verifier` (the signing
// surface). We only call the former here.
use commonware_actor::Feedback;
use commonware_cryptography::certificate::{ConstantProvider, Verifier as _};
use commonware_cryptography::ed25519::PublicKey;
use commonware_cryptography::sha256::Digest;
use commonware_cryptography::Digestible;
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
type FsVariant<S> = Standard<FsBlk<S>>;
/// The consensus `Activity` reported by Simplex (notarizations / finalizations).
type FsActivity = SimplexActivity<Sch, Digest>;
/// Our automaton/relay: the [`FsMailbox`] wrapped in `Deferred` (== alto's `Marshaled`),
/// which defers verification to marshal (fast `true` + park-on-miss backfill of the parent).
type Marshaled<S, E> = Deferred<E, Sch, FsMailbox<S>, FsBlk<S>, FixedEpocher>;
/// The consensus reporter fan-out (alto `engine.rs`): the marshal mailbox is the one real
/// sink; the second slot is a typed no-op placeholder kept for alignment + future sinks.
type FsReporter<S> = Reporters<FsActivity, MarshalMailbox<Sch, FsVariant<S>>, Option<NoopReporter>>;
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
/// The Simplex consensus engine specialized to our scheme / `Deferred` automaton+relay / reporter.
type FsConsensus<S, E, BL> =
    SimplexEngine<E, Sch, RoundRobin<commonware_cryptography::Sha256>, BL, Digest, Marshaled<S, E>, Marshaled<S, E>, FsReporter<S>, Sequential>;
/// The marshal block-backfill resolver tuple (request receiver + resolver mailbox).
type ResolverTuple = (resolver::handler::Receiver<Digest>, resolver::p2p::Mailbox<Digest, PublicKey>);

/// A no-op consensus [`Reporter`] occupying the second slot of the [`FsReporter`] fan-out.
/// We have exactly one real consumer (the marshal mailbox), but adopt alto's `Reporters`
/// tuple shape so a second sink (e.g. an indexer/pusher) can be added without rewiring.
#[derive(Clone)]
struct NoopReporter;

impl Reporter for NoopReporter {
    type Activity = FsActivity;
    fn report(&mut self, _activity: Self::Activity) -> Feedback {
        Feedback::Ok
    }
}

// ----- FsEngine tuning (production defaults; per-deployment overrides would lift these into
// an `FsEngineConfig`). Grouped here so the cross-constraints are visible in one place. -----

/// Actor mailbox depth for every engine component (buffer / resolver / marshal / Simplex).
const ENGINE_MAILBOX_SIZE: usize = 1024;
/// Simplex leader timeout. MUST stay **greater than**
/// [`IDLE_PACE_INTERVAL`](crate::fs_store::policy::IDLE_PACE_INTERVAL) (the residual
/// idle pace can never be allowed to eat a whole leader turn) and `≤` the certification
/// timeout (the alto pairing).
const LEADER_TIMEOUT: Duration = Duration::from_secs(2);
/// Simplex certification timeout (`≥ LEADER_TIMEOUT`).
const CERTIFICATION_TIMEOUT: Duration = Duration::from_secs(2);
/// Simplex per-view retry after a timed-out round.
const TIMEOUT_RETRY: Duration = Duration::from_secs(10);
/// Simplex resolver fetch timeout.
const FETCH_TIMEOUT: Duration = Duration::from_secs(1);
/// Simplex activity window (views) before a validator is considered inactive.
const ACTIVITY_TIMEOUT_VIEWS: u64 = 10;
/// Simplex skip window (views) for a persistently-silent leader.
const SKIP_TIMEOUT_VIEWS: u64 = 5;
/// Concurrent Simplex resolver fetches.
const FETCH_CONCURRENT: usize = 4;
/// Marshal backfill resolver pacing: initial delay / per-request timeout / retry interval.
const RESOLVER_INITIAL: Duration = Duration::from_millis(500);
const RESOLVER_TIMEOUT: Duration = Duration::from_secs(1);
const RESOLVER_FETCH_RETRY: Duration = Duration::from_secs(2);
/// Marshal repair batch bound.
const MAX_REPAIR: usize = 50;
/// Outstanding un-acked block dispatches marshal allows the application. `1` is what makes
/// the applier's serial one-block-at-a-time apply the natural bound (no separate applier
/// backpressure needed): marshal never dispatches block `H+1` before `H` is acked durable.
const MAX_PENDING_ACKS: usize = 1;

/// Value-blob target size for the two immutable archives (`-fbh-*`, `-fb-*`). The freezer opens a
/// fresh section — a *pair* of blobs, index + value — once a section reaches this, and neither
/// archive is prunable, so every section ever opened is a file that stays for the life of the data
/// directory. At the 1 KiB lifted from upstream's doctest a finalization certificate rotated on
/// nearly every block: ~10^5 inodes/node/day, which exhausted a 10 GiB ext4 volume's 655,360-inode
/// table at a quarter of its bytes. This is upstream's own `DEFAULT_VALUE_TARGET_SIZE`.
const FREEZER_VALUE_TARGET_SIZE: u64 = 10 * 1024 * 1024;

/// One always-on **unified FS** validator: the [`FsStore`] actor + the marshal subsystem +
/// the Simplex `Engine`, assembled by [`FsEngine::new`] and spawned by [`FsEngine::start`]
/// (mirroring alto `chain/src/engine.rs`). The automaton is our [`FsMailbox`] wrapped in
/// `Deferred` (== alto's `Marshaled`): `verify` returns fast and marshal parks-on-miss +
/// backfills the parent ancestry. Five p2p channels, as the dedup engine.
///
/// The engine must be started **before** any DKG ceremony
/// (`fp_p2p::Ceremony`), since the DKG agreement seam blocks on it.
pub struct FsEngine<S, E, NP, BL>
where
    S: fp_core::FpSuite,
    E: StoreContext + Spawner + Supervisor + CryptoRng,
    NP: Provider<PublicKey = PublicKey>,
    BL: Blocker<PublicKey = PublicKey>,
{
    fs_handle: FsMailbox<S>,
    store_actor: FsStore<S, E>,
    /// The ordered applier — the sole owner of the recovered state. Constructed in
    /// [`FsEngine::new`] and spawned explicitly by [`FsEngine::start`] as the fifth listed
    /// handle (no hidden components).
    applier: FsApplier<S, E>,
    buffer: buffered::Engine<E, PublicKey, FsBlk<S>, NP>,
    buffer_mailbox: buffered::Mailbox<PublicKey, FsBlk<S>>,
    marshal: FsMarshalActor<S, E>,
    marshaled: Marshaled<S, E>,
    consensus: FsConsensus<S, E, BL>,
    resolver_tuple: ResolverTuple,
}

impl<S, E, NP, BL> FsEngine<S, E, NP, BL>
where
    S: fp_core::FpSuite,
    E: StoreContext + Spawner + Supervisor + CryptoRng,
    NP: Provider<PublicKey = PublicKey>,
    BL: Blocker<PublicKey = PublicKey>,
{
    /// Assemble all components (buffer, marshal archives + actor, the `Deferred` automaton,
    /// and the Simplex engine) without spawning any of them. The marshal block-backfill
    /// resolver is built here from `backfill` (its `init` yields the receiver + mailbox tuple
    /// at construction), so only the four runtime channels remain for [`FsEngine::start`].
    ///
    /// It also **recovers** `state` — the one step that must sit between marshal's `init` and
    /// the application actor, because it needs marshal's durable cursor (step `(5b)`). The
    /// `Err` is that recovery's: a local store fault, including the deliberate halt when the
    /// dedup store finds acked data no checkpoint vouches for. Do not boot past it.
    #[allow(clippy::too_many_arguments)]
    pub async fn new<PS, PR>(
        context: E,
        me: PublicKey,
        scheme: Sch,
        state: UnrecoveredFsState<S, E>,
        // Whether to read the management half's durable snapshot back. Not a tuning knob — see
        // `UnrecoveredFsState::recover_with`: restoring the directory while the DKG share is
        // still non-durable leaves a node stuck rather than served, so the binaries pass `Skip`
        // until that lands, and the state tests pass `Restore` to keep the path honest.
        mgmt: MgmtRestore,
        peer_provider: NP,
        blocker: BL,
        blocks_per_epoch: NonZeroU64,
        partition_prefix: String,
        backfill: (PS, PR),
    ) -> Result<Self, ApplyError>
    where
        PS: P2pSender<PublicKey = PublicKey>,
        PR: P2pReceiver<PublicKey = PublicKey>,
    {
        let genesis_block = fs_genesis_block::<S>();
        let genesis_digest = genesis_block.digest();

        let page_cache = CacheRef::from_pooler(&context, NonZeroU16::new(1024).unwrap(), NonZeroUsize::new(10).unwrap());
        // Above the Append floor (page_size*2 = 2048): 1024 was under it, so the runtime bumped
        // it on every blob-open (the recurring "buffer capacity too low" WARN) and flushed pages
        // far more often — extra spawn_blocking write syscalls per block on the shared runtime.
        let write_buffer = NonZeroUsize::new(64 * 1024).unwrap();
        let replay_buffer = NonZeroUsize::new(64 * 1024).unwrap();
        let items_per_section = NonZeroU64::new(4096).unwrap();

        // (2) buffered block-gossip engine.
        let (buffer, buffer_mailbox) = buffered::Engine::<_, PublicKey, FsBlk<S>, _>::new(
            context.child("broadcast"),
            buffered::Config {
                public_key: me.clone(),
                mailbox_size: NonZeroUsize::new(ENGINE_MAILBOX_SIZE).unwrap(),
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
                mailbox_size: NonZeroUsize::new(ENGINE_MAILBOX_SIZE).unwrap(),
                initial: RESOLVER_INITIAL,
                timeout: RESOLVER_TIMEOUT,
                fetch_retry_timeout: RESOLVER_FETCH_RETRY,
                priority_requests: false,
                priority_responses: false,
            },
            backfill,
        );

        // (4) durable archives: finalizations-by-height + finalized-blocks.
        let finalizations: immutable::Archive<E, Digest, Finalization<Sch, Digest>> = immutable::Archive::init(
            context.child("finalizations"),
            immutable::Config {
                metadata_partition: format!("{partition_prefix}-fbh-meta"),
                freezer_table_partition: format!("{partition_prefix}-fbh-tbl"),
                freezer_table_initial_size: 64,
                freezer_table_resize_frequency: 10,
                freezer_table_resize_chunk_size: 10,
                freezer_key_partition: format!("{partition_prefix}-fbh-key"),
                freezer_key_page_cache: page_cache.clone(),
                freezer_value_partition: format!("{partition_prefix}-fbh-val"),
                freezer_value_target_size: FREEZER_VALUE_TARGET_SIZE,
                freezer_value_compression: None,
                ordinal_partition: format!("{partition_prefix}-fbh-ord"),
                items_per_section,
                codec_config: Sch::certificate_codec_config_unbounded(),
                replay_buffer,
                freezer_key_write_buffer: write_buffer,
                freezer_value_write_buffer: write_buffer,
                ordinal_write_buffer: write_buffer,
            },
        )
        .await
        .expect("init finalizations archive");

        let blocks: immutable::Archive<E, Digest, FsBlk<S>> = immutable::Archive::init(
            context.child("blocks"),
            immutable::Config {
                metadata_partition: format!("{partition_prefix}-fb-meta"),
                freezer_table_partition: format!("{partition_prefix}-fb-tbl"),
                freezer_table_initial_size: 64,
                freezer_table_resize_frequency: 10,
                freezer_table_resize_chunk_size: 10,
                freezer_key_partition: format!("{partition_prefix}-fb-key"),
                freezer_key_page_cache: page_cache.clone(),
                freezer_value_partition: format!("{partition_prefix}-fb-val"),
                freezer_value_target_size: FREEZER_VALUE_TARGET_SIZE,
                freezer_value_compression: None,
                ordinal_partition: format!("{partition_prefix}-fb-ord"),
                items_per_section,
                codec_config: (),
                replay_buffer,
                freezer_key_write_buffer: write_buffer,
                freezer_value_write_buffer: write_buffer,
                ordinal_write_buffer: write_buffer,
            },
        )
        .await
        .expect("init blocks archive");

        // (5) marshal actor. Its third return value is the DURABLE processed cursor — the last
        // height it acked before this boot, or `None` if it never acked one.
        let (marshal, marshal_mailbox, last_processed): (_, MarshalMailbox<Sch, FsVariant<S>>, Option<Height>) =
            MarshalActor::init(
                context.child("marshal"),
                finalizations,
                blocks,
                MarshalConfig {
                    provider: ConstantProvider::<Sch, Epoch>::new(scheme.clone()),
                    epocher: FixedEpocher::new(blocks_per_epoch),
                    start: Start::Genesis(genesis_block),
                    partition_prefix: partition_prefix.clone(),
                    mailbox_size: NonZeroUsize::new(ENGINE_MAILBOX_SIZE).unwrap(),
                    view_retention_timeout: ViewDelta::new(10),
                    prunable_items_per_section: NonZeroU64::new(4096).unwrap(),
                    page_cache: page_cache.clone(),
                    replay_buffer,
                    key_write_buffer: write_buffer,
                    value_write_buffer: write_buffer,
                    block_codec_config: (),
                    max_repair: NonZeroUsize::new(MAX_REPAIR).unwrap(),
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
        let resume_height = last_processed.map_or(0, |h| h.get().saturating_add(1));
        // Whether the management snapshot is read back is the CALLER's call (see the `mgmt`
        // parameter): it is always written, but restoring it while the DKG share is
        // non-durable makes a restarted node stuck rather than served.
        let state = state.recover_with(resume_height, mgmt).await?;
        // The applier owns `state` and runs on its own task — spawned explicitly by
        // [`FsEngine::start`] as the fifth listed handle — so heavy applies never block the
        // front actor's propose/submit path. The front actor takes the applier's typed
        // mailbox + the completion-report receiver.
        let (applier_mailbox, applier_rx) = ApplierMailbox::channel();
        // UNBOUNDED: carries one `ApplyDone` per applied block, and applies are serialized
        // one-at-a-time by marshal's ack protocol (`MAX_PENDING_ACKS` = 1), so occupancy never
        // exceeds the front actor's drain lag (~1).
        let (to_front, from_applier) = mpsc::unbounded_channel();
        let store_context = context.child("fs_store");
        let applier = FsApplier::new(store_context.child("fs_applier"), state, applier_rx, to_front);
        let (store_actor, fs_handle) = FsStore::new(store_context, applier_mailbox, from_applier, genesis_digest);

        // (6) Deferred (== alto `Marshaled`): provides Automaton/Relay from our Application,
        // defers verify to marshal (park-on-miss backfill), and forwards finalized
        // Update<FsBlk> to our Reporter (the FsMailbox).
        let marshaled = Deferred::new(
            context.child("marshaled"),
            fs_handle.clone(),
            marshal_mailbox.clone(),
            FixedEpocher::new(blocks_per_epoch),
        );

        // (7) the Simplex engine, with the consensus `Reporter` fan-out (marshal mailbox is
        // the one real sink; the second slot is a typed no-op placeholder for alignment).
        let reporter: FsReporter<S> = (marshal_mailbox.clone(), Option::<NoopReporter>::None).into();
        let consensus = SimplexEngine::new(
            context.child("simplex"),
            SimplexConfig {
                scheme,
                elector: RoundRobin::<commonware_cryptography::Sha256>::default(),
                blocker,
                automaton: marshaled.clone(),
                relay: marshaled.clone(),
                reporter,
                strategy: Sequential,
                partition: format!("{partition_prefix}-simplex"),
                mailbox_size: NonZeroUsize::new(ENGINE_MAILBOX_SIZE).unwrap(),
                epoch: Epoch::new(0),
                floor: Floor::Genesis(genesis_digest),
                replay_buffer: NonZeroUsize::new(1024 * 1024).unwrap(),
                write_buffer: NonZeroUsize::new(1024 * 1024).unwrap(),
                page_cache,
                leader_timeout: LEADER_TIMEOUT,
                certification_timeout: CERTIFICATION_TIMEOUT,
                timeout_retry: TIMEOUT_RETRY,
                activity_timeout: ViewDelta::new(ACTIVITY_TIMEOUT_VIEWS),
                skip_timeout: ViewDelta::new(SKIP_TIMEOUT_VIEWS),
                fetch_timeout: FETCH_TIMEOUT,
                fetch_concurrent: NonZeroUsize::new(FETCH_CONCURRENT).unwrap(),
                forwarding: ForwardingPolicy::Disabled,
            },
        );

        Ok(Self { fs_handle, store_actor, applier, buffer, buffer_mailbox, marshal, marshaled, consensus, resolver_tuple })
    }

    /// Spawn all components in the canonical alto order — **buffer → marshal → application
    /// (the [`FsStore`] actor) → consensus** — so enqueued events from consensus on restart
    /// can always be handled (the application is live before consensus produces activity),
    /// avoiding a startup deadlock (alto `engine.rs:428-444`) — then the ordered
    /// [`FsApplier`](crate::fs_store::applier::FsApplier) (the state owner; its mailbox
    /// buffers until it drains, so listing it last cannot stall the others). Returns the
    /// [`FsMailbox`] and the five spawned handles (keep alive; never abort).
    ///
    /// The four `(sender, receiver)` pairs are the FS-plane p2p channels the caller registered
    /// (node-full's channel-registration site), ids + quotas from `fp_types`:
    /// `vote` = `FS_VOTE_CHANNEL` (5, `VOTE_QUOTA_PER_S`), `certificate` =
    /// `FS_CERT_CHANNEL` (6, `CERT_QUOTA_PER_S`), `resolver_simplex` =
    /// `FS_RESOLVER_CHANNEL` (7, `RESOLVER_QUOTA_PER_S`), `broadcast` =
    /// `FS_BROADCAST_CHANNEL` (9, `BROADCAST_QUOTA_PER_S`). The fifth FS channel —
    /// `FS_BACKFILL_CHANNEL` (8, `BACKFILL_QUOTA_PER_S`) — was already consumed by
    /// [`FsEngine::new`] as `backfill` (the marshal block-backfill resolver).
    pub fn start(
        self,
        vote: (impl P2pSender<PublicKey = PublicKey>, impl P2pReceiver<PublicKey = PublicKey>),
        certificate: (impl P2pSender<PublicKey = PublicKey>, impl P2pReceiver<PublicKey = PublicKey>),
        resolver_simplex: (impl P2pSender<PublicKey = PublicKey>, impl P2pReceiver<PublicKey = PublicKey>),
        broadcast: (impl P2pSender<PublicKey = PublicKey>, impl P2pReceiver<PublicKey = PublicKey>),
    ) -> (FsMailbox<S>, Vec<Handle<()>>) {
        // `vec!` elements evaluate left-to-right, so this fixes the canonical alto order:
        // buffer → marshal (drives the `Deferred` automaton + finalized-block delivery to the
        // FsMailbox) → application (the FS state actor, live BEFORE consensus) → consensus —
        // then the ordered applier, spawned explicitly here (previously hidden inside the
        // front actor's run loop) as the fifth listed handle.
        let handles = vec![
            self.buffer.start(broadcast),
            self.marshal.start(self.marshaled, self.buffer_mailbox, self.resolver_tuple),
            self.store_actor.start(),
            self.consensus.start(vote, certificate, resolver_simplex),
            self.applier.start(),
        ];
        (self.fs_handle, handles)
    }
}
