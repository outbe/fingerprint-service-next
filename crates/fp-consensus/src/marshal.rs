//! Live **unified FS-plane** consensus (step 2 of the plane unification,
//! `docs/unified-plane-architecture.md`): the commonware `Application` extension + the
//! `marshal` subsystem over the union command set, carrying [`FsCommand`](fp_state::fs::FsCommand)
//! / [`FsState`](fp_state::fs::FsState) / [`FsBlock`](crate::block::FsBlock).
//!
//! - [`FsStore`] is the **front actor**: it owns the pending mempool + the sync claim/seal
//!   waiters and routes every state touch to the `FsApplier` task — the sole owner of the
//!   unified [`FsState`] (the mgmt directory + the dedup freezer store). No `Arc<Mutex>`.
//! - [`FsHandle`] is the cloneable mailbox: the Simplex [`Application`] + the marshal
//!   [`Reporter`], plus submit/claim/seal/agree/query for the gRPC backend and the DKG
//!   agreement seam.
//! - [`FsEngine`] assembles `Deferred`/`Marshaled` + `marshal::Actor` + buffered broadcast +
//!   the Simplex `Engine` as a struct with [`FsEngine::new`] (assemble) + [`FsEngine::start`]
//!   (spawn), mirroring alto's `chain/src/engine.rs`. The automaton wraps our [`FsHandle`] in
//!   `Deferred`, so `verify()` is a fast `true` and marshal parks-on-miss + backfills the
//!   parent/height ancestry instead of verifying inline.
//!
//! `FsCommand` is not `Eq`/`Hash`/`PartialEq` (its `Sharing`/`QualifiedLogs` payloads
//! aren't), so — unlike the dedup store — the mempool and the sync-reply waiters are keyed
//! by a **command-id** = `sha256(encode(cmd))` rather than by the command value.
//!
//! ## Finalized-block fan-out
//!
//! Everything downstream of finalization rides one chain: Simplex reports activity into the
//! `Reporters` fan-out (the marshal mailbox is the one real sink; wired in [`FsEngine::new`])
//! → marshal delivers each finalized block as `Update::Block` → [`FsHandle`]'s `Reporter`
//! impl forwards it as `StoreMessage::Apply` → the [`FsStore`] front actor prunes the block's
//! commands from the mempool and hands the block to the `ApplierMailbox` → the `FsApplier`
//! applies it through [`FsState`], acks marshal once durable, and reports `ApplyDone` back →
//! the front resolves the sync claim/seal waiters and pings the applied-height subscribers.
//! Four external subscriber classes ride those pings: the DKG-agreement poller
//! ([`FsConsensusAgreement`](crate::agreement::FsConsensusAgreement)`::agree`), the keyring
//! driver ([`run_keyring_driver`](crate::keyring::run_keyring_driver)), and node-full's
//! directory-refresh feed + keyring lifecycle bridge (`bin/src/bin/node-full.rs`).

use std::collections::{BTreeMap, HashMap};
use std::num::{NonZeroU16, NonZeroU64, NonZeroUsize};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use commonware_actor::Feedback;
use commonware_broadcast::buffered;
use commonware_codec::{Encode, EncodeSize};
use commonware_consensus::marshal::core::{Actor as MarshalActor, Mailbox as MarshalMailbox};
use commonware_consensus::marshal::standard::{Deferred, Standard};
use commonware_consensus::marshal::{ancestry::Ancestry, resolver, Config as MarshalConfig, Start, Update};
use commonware_consensus::simplex::elector::RoundRobin;
use commonware_consensus::simplex::scheme::ed25519 as ed_scheme;
use commonware_consensus::simplex::types::{Activity as SimplexActivity, Context as SimplexContext, Finalization};
use commonware_consensus::simplex::{Config as SimplexConfig, Engine as SimplexEngine, Floor, ForwardingPolicy};
use commonware_consensus::types::{Epoch, FixedEpocher, Height, Round, View, ViewDelta};
use commonware_consensus::{Application, Heightable as _, Reporter, Reporters};
// 2026.7 split the old `Scheme` trait in two: `Verifier` (the verification surface, which
// now owns `certificate_codec_config_unbounded`) and `Scheme: Verifier` (the signing
// surface). We only call the former here.
use commonware_cryptography::certificate::{ConstantProvider, Verifier as _};
use commonware_cryptography::ed25519::{PrivateKey, PublicKey};
use commonware_cryptography::sha256::Digest;
use commonware_cryptography::{Digestible, Hasher, Sha256, Signer as _};
use commonware_macros::select_loop;
use commonware_p2p::{Blocker, Provider, Receiver as P2pReceiver, Sender as P2pSender};
use commonware_parallel::Sequential;
use commonware_runtime::buffer::paged::CacheRef;
use commonware_runtime::{spawn_cell, ContextCell, Handle, Spawner, Supervisor};
use commonware_storage::archive::immutable;
use commonware_utils::acknowledgement::Exact;
use commonware_utils::channel::fallible::{AsyncFallibleExt, FallibleExt, OneshotExt};
use commonware_utils::channel::{mpsc, oneshot};
use commonware_utils::Acknowledgement;
use futures::StreamExt as _;
// `Rng` is what commonware's `Application<E>` bounds its context on; `CryptoRng` (=
// `Rng + TryCryptoRng<Error = Infallible>`) is what the marshal/Simplex stack bounds on and
// what both `commonware_runtime::{deterministic, tokio}::Context` satisfy. Taken from
// `rand_core` — in rand 0.10 `rand::Rng` is just a re-export of it, but 0.8's `rand::Rng`
// was the *extension* trait (now `RngExt`), so name the source to keep the meaning pinned.
use rand_core::{CryptoRng, Rng};

use fp_core::{EpochStatus, FpSuite};
use fp_state::dedup::{
    ApplyError, ApplyResult, ClaimEntry, ClaimOutcome, DedupValue, LoaderContext, SealHandle, SealRecord,
    StoreContext,
};
use fp_state::fs::{FsApplyError, FsCommand, FsOutcome, FsRejection, FsState, MgmtRestore, UnrecoveredFsState};
use fp_state::management::{EpochDirectory, QualifiedLogs};

use crate::block::FsBlock;

/// The Simplex/marshal certificate scheme (ed25519), same validator set as L2.
type Sch = ed_scheme::Scheme;
/// The consensus context carried inline in each block (so the `Deferred` automaton can
/// recover + match it on restart / Byzantine-withhold certification).
type FsContext = SimplexContext<Digest, PublicKey>;
/// The unified FS consensus block (commands inline; `Digest`/`Commitment` = sha256). The
/// block embeds its proposal [`FsContext`] — required by `Deferred`, which verifies the
/// embedded context against the consensus context before voting.
pub type FsBlk<S> = FsBlock<S, Digest, FsContext>;
/// The marshal `Variant` for the FS block (standard, non-erasure-coded).
type FsVariant<S> = Standard<FsBlk<S>>;
/// The consensus `Activity` reported by Simplex (notarizations / finalizations).
type FsActivity = SimplexActivity<Sch, Digest>;
/// Our automaton/relay: the [`FsHandle`] wrapped in `Deferred` (== alto's `Marshaled`), which
/// defers verification to marshal (fast `true` + park-on-miss backfill of the parent).
type Marshaled<S, E> = Deferred<E, Sch, FsHandle<S>, FsBlk<S>, FixedEpocher>;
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
    SimplexEngine<E, Sch, RoundRobin<Sha256>, BL, Digest, Marshaled<S, E>, Marshaled<S, E>, FsReporter<S>, Sequential>;
/// Sync-claim reply waiters keyed by command-id.
type ClaimWaiters = HashMap<Digest, Vec<oneshot::Sender<Result<Vec<ClaimOutcome>, FsSubmitError>>>>;
/// Sync-seal reply waiters keyed by command-id.
type SealWaiters = HashMap<Digest, Vec<oneshot::Sender<Result<SealHandle, FsSubmitError>>>>;

/// Why a sync claim/seal yielded no outcome — **typed** to the caller (the gRPC seam maps
/// each variant to its own status code; stringification happens only at that transport
/// boundary, never here).
#[derive(Debug, Clone, thiserror::Error)]
pub enum FsSubmitError {
    /// A deterministic rejection by the replicated state — identical on every node (a
    /// value, not a fault): seal conflict, claim into an expired epoch, ….
    #[error(transparent)]
    Rejected(#[from] FsRejection),
    /// The node is overloaded: the pending mempool is at capacity. Retryable — shed load
    /// upstream (`ResourceExhausted` at the gRPC seam, NFR-6) instead of queueing unboundedly.
    #[error("fs mempool at capacity (retry later)")]
    Busy,
    /// The FS consensus actor closed (shutdown, or halted on a storage fault). Terminal for
    /// this process.
    #[error("fs consensus closed")]
    Closed,
}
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

/// Drain every sync waiter registered under `id` in `map`, sending each a clone of `result`
/// (the one waiter-fan-out shape, shared by the claim/seal maps and the Ok/Err arms).
fn drain_waiters<T: Clone>(
    map: &mut HashMap<Digest, Vec<oneshot::Sender<Result<T, FsSubmitError>>>>,
    id: &Digest,
    result: &Result<T, FsSubmitError>,
) {
    if let Some(waiters) = map.remove(id) {
        for w in waiters {
            w.send_lossy(result.clone());
        }
    }
}

/// A pending/finalized command's identity: `sha256(encode(cmd))`. Keys the mempool and the
/// sync-reply waiters, since `FsCommand` is not `Hash`/`Eq`.
fn command_id<S: FpSuite>(cmd: &FsCommand<S>) -> Digest {
    let mut h = Sha256::new();
    h.update(&cmd.encode());
    h.finalize()
}

/// Target **minimum interval between committed blocks** for the idle always-on plane, enforced
/// as a *residual* pace measured from the last finalized-block commit (post-commit state) — see
/// the actor's `Build` handler + [`FsHandle::propose`]. An empty heartbeat block is paced to at
/// most one per interval, but only by the time REMAINING since the last commit: a slow or loaded
/// leader (already ≥ this interval past its last commit — exactly the thermally-throttled case
/// that caused the old fixed-700ms-in-`propose` view-change storm) paces **zero** and is never
/// delayed, so the pace can no longer be spent against the followers' `leader_timeout` (2s).
/// Command-carrying blocks always pace zero. Canonical commonware nodes (alto) have no idle
/// throttle; we keep this residual only to avoid busy-spinning empty blocks at network speed.
const IDLE_PACE_INTERVAL: Duration = Duration::from_millis(700);

/// Cap on the pending mempool — the backpressure point for client-facing claim/seal
/// submissions (each command is typically a whole `ClaimBatch` page). A block drains up to
/// ~15 batch-sized commands (`MAX_BLOCK_BYTES`), so 4096 pending ≈ minutes of backlog at
/// steady finalization; beyond that the node is genuinely overloaded and sheds
/// ([`FsSubmitError::Busy`]) rather than queueing unboundedly. Internal `Submit`s (mgmt
/// lifecycle, evictions) bypass the cap — they are low-rate and must not be dropped.
const MAX_PENDING_COMMANDS: usize = 4096;

/// Applied-height ping buffer per subscriber: deep enough that a briefly-busy subscriber
/// (the DKG-agreement poller, the keyring lifecycle bridge) never misses a ping under a
/// finalization burst; a subscriber that falls a full buffer behind is dropped (send-lossy).
const SUBSCRIBER_BUFFER: usize = 256;

// ----- FsEngine tuning (production defaults; per-deployment overrides would lift these into
// an `FsEngineConfig`). Grouped here so the cross-constraints are visible in one place. -----

/// Actor mailbox depth for every engine component (buffer / resolver / marshal / Simplex).
const ENGINE_MAILBOX_SIZE: usize = 1024;
/// Simplex leader timeout. MUST stay **greater than** [`IDLE_PACE_INTERVAL`] (the residual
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

/// Reserve for the block header (embedded context + parent/digest + height) and the commands
/// `Vec` length prefix — everything a block encodes on top of the command bytes (actual ≈ 200 B;
/// rounded up generously). Subtracted from [`MAX_BLOCK_BYTES`] when budgeting commands.
const BLOCK_HEADER_OVERHEAD: usize = 4 * 1024;

/// Maximum encoded size of a proposed block, kept safely below the authenticated-p2p frame
/// limit ([`fp_types::MAX_MSG`], 1 MiB) — the marshal/broadcast codec wraps the block with a
/// little framing on the wire, so a margin is reserved. A leader drains its pending mempool
/// only until the running block size would cross this, leaving the remainder for the next block.
/// Without the cap, a burst of concurrent claims aggregates into one > `MAX_MSG` block that the
/// p2p layer rejects mid-broadcast (crashing the peer) — the throughput-load failure mode.
const MAX_BLOCK_BYTES: usize = fp_types::MAX_MSG as usize - 64 * 1024;

/// The FS actor's protocol — every request that needs an answer carries a `oneshot` reply.
enum StoreMessage<S: FpSuite> {
    /// Build a block from pending commands extending `parent`, embedding the leader's
    /// consensus `context` (Deferred requires the block to carry it). The reply carries the
    /// idle residual pace (post-commit min-inter-block delay; `ZERO` for a command-carrying or
    /// already-overdue block) the leader applies OUTSIDE the mempool actor, off the hot path.
    Build {
        parent: Option<(Digest, u64)>,
        context: FsContext,
        response: oneshot::Sender<Option<(FsBlk<S>, Duration)>>,
    },
    /// Apply a finalized block's commands, then acknowledge marshal.
    Apply { block: FsBlk<S>, ack: Exact },
    /// Submit a command for a future block (fire-and-forget; mgmt `AgreeQualifiedLogs` /
    /// `Finalize` / `DestructionAck` and dedup `Evict` ride this).
    Submit { command: FsCommand<S> },
    /// Synchronously claim a page: submit, then reply once finalized + applied.
    Claim { command: FsCommand<S>, response: oneshot::Sender<Result<Vec<ClaimOutcome>, FsSubmitError>> },
    /// Synchronously seal a batch: submit, then reply with the sealed handle once finalized.
    Seal { command: FsCommand<S>, response: oneshot::Sender<Result<SealHandle, FsSubmitError>> },
    /// The canonical qualified-dealer-log set agreed for a DKG round (the `DkgAgreement`
    /// seam polls this).
    DkgQualified { round: u64, response: oneshot::Sender<Option<QualifiedLogs<S>>> },
    /// The finalized epoch's day-derived status, if the epoch is in the directory (the
    /// keyring lifecycle bridge polls this to promote Pending → Live → Expired).
    EpochStatus { epoch: u32, day: u64, response: oneshot::Sender<Option<EpochStatus>> },
    /// The day-derived status of EVERY finalized epoch — the whole-map verdict the
    /// multi-epoch lifecycle bridge feeds to the share ring each height ping (D4: an epoch
    /// missing from the map is treated as Pending downstream, never Expired).
    EpochStatuses { day: u64, response: oneshot::Sender<BTreeMap<u32, EpochStatus>> },
    /// Whether ≥ quorum distinct nodes have acked erasure of `epoch`'s key (S4 complete) —
    /// the read surface for the DestructionAck loop.
    IsDestroyed { epoch: u32, response: oneshot::Sender<bool> },
    /// A snapshot clone of the current canonical [`EpochDirectory`] — what `directory_serve`
    /// answers `GetEpoch` from (so a storage-less light node can bootstrap its gateway).
    Directory { response: oneshot::Sender<EpochDirectory<S>> },
    /// Subscribe to applied-height pings.
    Subscribe { response: oneshot::Sender<mpsc::Receiver<u64>> },
    /// Query the committed state root.
    CommittedRoot { response: oneshot::Sender<[u8; 32]> },
    /// Query whether `(fs_epoch, F)` is claimed.
    IsClaimed { fs_epoch: u32, f: [u8; 32], response: oneshot::Sender<Option<DedupValue>> },
    /// Query the finalized seal record for a batch cursor, if sealed (`GetSealedBatch`).
    SealOf { ctx: LoaderContext, response: oneshot::Sender<Option<SealRecord>> },
}

/// A cloneable handle to the FS actor: the Simplex `Application`, the marshal `Reporter`,
/// and the submit/agree/query surface.
///
/// ## Channel contract
///
/// The mailbox channel itself is UNBOUNDED (constructed in [`FsStore::new`]); each message
/// class carries its own bound. Client-facing `Claim`/`Seal` shed at the mempool cap
/// `MAX_PENDING_COMMANDS` (4096) — the actor replies [`FsSubmitError::Busy`] instead of
/// queueing. `Apply` is capped at ONE in flight by marshal's ack protocol
/// (`MAX_PENDING_ACKS` = 1: block `H+1` is never dispatched before `H` is acked durable).
/// Queries and internal `Submit`s are uncapped — low-rate by construction, and every query
/// caller awaits its own oneshot reply, so query occupancy is bounded by caller concurrency.
pub struct FsHandle<S: FpSuite> {
    sender: mpsc::UnboundedSender<StoreMessage<S>>,
}

// Manual `Clone` so the suite marker `S` need not be `Clone`.
impl<S: FpSuite> Clone for FsHandle<S> {
    fn clone(&self) -> Self {
        Self { sender: self.sender.clone() }
    }
}

impl<S: FpSuite> FsHandle<S> {
    /// Submit a command for a future proposed block (fire-and-forget). Mgmt commands
    /// (`AgreeQualifiedLogs`, `Finalize`, `DestructionAck`) and dedup `Evict` ride this.
    pub fn submit(&self, command: FsCommand<S>) {
        self.sender.send_lossy(StoreMessage::Submit { command });
    }

    /// Synchronously claim a page of fingerprints under one cursor: submit and **await
    /// finalization**, returning the per-entry first / duplicate outcomes. Errors are
    /// typed ([`FsSubmitError`]): deterministic rejection / mempool-full / actor closed.
    pub async fn claim(&self, fs_epoch: u32, claims: Vec<ClaimEntry>) -> Result<Vec<ClaimOutcome>, FsSubmitError> {
        let command = FsCommand::ClaimBatch { fs_epoch, claims };
        let (response, rx) = oneshot::channel();
        self.sender.send_lossy(StoreMessage::Claim { command, response });
        rx.await.unwrap_or(Err(FsSubmitError::Closed))
    }

    /// Synchronously seal a batch: submit and await the finalized sealed handle. Errors are
    /// typed ([`FsSubmitError`]).
    pub async fn seal(
        &self,
        ctx: LoaderContext,
        cfold: [u8; 32],
        total_c: [u8; 32],
        count: u64,
    ) -> Result<SealHandle, FsSubmitError> {
        let command = FsCommand::Seal { ctx, cfold, total_c, count };
        let (response, rx) = oneshot::channel();
        self.sender.send_lossy(StoreMessage::Seal { command, response });
        rx.await.unwrap_or(Err(FsSubmitError::Closed))
    }

    /// The canonical qualified-dealer-log set finalized for a DKG `round`, if any. This is
    /// what the consensus-backed `DkgAgreement` seam polls after submitting its proposal.
    pub async fn dkg_qualified(&self, round: u64) -> Option<QualifiedLogs<S>> {
        let (response, rx) = oneshot::channel();
        self.sender.send_lossy(StoreMessage::DkgQualified { round, response });
        rx.await.ok().flatten()
    }

    /// The day-derived [`EpochStatus`] for a finalized epoch, or `None` if the epoch has not
    /// been finalized into the directory yet. The keyring lifecycle bridge polls this to
    /// promote a locally-held share Pending → Live → Expired from consensus state.
    pub async fn epoch_status(&self, epoch: u32, day: u64) -> Option<EpochStatus> {
        let (response, rx) = oneshot::channel();
        self.sender.send_lossy(StoreMessage::EpochStatus { epoch, day, response });
        rx.await.ok().flatten()
    }

    /// The day-derived [`EpochStatus`] of **every** finalized epoch — the whole-map verdict
    /// the multi-epoch lifecycle bridge sends per height ping (a single-epoch ping would
    /// wrongly demote every OTHER held epoch, D4). `None` only if the FS actor has closed —
    /// distinct from an empty directory, so the bridge can skip a ping instead of sending
    /// an all-Pending verdict.
    pub async fn epoch_statuses(&self, day: u64) -> Option<BTreeMap<u32, EpochStatus>> {
        let (response, rx) = oneshot::channel();
        self.sender.send_lossy(StoreMessage::EpochStatuses { day, response });
        rx.await.ok()
    }

    /// Whether ≥ quorum distinct nodes have confirmed erasure of `epoch`'s key — the S4
    /// "provably destroyed" verdict accumulated from `DestructionAck`s. `false` also when
    /// the FS actor has closed.
    pub async fn is_destroyed(&self, epoch: u32) -> bool {
        let (response, rx) = oneshot::channel();
        self.sender.send_lossy(StoreMessage::IsDestroyed { epoch, response });
        rx.await.unwrap_or(false)
    }

    /// A snapshot clone of the current canonical [`EpochDirectory`] — the finalized
    /// `(epoch → PK_e, committee incl. ed25519 p2p keys, window, sharing)` map. Feeds
    /// `fp_p2p::directory_serve` so a storage-less light node can fetch the epoch directory
    /// and gateway to the committee. `None` only if the FS actor has already closed.
    pub async fn directory(&self) -> Option<EpochDirectory<S>> {
        let (response, rx) = oneshot::channel();
        self.sender.send_lossy(StoreMessage::Directory { response });
        rx.await.ok()
    }

    /// Subscribe to applied-height pings (one per applied finalized height).
    pub async fn subscribe(&self) -> Option<mpsc::Receiver<u64>> {
        let (response, rx) = oneshot::channel();
        self.sender.send_lossy(StoreMessage::Subscribe { response });
        rx.await.ok()
    }

    /// The committed state root.
    pub async fn committed_root(&self) -> [u8; 32] {
        let (response, rx) = oneshot::channel();
        self.sender.send_lossy(StoreMessage::CommittedRoot { response });
        rx.await.unwrap_or([0u8; 32])
    }

    /// Whether `(fs_epoch, F)` is claimed, and under which cursor.
    pub async fn is_claimed(&self, fs_epoch: u32, f: [u8; 32]) -> Option<DedupValue> {
        let (response, rx) = oneshot::channel();
        self.sender.send_lossy(StoreMessage::IsClaimed { fs_epoch, f, response });
        rx.await.ok().flatten()
    }

    /// The finalized [`SealRecord`] for a batch cursor, if it has been sealed — the read
    /// backing `GetSealedBatch`, so a lost seal response is recoverable from finalized
    /// state (`FR-3`). `None` if the ctx is unsealed (or the FS actor has closed).
    ///
    /// Like [`Self::is_claimed`], this routes through the state-owning applier's FIFO, so a
    /// read is drained in order with block applies (it can never observe a partially-applied
    /// block). NOTE: `GetSealedBatch` is the first *client-driven* read on that queue, and a
    /// miss scans the live seal buckets — so the external edge needs the same rate-limiting /
    /// authentication that gates the whole client surface (arrives with the identity milestone)
    /// before it can be trusted against a hostile caller; until then it shares the front door's
    /// existing (unauthenticated) exposure with claim/seal.
    pub async fn seal_of(&self, ctx: LoaderContext) -> Option<SealRecord> {
        let (response, rx) = oneshot::channel();
        self.sender.send_lossy(StoreMessage::SealOf { ctx, response });
        rx.await.ok().flatten()
    }
}

impl<S: FpSuite, E> Application<E> for FsHandle<S>
where
    E: Rng + Spawner + commonware_runtime::Metrics + commonware_runtime::Clock,
{
    type SigningScheme = Sch;
    type Context = FsContext;
    type Block = FsBlk<S>;

    async fn propose(&mut self, context: (E, Self::Context), mut ancestry: impl Ancestry<FsBlk<S>>) -> Option<FsBlk<S>> {
        // `Deferred` supplies the parent via the ancestry stream (park-on-miss backfill), so
        // pull it asynchronously instead of `peek`-ing an inline ancestry.
        let parent = ancestry.next().await?;
        let parent_ref = (parent.digest(), parent.height().get());
        let (response, rx) = oneshot::channel();
        // Embed the leader's consensus context in the block — Deferred matches `block.context()`
        // against the consensus context on recovery / certify.
        self.sender.send_lossy(StoreMessage::Build { parent: Some(parent_ref), context: context.1, response });
        let (block, pace) = rx.await.ok().flatten()?;
        // Idle pacing (relocated off the propose critical path): the actor computes the residual
        // min-inter-block delay from the LAST COMMIT (post-commit state), so `pace` is ZERO
        // whenever the leader is slow/loaded — it can no longer be spent against `leader_timeout`
        // (the old fixed-700ms-in-propose storm). A fast idle leader waits the small residual to
        // avoid busy-spinning empty blocks; a command-carrying block always paces zero.
        if !pace.is_zero() {
            context.0.sleep(pace).await;
        }
        Some(block)
    }

    async fn verify(&mut self, _context: (E, Self::Context), _ancestry: impl Ancestry<FsBlk<S>>) -> bool {
        // Deferred handles ancestry (parent digest + height contiguity) and defers this to
        // marshal; validity of the payload is decided deterministically at apply time, so a
        // structurally-decoded block is valid to vote for.
        true
    }
}

impl<S: FpSuite> Reporter for FsHandle<S> {
    type Activity = Update<FsBlk<S>, Exact>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        if let Update::Block(block, ack) = activity {
            // 2026.7 changed `Update::Block` to carry an `Arc<B>` so marshal can fan one block
            // out to several reporters without cloning it. We are the sole reporter and the
            // applier needs an owned block, so take it out of the `Arc` when the refcount is 1
            // (the normal case — no copy, same as the pre-2026.7 owned block) and fall back to
            // a clone only if marshal really did hand a copy to someone else.
            let block = Arc::try_unwrap(block).unwrap_or_else(|shared| (*shared).clone());
            self.sender.send_lossy(StoreMessage::Apply { block, ack });
        }
        Feedback::Ok
    }
}

/// A request to the ordered [`FsApplier`] task — the sole owner of [`FsState`]. Block applies and
/// state reads are drained FIFO on the applier's own task, so a heavy per-block claim insert no
/// longer stalls the front [`FsStore`] actor: the leader keeps proposing (`Build`) and clients keep
/// submitting while a block applies.
enum ApplierMsg<S: FpSuite> {
    /// Apply a finalized block in finalization order; ack marshal once durable, then report the
    /// per-command outcomes + new applied height back to the front actor. Boxed so this large
    /// variant doesn't bloat every (mostly tiny, oneshot-only) `ApplierMsg` on the channel.
    Apply { block: Box<FsBlk<S>>, ack: Exact },
    DkgQualified { round: u64, response: oneshot::Sender<Option<QualifiedLogs<S>>> },
    EpochStatus { epoch: u32, day: u64, response: oneshot::Sender<Option<EpochStatus>> },
    EpochStatuses { day: u64, response: oneshot::Sender<BTreeMap<u32, EpochStatus>> },
    IsDestroyed { epoch: u32, response: oneshot::Sender<bool> },
    Directory { response: oneshot::Sender<EpochDirectory<S>> },
    CommittedRoot { response: oneshot::Sender<[u8; 32]> },
    IsClaimed { fs_epoch: u32, f: [u8; 32], response: oneshot::Sender<Option<DedupValue>> },
    SealOf { ctx: LoaderContext, response: oneshot::Sender<Option<SealRecord>> },
}

/// The applier's report to the front actor once a finalized block is durably applied: the new
/// applied height (for subscribers + idle pacing) and the per-command results (for the sync
/// claim/seal waiters the front owns).
struct ApplyDone {
    applied_height: u64,
    /// Per-command results: an applied outcome or a **deterministic** rejection. A local
    /// `Storage` fault never appears here — it aborts the whole block apply instead (the
    /// applier halts un-acked; see the `ApplierMsg::Apply` arm), so the type rules it out.
    outcomes: Vec<(Digest, Result<FsOutcome, FsRejection>)>,
}

/// A handle to the [`FsApplier`] task, mirroring [`FsHandle`]: the front actor calls typed
/// methods — an `apply` command plus the state reads — instead of hand-building
/// [`ApplierMsg`]s (which stay private to this handle). Reads take the caller's oneshot, so
/// the front *routes* a query to the applier without blocking. Pair it with its receiver via
/// [`ApplierMailbox::channel`].
struct ApplierMailbox<S: FpSuite> {
    sender: mpsc::UnboundedSender<ApplierMsg<S>>,
}

impl<S: FpSuite> ApplierMailbox<S> {
    /// The handle plus the applier task's receiver end. The channel is UNBOUNDED, nothing is
    /// shed: `Apply` traffic is already capped at ONE in flight by marshal's ack protocol
    /// (`MAX_PENDING_ACKS` = 1), and every read arrives with its caller's awaited oneshot,
    /// so occupancy is bounded by the front's caller concurrency, not by this channel.
    fn channel() -> (Self, mpsc::UnboundedReceiver<ApplierMsg<S>>) {
        let (sender, rx) = mpsc::unbounded_channel();
        (Self { sender }, rx)
    }

    /// Apply a finalized block in order (the applier acks marshal on durability and reports back).
    fn apply(&self, block: FsBlk<S>, ack: Exact) {
        // Boxed to keep the (mostly tiny, oneshot-only) `ApplierMsg` small on the channel.
        self.sender.send_lossy(ApplierMsg::Apply { block: Box::new(block), ack });
    }
    /// Route the committed state-root query.
    fn committed_root(&self, response: oneshot::Sender<[u8; 32]>) {
        self.sender.send_lossy(ApplierMsg::CommittedRoot { response });
    }
    /// Route the `(fs_epoch, f)` claimed-lookup.
    fn is_claimed(&self, fs_epoch: u32, f: [u8; 32], response: oneshot::Sender<Option<DedupValue>>) {
        self.sender.send_lossy(ApplierMsg::IsClaimed { fs_epoch, f, response });
    }
    /// Route the seal-by-cursor lookup.
    fn seal_of(&self, ctx: LoaderContext, response: oneshot::Sender<Option<SealRecord>>) {
        self.sender.send_lossy(ApplierMsg::SealOf { ctx, response });
    }
    /// Route the DKG qualified-log-set query for `round`.
    fn dkg_qualified(&self, round: u64, response: oneshot::Sender<Option<QualifiedLogs<S>>>) {
        self.sender.send_lossy(ApplierMsg::DkgQualified { round, response });
    }
    /// Route the finalized epoch-status query.
    fn epoch_status(&self, epoch: u32, day: u64, response: oneshot::Sender<Option<EpochStatus>>) {
        self.sender.send_lossy(ApplierMsg::EpochStatus { epoch, day, response });
    }
    /// Route the whole-map epoch-statuses query (one verdict per finalized epoch).
    fn epoch_statuses(&self, day: u64, response: oneshot::Sender<BTreeMap<u32, EpochStatus>>) {
        self.sender.send_lossy(ApplierMsg::EpochStatuses { day, response });
    }
    /// Route the destruction-quorum query.
    fn is_destroyed(&self, epoch: u32, response: oneshot::Sender<bool>) {
        self.sender.send_lossy(ApplierMsg::IsDestroyed { epoch, response });
    }
    /// Route the epoch-directory snapshot query.
    fn directory(&self, response: oneshot::Sender<EpochDirectory<S>>) {
        self.sender.send_lossy(ApplierMsg::Directory { response });
    }
}

/// The ordered applier task: the **sole** owner of [`FsState`]. Drains [`ApplierMsg`]s FIFO, so
/// block applies stay in finalization order and reads see a consistent post-apply snapshot.
/// Split out from [`FsStore`] so the heavy per-block claim inserts run off the front actor's
/// mailbox — `Build`/`Submit`/`Claim` never wait behind an apply. Determinism is unchanged: the
/// same commands apply in the same order; only *where* the work runs moved.
struct FsApplier<S: FpSuite, E: StoreContext + Spawner> {
    context: ContextCell<E>,
    state: FsState<S, E>,
    mailbox: mpsc::UnboundedReceiver<ApplierMsg<S>>,
    to_front: mpsc::UnboundedSender<ApplyDone>,
}

impl<S: FpSuite, E: StoreContext + Spawner> FsApplier<S, E> {
    fn start(mut self) -> Handle<()> {
        spawn_cell!(self.context, self.run())
    }

    async fn run(mut self) {
        select_loop! {
            self.context,
            on_stopped => {},
            Some(msg) = self.mailbox.recv() else break => {
                match msg {
                    ApplierMsg::Apply { block, ack } => {
                        let height = block.height().get();
                        match self.apply_block(*block).await {
                            Ok(done) => {
                                // Ack marshal only once the block is durably applied (post-`sync`).
                                ack.acknowledge();
                                self.to_front.send_lossy(done);
                            }
                            Err(e) => {
                                // A local storage fault: **halt, never fork.** Dropping `ack`
                                // un-acknowledged is fatal to marshal by design (it panics —
                                // "ack failures are fatal for marshal/application coordination"),
                                // halting this node before it can diverge; marshal's processed
                                // height was not advanced past this block, so a restart replays
                                // it (`FsState::apply` is idempotent under redelivery). The front
                                // actor tears down when this loop exits, so sync claim/seal
                                // waiters fail fast ("fs consensus closed") instead of hanging.
                                tracing::error!(
                                    height,
                                    err = ?e,
                                    "storage fault applying finalized block; halting applier (un-acked → marshal halts; restart replays)"
                                );
                                drop(ack);
                                break;
                            }
                        }
                    }
                    ApplierMsg::DkgQualified { round, response } => {
                        response.send_lossy(self.state.mgmt.dkg_qualified(round).cloned());
                    }
                    ApplierMsg::EpochStatus { epoch, day, response } => {
                        response.send_lossy(self.state.mgmt.directory().status(epoch, day));
                    }
                    ApplierMsg::EpochStatuses { day, response } => {
                        response.send_lossy(self.state.mgmt.directory().statuses(day));
                    }
                    ApplierMsg::IsDestroyed { epoch, response } => {
                        response.send_lossy(self.state.mgmt.is_destroyed(epoch));
                    }
                    ApplierMsg::Directory { response } => {
                        response.send_lossy(self.state.mgmt.directory().clone());
                    }
                    ApplierMsg::CommittedRoot { response } => {
                        response.send_lossy(self.state.dedup.committed_root());
                    }
                    ApplierMsg::IsClaimed { fs_epoch, f, response } => {
                        let v = self.state.dedup.is_claimed(fs_epoch, &f).await.ok().flatten();
                        response.send_lossy(v);
                    }
                    ApplierMsg::SealOf { ctx, response } => {
                        let v = self.state.dedup.seal_of(&ctx).await.ok().flatten();
                        response.send_lossy(v);
                    }
                }
            },
        }
    }

    /// Apply a finalized block through [`FsState`] in order, returning the per-command outcomes +
    /// new applied height. The front owns the mempool/waiters, so this touches neither.
    ///
    /// The two-tier error discipline (mirrors [`FsState::apply_block`]): a **deterministic**
    /// rejection is a *value* (recorded per command, the fold continues — every node computes it
    /// identically); a **`Storage`** fault — from a command apply, the auto-eviction, or the
    /// durability `sync()` — aborts the whole block with `Err`, so the caller can halt un-acked
    /// rather than ack a block that is not durably applied.
    async fn apply_block(&mut self, block: FsBlk<S>) -> Result<ApplyDone, FsApplyError> {
        let apply_start = Instant::now();
        let height = block.height().get();
        let cmds = block.commands;
        let n_cmds = cmds.len();
        let mut outcomes = Vec::with_capacity(n_cmds);
        for cmd in cmds {
            let id = command_id(&cmd);
            match self.state.apply(cmd, height).await {
                Ok(o) => outcomes.push((id, Ok(o))),
                Err(FsApplyError::Rejected(r)) => outcomes.push((id, Err(r))),
                // A storage fault mid-block: abort (the block is not fully applied). Commands
                // already applied re-apply idempotently when the restarted node replays.
                Err(e @ FsApplyError::Storage(_)) => return Err(e),
            }
        }
        let cmds_ms = apply_start.elapsed().as_millis() as u64;
        let evict_t0 = Instant::now();
        self.state.dedup.evict_expired(height).await.map_err(FsApplyError::from)?;
        let evict_ms = evict_t0.elapsed().as_millis() as u64;
        // The dedup store flush — every finalized block awaits this storage `sync()` before the
        // NEXT block applies; this is the durability point the marshal ack asserts, so a failed
        // sync MUST propagate (acking it would let marshal advance past a non-durable block).
        //
        // `FsState::sync` is NOT a bare fsync: it commits the freezer checkpoint set that makes
        // those buckets re-openable at all, plus — in the SAME atomic metadata commit — the
        // management half's snapshot when that half moved in this block. Marshal's recovery point
        // is its own durable cursor and it resumes at cursor+1, so a block acked while its
        // checkpoint is stale is never re-delivered: its claims would be silently, permanently
        // lost, and its `Finalize` / `AgreeQualifiedLogs` / ack would leave the restarted node
        // unable to serve the epoch it had already committed to. Nothing here may be made lazy or
        // moved after the ack. (A block that changed neither half still costs only the bucket
        // commit — the management snapshot is written on change, never per block.)
        let sync_t0 = Instant::now();
        self.state.sync().await.map_err(FsApplyError::from)?;
        let sync_ms = sync_t0.elapsed().as_millis() as u64;
        let total_ms = apply_start.elapsed().as_millis() as u64;
        // Empty heartbeat blocks (the idle plane's ~1/interval pace) are common — `debug`; only
        // command-carrying (claim/seal/mgmt) blocks — on a claim's critical path — at `info`.
        if n_cmds > 0 {
            tracing::info!(height, cmds = n_cmds, cmds_ms, evict_ms, sync_ms, total_ms, "fs apply_block (commands)");
        } else {
            tracing::debug!(height, cmds = 0, cmds_ms, evict_ms, sync_ms, total_ms, "fs apply_block (heartbeat)");
        }
        Ok(ApplyDone { applied_height: self.state.dedup.applied_height(), outcomes })
    }
}

pub struct FsStore<S: FpSuite, E: StoreContext + Spawner> {
    context: ContextCell<E>,
    /// A cheap child context used only to read the clock ([`Clock::current`]) for the idle
    /// residual pace — kept separate from `context` (which `spawn_cell!`/`select_loop!` own) so
    /// timestamping never depends on the cell being present.
    clock: E,
    mailbox: mpsc::UnboundedReceiver<StoreMessage<S>>,
    /// Typed handle to the ordered applier (block applies + state reads run off this loop).
    applier: ApplierMailbox<S>,
    /// Completion reports from the applier (new applied height + per-command outcomes).
    from_applier: mpsc::UnboundedReceiver<ApplyDone>,
    /// The applier task, taken + spawned on the first line of [`Self::run`].
    applier_task: Option<FsApplier<S, E>>,
    /// Pending commands keyed by id, in submit order.
    pending: Vec<(Digest, FsCommand<S>)>,
    genesis: Digest,
    /// When the most recent finalized block was applied (post-commit state) — the reference the
    /// idle residual pace is measured from (see [`IDLE_PACE_INTERVAL`]).
    last_finalized_at: SystemTime,
    subscriptions: Vec<mpsc::Sender<u64>>,
    /// Sync-claim waiters keyed by command-id.
    pending_claims: ClaimWaiters,
    /// Sync-seal waiters keyed by command-id.
    pending_seals: SealWaiters,
}

impl<S: FpSuite, E: StoreContext + Spawner> FsStore<S, E> {
    /// Build the actor over `state`, plus the cloneable [`FsHandle`].
    pub fn new(context: E, state: FsState<S, E>, genesis: Digest) -> (Self, FsHandle<S>) {
        // UNBOUNDED: the per-message-class bounds (Claim/Seal shed at the mempool cap, Apply
        // capped by the ack protocol) live in the handlers — see [`FsHandle`]'s channel contract.
        let (sender, mailbox) = mpsc::unbounded_channel();
        let (applier, applier_rx) = ApplierMailbox::channel();
        // UNBOUNDED: carries one `ApplyDone` per applied block, and applies are serialized
        // one-at-a-time by marshal's ack protocol (`MAX_PENDING_ACKS` = 1), so occupancy never
        // exceeds the front actor's drain lag (~1).
        let (to_front, from_applier) = mpsc::unbounded_channel();
        let clock = context.child("fs_pace");
        let last_finalized_at = clock.current();
        // The applier owns `state` and runs on its own task (spawned in `run`), so heavy applies
        // never block this front actor's propose/submit path.
        let applier_task = FsApplier {
            context: ContextCell::new(context.child("fs_applier")),
            state,
            mailbox: applier_rx,
            to_front,
        };
        (
            Self {
                context: ContextCell::new(context),
                clock,
                mailbox,
                applier,
                from_applier,
                applier_task: Some(applier_task),
                pending: Vec::new(),
                genesis,
                last_finalized_at,
                subscriptions: Vec::new(),
                pending_claims: HashMap::new(),
                pending_seals: HashMap::new(),
            },
            FsHandle { sender },
        )
    }

    /// Queue a command for a future block.
    fn push(&mut self, command: FsCommand<S>) {
        let id = command_id(&command);
        self.pending.push((id, command));
    }

    /// Build a block extending `parent` from the pending mempool (leader propose), embedding
    /// the leader's consensus `context`.
    fn build(&self, parent: Option<(Digest, u64)>, context: FsContext) -> FsBlk<S> {
        let (parent_digest, height) = match parent {
            Some((d, h)) => (d, h + 1),
            None => (self.genesis, 1),
        };
        // Bound the block to the p2p frame limit (see `select_block_commands`): take as many
        // whole pending commands as fit, leaving any remainder for the next block.
        let commands = self.select_block_commands();
        FsBlock::new::<Sha256>(context, parent_digest, Height::new(height), commands)
    }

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
    fn select_block_commands(&self) -> Vec<FsCommand<S>> {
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
    /// else `IDLE_PACE_INTERVAL` minus the time already elapsed since the last commit — so a
    /// leader that is slow/loaded (already ≥ the interval past its last commit) paces zero and
    /// is never delayed, while a fast idle leader waits the small remainder to avoid busy-spin.
    fn idle_pace(&self, block: &FsBlk<S>) -> Duration {
        if !block.commands.is_empty() {
            return Duration::ZERO;
        }
        let elapsed = self.clock.current().duration_since(self.last_finalized_at).unwrap_or_default();
        IDLE_PACE_INTERVAL.saturating_sub(elapsed)
    }

    /// Reply to any sync claim/seal request waiting on command-id `id`, now applied. A
    /// deterministic rejection replies `Err`. A storage fault never reaches here — it aborts the
    /// whole block apply and halts the applier (see [`ApplyDone::outcomes`]), tearing this front
    /// actor down with it, so parked waiters fail fast ("fs consensus closed") instead of hanging.
    fn reply_to_waiters(&mut self, id: Digest, result: Result<FsOutcome, FsRejection>) {
        match result {
            Ok(FsOutcome::Dedup(ApplyResult::Claims(outcomes))) => {
                drain_waiters(&mut self.pending_claims, &id, &Ok(outcomes));
            }
            Ok(FsOutcome::Dedup(ApplyResult::Sealed(handle))) => {
                drain_waiters(&mut self.pending_seals, &id, &Ok(handle));
            }
            Ok(_) => {} // Evicted / Committee — no sync waiters
            Err(r) => {
                let err = FsSubmitError::Rejected(r);
                drain_waiters(&mut self.pending_claims, &id, &Err(err.clone()));
                drain_waiters(&mut self.pending_seals, &id, &Err(err));
            }
        }
    }

    /// Spawn the actor's `run` loop.
    pub fn start(mut self) -> Handle<()> {
        spawn_cell!(self.context, self.run())
    }

    async fn run(mut self) {
        // Spawn the ordered applier and hold its handle for the loop's lifetime, so it lives
        // exactly as long as this front actor (and is torn down with it as a child task).
        let _applier = self.applier_task.take().expect("applier present").start();
        // Branch order is declaration-order biased (`select_loop!` polls arms in written order):
        // when both inboxes are ready, the mailbox (new submissions / Build / Apply routing) is
        // served before `from_applier` (apply-completion reports). A deferred completion only
        // delays waiter replies + height pings, and at most one is ever outstanding
        // (`MAX_PENDING_ACKS` = 1), so the bias cannot back the applier up.
        select_loop! {
            self.context,
            on_stopped => {},
            Some(message) = self.mailbox.recv() else break => {
                match message {
                    StoreMessage::Build { parent, context, response } => {
                        // Leader propose/Build: assemble a block from the mempool. Never blocked by
                        // an in-flight apply (that runs on the applier task) — the point of the split.
                        let build_t0 = Instant::now();
                        let block = self.build(parent, context);
                        let build_ms = build_t0.elapsed().as_millis() as u64;
                        let cmds = block.commands.len();
                        if cmds > 0 {
                            tracing::info!(height = block.height().get(), cmds, build_ms, "fs propose/Build (commands)");
                        } else {
                            tracing::debug!(height = block.height().get(), cmds = 0, build_ms, "fs propose/Build (heartbeat)");
                        }
                        let pace = self.idle_pace(&block);
                        response.send_lossy(Some((block, pace)));
                    }
                    StoreMessage::Apply { block, ack } => {
                        // Prune the finalized block's commands from the mempool now (they're
                        // committed — must not be re-proposed while the apply is in flight), then
                        // hand the heavy apply to the applier off this loop. Waiters are replied +
                        // subscribers pinged when the applier reports back (`from_applier`).
                        let ids: Vec<Digest> = block.commands.iter().map(|c| command_id(c)).collect();
                        self.pending.retain(|(id, _)| !ids.contains(id));
                        self.applier.apply(block, ack);
                    }
                    StoreMessage::Submit { command } => self.push(command),
                    // Client-facing submissions shed load when the mempool is at capacity
                    // (`Busy` → `ResourceExhausted` at the gRPC seam, NFR-6): the mempool is
                    // the real queue, so bounding it here is the backpressure point. Internal
                    // `Submit`s (mgmt lifecycle / evictions) are low-rate and never shed.
                    StoreMessage::Claim { command, response } => {
                        if self.pending.len() >= MAX_PENDING_COMMANDS {
                            response.send_lossy(Err(FsSubmitError::Busy));
                        } else {
                            let id = command_id(&command);
                            self.push(command);
                            self.pending_claims.entry(id).or_default().push(response);
                        }
                    }
                    StoreMessage::Seal { command, response } => {
                        if self.pending.len() >= MAX_PENDING_COMMANDS {
                            response.send_lossy(Err(FsSubmitError::Busy));
                        } else {
                            let id = command_id(&command);
                            self.push(command);
                            self.pending_seals.entry(id).or_default().push(response);
                        }
                    }
                    // State reads are answered by the applier (the state owner), in order behind any
                    // in-flight apply — off this loop so a read never blocks propose/submit either.
                    StoreMessage::DkgQualified { round, response } => {
                        self.applier.dkg_qualified(round, response);
                    }
                    StoreMessage::EpochStatus { epoch, day, response } => {
                        self.applier.epoch_status(epoch, day, response);
                    }
                    StoreMessage::EpochStatuses { day, response } => {
                        self.applier.epoch_statuses(day, response);
                    }
                    StoreMessage::IsDestroyed { epoch, response } => {
                        self.applier.is_destroyed(epoch, response);
                    }
                    StoreMessage::Directory { response } => {
                        self.applier.directory(response);
                    }
                    StoreMessage::Subscribe { response } => {
                        let (tx, rx) = mpsc::channel(SUBSCRIBER_BUFFER);
                        self.subscriptions.push(tx);
                        response.send_lossy(rx);
                    }
                    StoreMessage::CommittedRoot { response } => {
                        self.applier.committed_root(response);
                    }
                    StoreMessage::IsClaimed { fs_epoch, f, response } => {
                        self.applier.is_claimed(fs_epoch, f, response);
                    }
                    StoreMessage::SealOf { ctx, response } => {
                        self.applier.seal_of(ctx, response);
                    }
                }
            },
            Some(done) = self.from_applier.recv() else break => {
                // A finalized block finished applying durably: reply to any sync claim/seal waiters,
                // advance the commit clock (idle pacing reference), and ping subscribers.
                for (id, result) in done.outcomes {
                    self.reply_to_waiters(id, result);
                }
                self.last_finalized_at = self.clock.current();
                self.subscriptions.retain(|s| s.try_send_lossy(done.applied_height));
            },
        }
    }
}

/// The fixed, deterministic consensus context embedded in the genesis anchor block. Any
/// fixed value works (the genesis is never proposed/verified), but it must be identical on
/// every node so the genesis digest — the Simplex/marshal floor — matches.
fn fs_genesis_context() -> FsContext {
    let mut h = Sha256::new();
    h.update(b"PSO-FP-fs-genesis-parent");
    let parent = h.finalize();
    SimplexContext {
        round: Round::new(Epoch::new(0), View::zero()),
        leader: PrivateKey::from_seed(0).public_key(),
        parent: (View::zero(), parent),
    }
}

/// The height-0 genesis anchor block (empty; a fixed sentinel parent). Its digest is the
/// Simplex/marshal floor. Deterministic across nodes.
pub fn fs_genesis_block<S: FpSuite>() -> FsBlk<S> {
    let context = fs_genesis_context();
    let parent = context.parent.1;
    FsBlock::new::<Sha256>(context, parent, Height::new(0), Vec::new())
}

/// One always-on **unified FS** validator: the [`FsStore`] actor + the marshal subsystem +
/// the Simplex `Engine`, assembled by [`FsEngine::new`] and spawned by [`FsEngine::start`]
/// (mirroring alto `chain/src/engine.rs`). The automaton is our [`FsHandle`] wrapped in
/// `Deferred` (== alto's `Marshaled`): `verify` returns fast and marshal parks-on-miss +
/// backfills the parent ancestry. Five p2p channels, as the dedup engine.
///
/// The engine must be started **before** `dkg_run`, since the DKG agreement seam blocks on it.
pub struct FsEngine<S, E, NP, BL>
where
    S: FpSuite,
    E: StoreContext + Spawner + Supervisor + CryptoRng,
    NP: Provider<PublicKey = PublicKey>,
    BL: Blocker<PublicKey = PublicKey>,
{
    fs_handle: FsHandle<S>,
    store_actor: FsStore<S, E>,
    buffer: buffered::Engine<E, PublicKey, FsBlk<S>, NP>,
    buffer_mailbox: buffered::Mailbox<PublicKey, FsBlk<S>>,
    marshal: FsMarshalActor<S, E>,
    marshaled: Marshaled<S, E>,
    consensus: FsConsensus<S, E, BL>,
    resolver_tuple: ResolverTuple,
}

impl<S, E, NP, BL> FsEngine<S, E, NP, BL>
where
    S: FpSuite,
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
        let (store_actor, fs_handle) = FsStore::new(context.child("fs_store"), state, genesis_digest);

        // (6) Deferred (== alto `Marshaled`): provides Automaton/Relay from our Application,
        // defers verify to marshal (park-on-miss backfill), and forwards finalized
        // Update<FsBlk> to our Reporter (the FsHandle).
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
                elector: RoundRobin::<Sha256>::default(),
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

        Ok(Self { fs_handle, store_actor, buffer, buffer_mailbox, marshal, marshaled, consensus, resolver_tuple })
    }

    /// Spawn all components in the canonical alto order — **buffer → marshal → application
    /// (the [`FsStore`] actor) → consensus** — so enqueued events from consensus on restart
    /// can always be handled (the application is live before consensus produces activity),
    /// avoiding a startup deadlock (alto `engine.rs:428-444`). Returns the [`FsHandle`] and
    /// the spawned handles (keep alive; never abort).
    ///
    /// The four `(sender, receiver)` pairs are the FS-plane p2p channels the caller registered
    /// (node-full's channel-registration site), ids + quotas from `fp_types`:
    /// `vote` = `DEDUP_VOTE_CHANNEL` (5, `VOTE_QUOTA_PER_S`), `certificate` =
    /// `DEDUP_CERT_CHANNEL` (6, `CERT_QUOTA_PER_S`), `resolver_simplex` =
    /// `DEDUP_RESOLVER_CHANNEL` (7, `RESOLVER_QUOTA_PER_S`), `broadcast` =
    /// `DEDUP_BROADCAST_CHANNEL` (9, `BROADCAST_QUOTA_PER_S`). The fifth FS channel —
    /// `DEDUP_BACKFILL_CHANNEL` (8, `BACKFILL_QUOTA_PER_S`) — was already consumed by
    /// [`FsEngine::new`] as `backfill` (the marshal block-backfill resolver).
    pub fn start(
        self,
        vote: (impl P2pSender<PublicKey = PublicKey>, impl P2pReceiver<PublicKey = PublicKey>),
        certificate: (impl P2pSender<PublicKey = PublicKey>, impl P2pReceiver<PublicKey = PublicKey>),
        resolver_simplex: (impl P2pSender<PublicKey = PublicKey>, impl P2pReceiver<PublicKey = PublicKey>),
        broadcast: (impl P2pSender<PublicKey = PublicKey>, impl P2pReceiver<PublicKey = PublicKey>),
    ) -> (FsHandle<S>, Vec<Handle<()>>) {
        // `vec!` elements evaluate left-to-right, so this fixes the canonical alto order:
        // buffer → marshal (drives the `Deferred` automaton + finalized-block delivery to the
        // FsHandle) → application (the FS state actor, live BEFORE consensus) → consensus.
        let handles = vec![
            self.buffer.start(broadcast),
            self.marshal.start(self.marshaled, self.buffer_mailbox, self.resolver_tuple),
            self.store_actor.start(),
            self.consensus.start(vote, certificate, resolver_simplex),
        ];
        (self.fs_handle, handles)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_math::algebra::Random as _;
    use commonware_runtime::{deterministic, Runner, Supervisor};
    use fp_core::{EpochStatus, PsoFpV1};
    use fp_state::dedup::{DedupConfig, TimeAnchor};
    use fp_state::management::dkg::{DealtKey, LocalCommittee};
    use rand::{rngs::StdRng, SeedableRng};

    fn dealt(seed: u64) -> DealtKey<PsoFpV1> {
        let mut rng = StdRng::seed_from_u64(seed);
        LocalCommittee::<PsoFpV1>::generate(&mut rng, b"fs-marshal", 5).unwrap().dealt_key()
    }

    /// The actor's core (build a block from the mempool, apply it through the unified state)
    /// works end-to-end without the full Simplex engine: a mixed block touches BOTH halves.
    #[test]
    fn store_build_apply_touches_both_halves() {
        deterministic::Runner::default().start(|context| async move {
            let d = dealt(0xC0);
            let state = FsState::<PsoFpV1, deterministic::Context>::open(
                context.child("state"),
                DedupConfig::new(TimeAnchor::new(0, 1), "fsm"),
            )
            .await
            .unwrap()
            .recover(0)
            .await
            .unwrap();
            let genesis = fs_genesis_block::<PsoFpV1>().digest();
            let (mut store, _handle) = FsStore::new(context.child("store"), state, genesis);

            // Queue a mgmt Finalize + a dedup ClaimBatch, propose a block, apply it.
            store.push(FsCommand::Finalize {
                epoch: 0,
                generation: 0,
                opens_day: 0,
                expires_day: 27,
                sharing: d.sharing.clone(),
                members: d
                    .shares
                    .iter()
                    .map(|s| {
                        let key = PrivateKey::random(StdRng::seed_from_u64(s.index.get() as u64)).public_key();
                        (s.index.get(), format!("n{}:0", s.index.get()), key)
                    })
                    .collect(),
            });
            store.push(FsCommand::ClaimBatch {
                fs_epoch: 0,
                claims: vec![ClaimEntry::new([1; 32], LoaderContext::new([9; 32]))],
            });
            store.push(FsCommand::AgreeQualifiedLogs {
                round: 3,
                qualified: d.members.iter().map(|id| (id.clone(), [7u8; 32])).collect(),
            });

            let block = store.build(None, fs_genesis_context());
            assert_eq!(block.commands.len(), 3, "block carries all pending commands");
            assert_eq!(block.height, Height::new(1));

            // State now lives in the applier (split off the front actor so heavy applies don't
            // stall propose/submit); drive it directly for this unit test.
            let mut applier = store.applier_task.take().expect("applier present");
            let done = applier.apply_block(block).await.expect("no storage fault on a healthy store");
            assert_eq!(done.applied_height, 1);
            assert_eq!(done.outcomes.len(), 3, "one outcome per applied command");
            // All three command families mutated their half.
            assert!(applier.state.dedup.is_claimed(0, &[1; 32]).await.unwrap().is_some());
            assert_eq!(applier.state.mgmt.directory().get(0, 0).unwrap().pk_e, *d.sharing.public());
            // The Finalize populated the directory through consensus — the new epoch-status
            // read surface (what the keyring bridge polls) sees day 0 inside window [0,27].
            assert_eq!(
                applier.state.mgmt.directory().status(0, 0),
                Some(EpochStatus::Live),
                "finalized epoch 0, day 0 in window [0,27] → Live"
            );
            // The query `FsConsensusAgreement::agree` polls now returns the finalized set.
            assert!(applier.state.mgmt.dkg_qualified(3).is_some(), "AgreeQualifiedLogs applied → dkg_qualified");
            assert_ne!(applier.state.dedup.committed_root(), [0u8; 32]);
            // (Mempool pruning moved to the live loop's `Apply` handler — covered by the live tests.)
        });
    }

    /// `DestructionAck`s from ≥ quorum DISTINCT node_ids flip `is_destroyed` (the S4
    /// destruction loop), applied through the same finalized-block path as every other
    /// command — and a duplicate ack from one node never double-counts.
    #[test]
    fn destruction_ack_quorum_flips_is_destroyed() {
        deterministic::Runner::default().start(|context| async move {
            let d = dealt(0xDA);
            let state = FsState::<PsoFpV1, deterministic::Context>::open(
                context.child("state"),
                DedupConfig::new(TimeAnchor::new(0, 1), "fsm-ack"),
            )
            .await
            .unwrap()
            .recover(0)
            .await
            .unwrap();
            let genesis = fs_genesis_block::<PsoFpV1>().digest();
            let (mut store, _handle) = FsStore::new(context.child("store"), state, genesis);

            // Finalize epoch 0 first — `committee_size` (5) is what the quorum derives from.
            store.push(FsCommand::Finalize {
                epoch: 0,
                generation: 0,
                opens_day: 0,
                expires_day: 27,
                sharing: d.sharing.clone(),
                members: d
                    .shares
                    .iter()
                    .map(|s| {
                        let key = PrivateKey::random(StdRng::seed_from_u64(s.index.get() as u64)).public_key();
                        (s.index.get(), format!("n{}:0", s.index.get()), key)
                    })
                    .collect(),
            });
            // Three DISTINCT acks + one duplicate: below quorum(5) = 4 (N3f1, f = 1).
            for node_id in [0u32, 1, 2, 2] {
                store.push(FsCommand::DestructionAck { epoch: 0, node_id });
            }
            let block = store.build(None, fs_genesis_context());
            let parent = (block.digest(), block.height().get());
            let mut applier = store.applier_task.take().expect("applier present");
            applier.apply_block(block).await.expect("apply block 1");
            assert_eq!(applier.state.mgmt.ack_count(0), 3, "duplicate ack must not double-count");
            assert!(!applier.state.mgmt.is_destroyed(0), "3 distinct acks < quorum(5) = 4");

            // The 4th distinct ack crosses quorum → provably destroyed. (The mempool still
            // holds block 1's commands — live-loop pruning is out of scope here — and
            // re-applying them is idempotent, exactly as a marshal redelivery would be.)
            store.push(FsCommand::DestructionAck { epoch: 0, node_id: 3 });
            let block2 = store.build(Some(parent), fs_genesis_context());
            applier.apply_block(block2).await.expect("apply block 2");
            assert_eq!(applier.state.mgmt.ack_count(0), 4);
            assert!(applier.state.mgmt.is_destroyed(0), "quorum acks ⇒ is_destroyed");
        });
    }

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
            let (mut store, _handle) = FsStore::new(context.child("store"), state, genesis);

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
