//! `FsState` — the unified FS replicated state (compose-first).
//!
//! A **product of the two existing, deterministic reducers**: [`ManagementState`]
//! (committee/key lifecycle) and [`DedupState`] (the freezer-backed dedup set). Each
//! [`FsCommand`] *zooms* into exactly one half — dedup mutations into `dedup`, the
//! committee/key lifecycle into `mgmt` — so the two State machines compose with no
//! cross-talk. This step unifies only the entry point ([`apply`](FsState::apply)); a later
//! step folds the fields and adds the `(epoch, generation)` directory axis.
//!
//! Durability is one operation for both halves: [`FsState::sync`] commits the management half's
//! snapshot (only when that half moved) and the dedup half's freezer checkpoints in ONE atomic
//! metadata commit, strictly before marshal acks the block, and
//! [`UnrecoveredFsState::recover`] is the ONE entry point that brings both back.
//!
//! The State-monad shape is explicit: `apply` is a state transition
//! (`FsCommand → State FsState FsOutcome`), [`FsState::apply_block`] is **THE** monadic fold
//! over an ordered block (the applier calls it; there is deliberately no second fold in
//! fp-consensus), and the error channel is split — a [`FsApplyError::Rejected`] is a
//! **deterministic value** (record it, keep folding), a [`FsApplyError::Storage`] is a
//! **non-deterministic local fault** (halt, never fork).
//!
//! The two halves are **private**: every read goes through the facade accessors below, and
//! the only durability entry point is [`FsState::sync`] — so the wrong-durability call
//! (the dedup half's own `sync`, which would ack a block whose management snapshot is not
//! durable) is unrepresentable outside this crate rather than merely warned against.

use std::collections::BTreeMap;

use crate::dedup::{
    ApplyError, ApplyFailure, ApplyResult, DedupConfig, DedupError, DedupState, DedupValue,
    LoaderContext, PoolSum, SealCertificate, SealRecord, SidecarRecord, StorageFault, StoreContext,
    MGMT_SNAPSHOT_SIDECAR,
};
use crate::management::{
    Changed, Command, CommitteeError, EpochDirectory, ManagementState, MgmtSnapshot, QualifiedLogs,
    SNAPSHOT_FORMAT,
};
use fp_canonical::Calendar;
use fp_core::{EpochStatus, FpSuite};

use super::command::FsCommand;

/// The applying block's consensus clock: the genesis-relative day of its quorum-verified
/// timestamp through the deployment calendar. Computed once per block by the applier and
/// threaded through the fold, so no state transition reads a wall clock. It drives epochs,
/// buckets and eviction, and it is never returned to a client: no record states a day
/// (RFC-0019).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockClock {
    pub day: u64,
}

/// The unified FS state: the committee/key half + the dedup half, each a lawful
/// deterministic State machine. The fields are the two "lenses" a command zooms into —
/// **private on purpose**: reads go through the facade accessors, mutations through
/// [`Self::apply`]/[`Self::apply_block`]/[`Self::evict_expired`], and durability through
/// [`Self::sync`] alone (see the module doc).
pub struct FsState<S: FpSuite, E: StoreContext> {
    /// Committee/key lifecycle (directory, destruction acks, DKG agreements).
    mgmt: ManagementState<S>,
    /// Dedup set (freezer buckets, accumulators, committed root).
    dedup: DedupState<S, E>,
    /// Whether an applied command MUTATED the management half since the last commit — the whole
    /// cost argument for snapshotting this half. Set only on an `Ok` apply that actually changed
    /// something (`Changed::Yes`), so an idempotent re-`Finalize`, a duplicate `DestructionAck`, a
    /// re-agreement of the same set and every rejection all leave the per-block commit untouched.
    mgmt_dirty: bool,
    /// Whether a management snapshot has ever been committed to this store. The FIRST
    /// [`Self::sync`] writes one even for an empty half, so that "no snapshot at a non-zero
    /// resume height" is unambiguous evidence of a LOST partition rather than a fresh store —
    /// commonware's `Metadata` reports a corrupt or missing partition as an empty map, not an
    /// error.
    mgmt_written: bool,
    /// How many management snapshots this state has committed (test guard: the per-block cost of
    /// the management half must stay ZERO while the half does not move).
    #[cfg(test)]
    mgmt_writes: u64,
}

/// A successful `apply`, tagged by which half handled it.
///
/// Size-asymmetric by construction — see the note on [`ApplyResult`]: the dedup arm carries a
/// fixed-width seal record, the committee arm carries nothing, and boxing either would put an
/// allocation on the apply path to shrink a value that is moved twice.
#[allow(clippy::large_enum_variant)]
pub enum FsOutcome {
    /// A dedup mutation's per-command result.
    Dedup(ApplyResult),
    /// A committee/key-lifecycle command applied (the mgmt reducer yields no value).
    Committee,
}

/// A **deterministic** rejection — computed identically on every node, so it is a value,
/// not a fork. Either half can produce one. `Clone` + `Error` so the consensus layer can
/// fan a rejection out to multiple sync waiters **typed** (stringified only at the gRPC
/// transport boundary).
#[derive(Debug, Clone, thiserror::Error)]
pub enum FsRejection {
    /// A dedup rule rejection (claim/seal conflict, evict-not-expired, epoch expired, …).
    #[error(transparent)]
    Dedup(DedupError),
    /// A committee rejection (split-brain `PK_e`, DKG-agreement conflict, unknown member, …).
    #[error(transparent)]
    Committee(CommitteeError),
}

/// An `apply` failure, preserving the dedup reducer's two-tier discipline: `Rejected` is
/// deterministic (record + continue), `Storage` is a non-deterministic local fault
/// (halt/retry, never fork).
#[derive(Debug)]
pub enum FsApplyError {
    /// Deterministic divergence signal — identical on every node.
    Rejected(FsRejection),
    /// Non-deterministic local store fault — halt/retry, never fork.
    Storage(StorageFault),
}

/// [`FsApplyError`] for a method that CONSUMES the state — the store comes back on a
/// deterministic rejection and is dropped on a local fault. Same discipline as the dedup
/// half's [`ApplyFailure`]; the alias keeps the two readable side by side.
pub type FsFailure<T> = ApplyFailure<T, FsRejection>;

/// Run a dedup step that consumes the dedup half, restoring it into `self` on the way out
/// so a deterministic rejection leaves the caller a usable state.
/// As [`dedup_step`], for a management command — the mgmt half is not storage-backed, so
/// only the rejection arm applies.
macro_rules! mgmt_step {
    ($state:expr, $cmd:expr) => {
        match $state.apply_mgmt($cmd) {
            Ok(out) => Ok(($state, out)),
            Err(FsApplyError::Rejected(r)) => Err(FsFailure::Rejected($state, r)),
            Err(FsApplyError::Storage(e)) => Err(FsFailure::Storage(e)),
        }
    };
}

macro_rules! dedup_step {
    ($state:expr, $e:expr) => {
        match $e {
            Ok((dedup, out)) => {
                $state.dedup = dedup;
                Ok(($state, FsOutcome::Dedup(out)))
            }
            Err(ApplyFailure::Rejected(dedup, r)) => {
                $state.dedup = dedup;
                Err(FsFailure::Rejected($state, FsRejection::Dedup(r)))
            }
            Err(ApplyFailure::Storage(e)) => Err(FsFailure::Storage(e)),
        }
    };
}

/// Discard the returned state. The caller that wants it back matches on
/// [`FsFailure`] directly; this is for the boundaries that only report the failure.
impl<T> From<FsFailure<T>> for FsApplyError {
    fn from(e: FsFailure<T>) -> Self {
        match e {
            ApplyFailure::Rejected(_, r) => Self::Rejected(r),
            ApplyFailure::Storage(s) => Self::Storage(s),
        }
    }
}

impl From<ApplyError> for FsApplyError {
    fn from(e: ApplyError) -> Self {
        match e {
            ApplyError::Rejected(d) => FsApplyError::Rejected(FsRejection::Dedup(d)),
            ApplyError::Storage(s) => FsApplyError::Storage(s),
        }
    }
}

/// An [`FsState`] whose store is open but **not yet recovered**, and which therefore cannot
/// apply a block: `recover` needs the block source's resume height, which is only known once
/// the block source itself has been initialized (see [`Self::recover`]).
///
/// A distinct type rather than a flag, so "opened but unrecovered" is unrepresentable in the
/// applier: the only way to get an [`FsState`] out of here is to name a resume height. Applying
/// a block to an unrecovered store would answer `None` for every pre-restart fs-epoch and
/// silently disable the `ClaimAfterConfirm` freeze, the idempotent-`Seal` arm and `SealConflict`.
pub struct UnrecoveredFsState<S: FpSuite, E: StoreContext> {
    inner: FsState<S, E>,
}

impl<S: FpSuite, E: StoreContext> UnrecoveredFsState<S, E> {
    /// Recover **both** halves and hand back the usable [`FsState`]: the management half from its
    /// durable snapshot, then the dedup half's pre-restart buckets.
    ///
    /// This is the ONE recovery entry point on purpose — a caller cannot restore one half and
    /// forget the other, because there is no other way to obtain an [`FsState`].
    ///
    /// `resume_height` is the first block height this node will be delivered after the boot:
    /// marshal's durable processed cursor + 1, or `0` if it has never processed one. It is not
    /// a hint — it is what lets the dedup store tell "bytes from a crash before the first
    /// checkpoint" (discard: consensus replays them) from "bytes whose checkpoint metadata was
    /// lost" (halt: consensus will never re-deliver them). Passing a wrong `0` re-arms the
    /// silent-deletion path this type exists to close. The management half reads it the same way:
    /// at `0` an absent snapshot is a fresh store, above `0` it is a lost one.
    pub async fn recover(self, resume_height: u64) -> Result<FsState<S, E>, ApplyError> {
        self.recover_with(resume_height, MgmtRestore::Restore).await
    }

    /// [`Self::recover`], but with an explicit choice about the management half.
    ///
    /// The snapshot is always WRITTEN. Whether it is READ is a deployment question, because the
    /// management half is only half of what a restarted node needs: `node-full` re-runs the
    /// generation-0 DKG unconditionally and never persists its share, so a restored directory
    /// holds the PREVIOUS run's `(pk_e, members, sharing)` while the fresh DKG produces different
    /// ones — and the resulting `Finalize` is rejected as a split brain. Restoring the directory
    /// there does not make the node able to serve; it converts a node that came up empty into one
    /// that comes up stuck.
    ///
    /// So the binaries pass [`MgmtRestore::Skip`] until the share is durable and the boot DKG is
    /// conditional on it, while the state-machine tests pass [`MgmtRestore::Restore`] and hold the
    /// restore path honest in the meantime. Flipping the binaries over is the *last* step of the
    /// share-persistence work, not a separate decision.
    pub async fn recover_with(
        mut self,
        resume_height: u64,
        mgmt: MgmtRestore,
    ) -> Result<FsState<S, E>, ApplyError> {
        if mgmt == MgmtRestore::Restore {
            self.inner.restore_mgmt(resume_height)?;
        }
        self.inner.dedup.recover(resume_height).await?;
        Ok(self.inner)
    }
}

/// Whether [`UnrecoveredFsState::recover_with`] reads the durable management snapshot back.
///
/// Not a tuning knob: see [`UnrecoveredFsState::recover_with`] for why restoring the directory
/// without a durable DKG share leaves a node stuck rather than served.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MgmtRestore {
    /// Read the snapshot — the state machine's own behaviour, and the end state once the share
    /// is durable.
    Restore,
    /// Leave the management half empty, exactly as it was before the snapshot existed. The
    /// snapshot is still written, so flipping to [`Self::Restore`] needs no migration.
    Skip,
}

impl<S: FpSuite, E: StoreContext> FsState<S, E> {
    /// Open the unified state: a fresh [`ManagementState`] (directory keeping the default
    /// number of reshare generations) + a [`DedupState`] over `context`, sharing the one store
    /// handle. The dedup half is opened against its durable checkpoint set but NOT yet
    /// recovered — call [`UnrecoveredFsState::recover`] with the block source's resume height.
    pub async fn open(
        context: E,
        cfg: DedupConfig,
    ) -> Result<UnrecoveredFsState<S, E>, ApplyError> {
        Self::build(ManagementState::new(), context, cfg).await
    }

    /// Open the unified state with the directory retaining the last `keep_generations` reshare
    /// generations per epoch (`N = active_generations`). Threads a non-default `N` into the
    /// mgmt directory so all three retention windows — this directory, the node ring, and the
    /// gateway's pinned-generation window — stay aligned end-to-end.
    ///
    /// `calendar` dates the directory's canonical epoch entries (their `start_wwd`); like the
    /// calendar itself it is consensus-binding, so every node must pass the deployment's.
    pub async fn open_with_keep_generations(
        context: E,
        cfg: DedupConfig,
        keep_generations: usize,
        calendar: Calendar,
    ) -> Result<UnrecoveredFsState<S, E>, ApplyError> {
        Self::build(
            ManagementState::with_keep_generations(keep_generations).with_calendar(calendar),
            context,
            cfg,
        )
        .await
    }

    async fn build(
        mgmt: ManagementState<S>,
        context: E,
        cfg: DedupConfig,
    ) -> Result<UnrecoveredFsState<S, E>, ApplyError> {
        let dedup = DedupState::init(context, cfg).await?;
        // `Metadata::init` has already loaded the whole checkpoint partition, so whether this
        // store has ever committed a management snapshot is known here — no I/O.
        let mgmt_written = dedup.sidecar(MGMT_SNAPSHOT_SIDECAR).is_some();
        Ok(UnrecoveredFsState {
            inner: Self {
                mgmt,
                dedup,
                mgmt_dirty: false,
                mgmt_written,
                #[cfg(test)]
                mgmt_writes: 0,
            },
        })
    }

    /// Rebuild the management half from its durable snapshot (the management side of
    /// [`UnrecoveredFsState::recover`]).
    ///
    /// * **Present** — refuse any format version this build does not implement, refuse a body that
    ///   does not decode, and otherwise replay it through [`ManagementState::restore`] under the
    ///   directory's CONFIGURED retention. Either way the directory is never left partial: it is
    ///   replaced only by a fully decoded snapshot.
    /// * **Absent at `resume_height == 0`** — the legitimate fresh-store case: keep the empty half
    ///   this state was opened with (exactly the pre-snapshot behaviour).
    /// * **Absent above `resume_height == 0`** — blocks were acked whose management commands will
    ///   NEVER be re-delivered, and the first commit always writes a snapshot (even an empty one),
    ///   so absence here is evidence of a lost or CRC-truncated partition. Halt with an operator
    ///   message rather than come up serving nothing, which is silent and indistinguishable from
    ///   "this network has not finalized an epoch yet".
    fn restore_mgmt(&mut self, resume_height: u64) -> Result<(), ApplyError> {
        let keep_generations = self.mgmt.directory().keep_generations();
        let calendar = self.mgmt.directory().calendar();
        let Some(record) = self.dedup.sidecar(MGMT_SNAPSHOT_SIDECAR) else {
            if resume_height == 0 {
                return Ok(());
            }
            let base = self.dedup.base_partition();
            return Err(ApplyError::Storage(StorageFault::Message(format!(
                "no management snapshot in the FS state store, but the block source resumes at \
                 height {resume_height} — consensus has already acknowledged blocks whose \
                 management commands (Finalize / DestructionAck / AgreeQualifiedLogs) it will \
                 never deliver again, and the FIRST durable commit always writes a snapshot, so \
                 this is a lost or CRC-truncated {base}_ckpt metadata partition (commonware \
                 `Metadata::init` reports that as an EMPTY map, not an error). Coming up with an \
                 empty epoch directory would silently leave this node unable to serve GetEpoch, \
                 promote its epoch to Live, or gather with its own PK_e. OPERATOR: restore this \
                 node's storage directory (at least {base}_ckpt) from a backup and restart, or \
                 wipe the whole {base}_* FS store and re-sync this node from a peer."
            ))));
        };
        let snapshot = MgmtSnapshot::<S>::from_body(record.version, &record.body).map_err(|e| {
            ApplyError::Storage(StorageFault::Message(format!(
                "cannot restore the FS management half (supported snapshot format version \
                 {SNAPSHOT_FORMAT}): {e}"
            )))
        })?;
        self.mgmt =
            ManagementState::restore(snapshot, keep_generations, calendar).map_err(|e| {
                ApplyError::Storage(StorageFault::Message(format!(
                "the durable management snapshot does not replay into a valid directory ({e}); \
                 refusing to serve a partially restored epoch directory"
            )))
            })?;
        self.mgmt_written = true;
        Ok(())
    }

    /// Make this height durable: the management snapshot (only if the half MOVED) and the dedup
    /// half's freezer checkpoints, in ONE atomic metadata commit — the commit that
    /// [`DedupState::sync`] ends with.
    ///
    /// Called by the applier strictly BEFORE marshal acks the block, which is what makes the
    /// durable state describe a height at or ahead of marshal's cursor, never behind. Nothing here
    /// may be made lazy or moved after the ack.
    ///
    /// The staging is skipped entirely when the management half did not change, so a
    /// claim-only or heartbeat block pays NOTHING for this half: the commit's modified key set is
    /// then bucket keys alone, all constant-width, which is `Metadata`'s cheap in-place-overwrite
    /// branch. That is the whole reason this design snapshots on change instead of replaying a log.
    ///
    /// This is the ONLY durability call an applier can make: the halves are private, so the
    /// wrong-durability call — the dedup half's own `sync`, which makes only that half durable
    /// and would ack a block whose `Finalize` snapshot is gone for good — is unrepresentable
    /// outside this crate (fp-state's own tests reach it via crate-internal visibility to
    /// exercise exactly that crash window).
    pub async fn sync(mut self) -> Result<Self, FsFailure<Self>> {
        let staging = self.mgmt_dirty || !self.mgmt_written;
        if staging {
            let snapshot = self.mgmt.snapshot();
            // Never commit a snapshot this build could not decode at the next restart: the write
            // path is bound-free and the read path is not, so the asymmetry would surface as a
            // node that cannot recover its own state, long after the commit that caused it.
            if let Err(e) = snapshot.validate() {
                return Err(FsFailure::Storage(StorageFault::Message(e.to_string())));
            }
            let body = snapshot.to_body();
            self.dedup.stage_sidecar(
                MGMT_SNAPSHOT_SIDECAR,
                SidecarRecord {
                    version: SNAPSHOT_FORMAT,
                    body,
                },
            );
        }
        // The flags describe DURABLE state, so they only move once the commit has landed: a failed
        // commit leaves the half dirty, and the next attempt stages it again.
        self.dedup = match self.dedup.sync().await {
            Ok(d) => d,
            Err(ApplyFailure::Rejected(d, r)) => {
                self.dedup = d;
                return Err(FsFailure::Rejected(self, FsRejection::Dedup(r)));
            }
            Err(ApplyFailure::Storage(e)) => return Err(FsFailure::Storage(e)),
        };
        if staging {
            self.mgmt_dirty = false;
            self.mgmt_written = true;
            #[cfg(test)]
            {
                self.mgmt_writes += 1;
            }
        }
        Ok(self)
    }

    /// How many management snapshots have been committed (test guard on the per-block cost).
    #[cfg(test)]
    fn mgmt_writes(&self) -> u64 {
        self.mgmt_writes
    }

    /// Apply one command at `height` under the applying block's `clock` (its consensus
    /// timestamp, and that timestamp's day through the deployment
    /// [`fp_canonical::Calendar`]), zooming into the half it belongs to. The dedup half is
    /// async (freezer I/O); the mgmt half is a pure in-memory transition (it ignores
    /// `height`/`clock`). `Finalize.generation` is threaded to the directory, which keys
    /// records by `(epoch, generation)` — a new generation (same `PK_e`) coexists with prior
    /// ones (S5).
    pub async fn apply(
        mut self,
        cmd: FsCommand<S>,
        height: u64,
        clock: BlockClock,
    ) -> Result<(Self, FsOutcome), FsFailure<Self>> {
        let day = clock.day;
        // The dedup variants dispatch to the half's per-variant methods (the `FsCommand`
        // payloads ARE the dedup inputs — the parallel `DedupCommand` enum is gone, and the
        // `FsCommand` golden vectors are the one codec anchor).
        match cmd {
            FsCommand::ClaimBatch { fs_epoch, claims } => {
                dedup_step!(
                    self,
                    self.dedup
                        .apply_claim_batch(fs_epoch, claims, height, day)
                        .await
                )
            }
            FsCommand::Seal {
                ctx,
                fs_epoch,
                count,
                f_fold,
                attester,
                seal_id,
            } => dedup_step!(
                self,
                self.dedup
                    .apply_seal(ctx, fs_epoch, count, f_fold, attester, seal_id, height, day)
                    .await
            ),
            FsCommand::Certify {
                ctx,
                pool_epoch,
                seal_id,
                group_key,
                signature,
            } => {
                self.apply_certify(ctx, pool_epoch, seal_id, group_key, signature, height)
                    .await
            }
            FsCommand::Evict { fs_epoch } => {
                dedup_step!(self, self.dedup.apply_evict(fs_epoch, height, day).await)
            }
            FsCommand::Finalize {
                epoch,
                generation,
                opens_day,
                expires_day,
                sharing,
                att_sharing,
                members,
            } => mgmt_step!(
                self,
                Command::Finalize {
                    epoch,
                    generation,
                    opens_day,
                    expires_day,
                    sharing,
                    att_sharing,
                    members
                }
            ),
            FsCommand::DestructionAck { epoch, node_id } => {
                mgmt_step!(self, Command::DestructionAck { epoch, node_id })
            }
            FsCommand::AgreeQualifiedLogs { round, qualified } => {
                mgmt_step!(self, Command::AgreeQualifiedLogs { round, qualified })
            }
            FsCommand::CertifyEpoch { epoch, signature } => {
                mgmt_step!(self, Command::CertifyEpoch { epoch, signature })
            }
        }
    }

    /// Apply a `Certify`: attach the committee's signature over a sealed batch's handle to the
    /// record, after checking it — **the one command whose apply spans both halves**, which is
    /// why it lives here rather than inside `DedupState`.
    ///
    /// The rule, run identically by every replica so the outcome is a value and not a fork:
    ///
    /// 1. the cursor must be sealed, and the record must not already carry a certificate (both
    ///    owned by [`DedupState::apply_certify`]; a duplicate is an idempotent no-op);
    /// 2. the signing epoch is **the attempt's pool epoch**, by construction rather than by a
    ///    check: the command carries no epoch of its own. Each pool is certified under its own
    ///    epoch's attestation key (RFC-0019), dealt in the same ceremony as the pool's OPRF key
    ///    and retained exactly as long, so every pool the service can still claim into can be
    ///    certified and no key outside the pool's own can make a rival statement about it;
    /// 3. `group_key` must be **the key replicated state knows for `pool_epoch`** — the finalized
    ///    directory's attestation key `PK_att`, published by the `Finalize` every replica
    ///    applied (never `PK_e`: the OPRF key evaluates caller-chosen points, so a signature
    ///    under it proves nothing). This is the
    ///    check that makes the stored certificate a *committee* statement: a signature always
    ///    verifies under whatever key travels with it, so without this step any party could
    ///    mint a key pair, sign the handle, and have consensus record it as the committee's.
    ///
    ///    **The key comes from the DKG, never from configuration.** The directory's only writer
    ///    is `FsCommand::Finalize`, which carries the public sharing a DKG or reshare produced;
    ///    there is no epoch → key list anywhere in this service, and a rotation is just another
    ///    `Finalize` in the log — no node is reconfigured, and nothing here has to be told about
    ///    the new epoch. The check is also deterministic by construction rather than by luck:
    ///    `Certify` and `Finalize` are commands in ONE totally-ordered log, so every replica
    ///    judges a certificate against exactly the directory the prefix before it produced. An
    ///    epoch the log has not finalized yet is unknown to every replica alike, so such a
    ///    certificate is rejected uniformly (and the seal, already applied, simply stays
    ///    uncertified until a later attempt);
    /// 4. the signature must verify under that key over the `v4` handle message rebuilt from
    ///    the RECORD (`attester`, `ctx`, `seal_id`, `count`, `f_fold`, `fs_epoch`) — so the
    ///    certificate can only ever be about facts this state machine established, never about
    ///    what a submitter said they were, and never about when it was processed.
    ///
    /// The pairing check costs ~1 ms and runs on every replica for every certified seal. That
    /// is the price of the certificate being replicated state rather than a serving node's
    /// private artefact — and it is what lets any replica serve it later, including after the
    /// pool epoch's shares are erased.
    async fn apply_certify(
        mut self,
        ctx: LoaderContext,
        pool_epoch: u32,
        seal_id: [u8; 32],
        group_key: [u8; 96],
        signature: [u8; 48],
        height: u64,
    ) -> Result<(Self, FsOutcome), FsFailure<Self>> {
        let record = match self.dedup.attempt_of(&ctx, pool_epoch, &seal_id).await {
            Ok(r) => r,
            Err(ApplyError::Rejected(d)) => {
                return Err(FsFailure::Rejected(self, FsRejection::Dedup(d)))
            }
            Err(ApplyError::Storage(e)) => return Err(FsFailure::Storage(e)),
        };
        let Some(record) = record else {
            return Err(FsFailure::Rejected(
                self,
                FsRejection::Dedup(DedupError::CertifyUnsealed { ctx }),
            ));
        };
        // Already certified: first write wins, and a second valid certificate is a no-op. Taken
        // BEFORE the key/signature checks so a duplicate stays a no-op even once the pool
        // epoch has aged out of the directory (an honest retry must not turn into a rejection).
        if record.certificate.is_some() {
            return dedup_step!(
                self,
                self.dedup
                    .apply_certify(
                        ctx,
                        pool_epoch,
                        seal_id,
                        SealCertificate {
                            group_key,
                            signature
                        },
                        height
                    )
                    .await
            );
        }
        let fs_epoch = pool_epoch;
        let known = self.mgmt.directory().pk_att(fs_epoch);
        let Some(known) = known else {
            return Err(FsFailure::Rejected(
                self,
                FsRejection::Dedup(DedupError::CertifyKeyMismatch { ctx, fs_epoch }),
            ));
        };
        if S::compress_key(&known) != group_key {
            return Err(FsFailure::Rejected(
                self,
                FsRejection::Dedup(DedupError::CertifyKeyMismatch { ctx, fs_epoch }),
            ));
        }
        let message = fp_core::handle_message(
            &record.attester,
            ctx.as_bytes(),
            &record.seal_id,
            record.count,
            &record.f_fold,
            record.fs_epoch,
        );
        if !S::verify_handle_bytes(&group_key, &message, &signature) {
            return Err(FsFailure::Rejected(
                self,
                FsRejection::Dedup(DedupError::CertifyInvalidSignature { ctx, fs_epoch }),
            ));
        }
        dedup_step!(
            self,
            self.dedup
                .apply_certify(
                    ctx,
                    pool_epoch,
                    seal_id,
                    SealCertificate {
                        group_key,
                        signature
                    },
                    height
                )
                .await
        )
    }

    /// The management half's transition, recording whether it actually MOVED so the next
    /// [`Self::sync`] knows whether a snapshot is owed. The management commands share this so a new
    /// management command cannot be added that mutates the half without marking it dirty.
    fn apply_mgmt(&mut self, cmd: Command<S>) -> Result<FsOutcome, FsApplyError> {
        match self.mgmt.apply(cmd) {
            Ok(changed) => {
                // Only an accepted-AND-changing transition owes a snapshot; a rejection never
                // mutates (every management reducer returns before its first write).
                self.mgmt_dirty |= changed == Changed::Yes;
                Ok(FsOutcome::Committee)
            }
            Err(e) => Err(FsApplyError::Rejected(FsRejection::Committee(e))),
        }
    }

    /// Apply a finalized block's commands in order at `height` — **THE** two-tier monadic
    /// fold (the applier in fp-consensus calls this; it keeps no fold of its own):
    ///
    /// * a **`Rejected`** outcome is a deterministic *value* — recorded in its command's slot
    ///   and the fold continues, because every node computes the identical rejection;
    /// * a **`Storage`** fault **halts** (returns `Err` early, the block is not fully
    ///   applied), so a local store failure never forks the replica — the caller must leave
    ///   the block un-acked; commands already applied re-apply idempotently on replay.
    ///
    /// Returns one `Result<FsOutcome, FsRejection>` per command, **positionally** (same
    /// length and order as `commands` — the caller zips them with its own command ids). The
    /// `Err` arm is always [`FsApplyError::Storage`]; the type keeps the two tiers in one
    /// vocabulary.
    ///
    /// Deliberately NOT part of this fold (the caller sequences them after it, exactly as
    /// before): [`Self::evict_expired`] — kept a separate call so the fold is purely the
    /// command fold and the applier's per-stage timing (`cmds_ms`/`evict_ms`/`sync_ms`)
    /// stays observable; folding it in would not change state ordering (eviction runs after
    /// the last command either way) — and [`Self::sync`], the durability point the marshal
    /// ack asserts.
    pub async fn apply_block(
        mut self,
        commands: impl IntoIterator<Item = FsCommand<S>>,
        height: u64,
        clock: BlockClock,
    ) -> Result<(Self, Vec<Result<FsOutcome, FsRejection>>), FsFailure<Self>> {
        let commands = commands.into_iter();
        let mut outcomes = Vec::with_capacity(commands.size_hint().0);
        for cmd in commands {
            // A rejection hands the state back, so the block keeps applying — that is the
            // whole reason the failure type carries it. A storage fault does not.
            match self.apply(cmd, height, clock).await {
                Ok((state, o)) => {
                    self = state;
                    outcomes.push(Ok(o));
                }
                Err(FsFailure::Rejected(state, r)) => {
                    self = state;
                    outcomes.push(Err(r));
                }
                Err(FsFailure::Storage(e)) => return Err(FsFailure::Storage(e)),
            }
        }
        Ok((self, outcomes))
    }

    // ── The read facade ─────────────────────────────────────────────────────────────
    // The applier (fp-consensus) is the sole owner of an `FsState`; these accessors are
    // its query surface (and the tests'), so the halves never leak out as fields.

    /// The canonical epoch directory (mgmt half) — what nodes / the gateway / the BDP read.
    pub fn directory(&self) -> &EpochDirectory<S> {
        self.mgmt.directory()
    }

    /// The consensus-agreed canonical qualified-log set for a DKG `round`, or `None` if not
    /// yet agreed (mgmt half).
    pub fn dkg_qualified(&self, round: u64) -> Option<&QualifiedLogs<S>> {
        self.mgmt.dkg_qualified(round)
    }

    /// The derived status of `epoch` on `day` (`None` if never finalized) — the directory's
    /// day-derived lifecycle read.
    pub fn epoch_status(&self, epoch: u32, day: u64) -> Option<EpochStatus> {
        self.mgmt.directory().status(epoch, day)
    }

    /// The derived status of **every** finalized epoch on `day` — the whole-map verdict the
    /// keyring lifecycle bridge polls.
    pub fn epoch_statuses(&self, day: u64) -> BTreeMap<u32, EpochStatus> {
        self.mgmt.directory().statuses(day)
    }

    /// Whether a destruction quorum has confirmed erasure of `epoch`'s key (mgmt half).
    pub fn is_destroyed(&self, epoch: u32) -> bool {
        self.mgmt.is_destroyed(epoch)
    }

    /// How many distinct nodes have confirmed erasure of `epoch` (mgmt half).
    pub fn ack_count(&self, epoch: u32) -> usize {
        self.mgmt.ack_count(epoch)
    }

    /// The committed dedup state root (`FR-12`/`FR-14`) — the consensus digest.
    pub fn committed_root(&self) -> [u8; 32] {
        self.dedup.committed_root()
    }

    /// Whether `(fs_epoch, F)` is claimed, and under which cursor (`FR-16` read).
    pub async fn is_claimed(
        &self,
        fs_epoch: u32,
        f: &[u8; 32],
    ) -> Result<Option<DedupValue>, FsApplyError> {
        self.dedup
            .is_claimed(fs_epoch, f)
            .await
            .map_err(FsApplyError::from)
    }

    /// The `(ctx, fs_epoch)` pool's current attempt, if any was proposed (`FR-16` read): the
    /// `Confirmed` one once settlement has chosen it, otherwise the latest proposal.
    pub async fn seal_of(
        &self,
        ctx: &LoaderContext,
        fs_epoch: u32,
    ) -> Result<Option<SealRecord>, FsApplyError> {
        self.dedup
            .seal_of(ctx, fs_epoch)
            .await
            .map_err(FsApplyError::from)
    }

    /// The attempt `seal_id`'s record at the `(ctx, fs_epoch)` pool, if it was proposed.
    pub async fn attempt_of(
        &self,
        ctx: &LoaderContext,
        fs_epoch: u32,
        seal_id: &[u8; 32],
    ) -> Result<Option<SealRecord>, FsApplyError> {
        self.dedup
            .attempt_of(ctx, fs_epoch, seal_id)
            .await
            .map_err(FsApplyError::from)
    }

    /// The `(ctx, fs_epoch)` pool's accumulator digest + first-claim count + honesty flag
    /// (dedup half — Phase 7's per-pool read model, what the applier's `PoolSum` ingress read
    /// serves beside [`Self::committed_root`]). `None` when the bucket is not live or holds no
    /// visible pool for the cursor; see `DedupState::pool_sum` for the unsound-recovery caveat
    /// (an invisible pre-restart pool answers `None`, and the seal path refuses instead of
    /// consulting this read).
    pub fn pool_sum(&self, ctx: &LoaderContext, fs_epoch: u32) -> Option<PoolSum> {
        self.dedup.pool_sum(ctx, fs_epoch)
    }

    /// The highest finalized height applied so far (dedup half's cursor — every block passes
    /// through it, so it is the block cursor).
    pub fn applied_height(&self) -> u64 {
        self.dedup.applied_height()
    }

    /// Auto-eviction (`ST-6`): drop every live claim/seal bucket past its retention window
    /// on consensus day `day` (the applying block's timestamp through the deployment
    /// calendar). The applier calls this after a block's command fold (see
    /// [`Self::apply_block`]) and before [`Self::sync`]. Returns the evicted claim
    /// buckets; an `Err` is always a `Storage` fault (halt, never fork).
    pub async fn evict_expired(
        mut self,
        height: u64,
        day: u64,
    ) -> Result<(Self, Vec<u32>), FsFailure<Self>> {
        match self.dedup.evict_expired(height, day).await {
            Ok((dedup, evicted)) => {
                self.dedup = dedup;
                Ok((self, evicted))
            }
            Err(ApplyFailure::Rejected(dedup, r)) => {
                self.dedup = dedup;
                Err(FsFailure::Rejected(self, FsRejection::Dedup(r)))
            }
            Err(ApplyFailure::Storage(e)) => Err(FsFailure::Storage(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dedup::{ClaimEntry, LoaderContext};
    use crate::management::dkg::{DealtKey, LocalCommittee};
    use commonware_codec::Encode as _;
    use commonware_cryptography::Signer;
    use commonware_math::algebra::Random as _;
    use commonware_runtime::{deterministic, Metrics as _, Runner, Storage as _, Supervisor};
    use fp_core::{ed25519, IdentityPublic, PsoFpV1};
    use rand::{rngs::StdRng, SeedableRng};

    type Store = FsState<PsoFpV1, deterministic::Context>;

    /// Test handle that owns the state across the consuming API — the fs-half counterpart of
    /// the dedup tests' handle, and for the same reason: the mutating methods take `self` so
    /// a storage fault destroys the state, which is right for the node and would otherwise
    /// mean rebinding at every call site here. Reads reach the state through `Deref`.
    struct St(Option<Store>);

    impl core::ops::Deref for St {
        type Target = Store;
        fn deref(&self) -> &Store {
            self.0
                .as_ref()
                .expect("the state is only absent after a storage fault")
        }
    }

    impl core::ops::DerefMut for St {
        fn deref_mut(&mut self) -> &mut Store {
            self.0
                .as_mut()
                .expect("the state is only absent after a storage fault")
        }
    }

    impl St {
        fn take(&mut self) -> Store {
            self.0
                .take()
                .expect("the state is only absent after a storage fault")
        }

        async fn apply(
            &mut self,
            cmd: FsCommand<PsoFpV1>,
            height: u64,
            clock: BlockClock,
        ) -> Result<FsOutcome, FsApplyError> {
            match self.take().apply(cmd, height, clock).await {
                Ok((state, out)) => {
                    self.0 = Some(state);
                    Ok(out)
                }
                Err(ApplyFailure::Rejected(state, r)) => {
                    self.0 = Some(state);
                    Err(FsApplyError::Rejected(r))
                }
                Err(ApplyFailure::Storage(e)) => Err(FsApplyError::Storage(e)),
            }
        }

        async fn apply_block(
            &mut self,
            commands: impl IntoIterator<Item = FsCommand<PsoFpV1>>,
            height: u64,
            clock: BlockClock,
        ) -> Result<Vec<Result<FsOutcome, FsRejection>>, FsApplyError> {
            match self.take().apply_block(commands, height, clock).await {
                Ok((state, out)) => {
                    self.0 = Some(state);
                    Ok(out)
                }
                Err(ApplyFailure::Rejected(state, r)) => {
                    self.0 = Some(state);
                    Err(FsApplyError::Rejected(r))
                }
                Err(ApplyFailure::Storage(e)) => Err(FsApplyError::Storage(e)),
            }
        }

        async fn sync(&mut self) -> Result<(), FsApplyError> {
            match self.take().sync().await {
                Ok(state) => {
                    self.0 = Some(state);
                    Ok(())
                }
                Err(e) => Err(e.into()),
            }
        }
    }

    /// The block clock of a test timestamp (legacy 1 s/height fixtures: heights double as
    /// seconds-since-genesis under the production calendar).
    const fn day_at(now_secs: u64) -> BlockClock {
        BlockClock {
            day: now_secs / fp_canonical::SECS_PER_DAY,
        }
    }

    fn cfg(tag: &'static str) -> DedupConfig {
        DedupConfig::new(tag)
    }
    fn ctx(n: u8) -> LoaderContext {
        LoaderContext::new([n; 32])
    }
    /// The attester address + attempt id a `Seal` command carries. The state machine never
    /// verifies them (the front door did, before submitting) — it only records them — so any
    /// fixed pair serves here.
    const ATTESTER: [u8; 20] = [0xA7; 20];
    const SEAL_ID: [u8; 32] = [0x5D; 32];
    /// Open + recover a state over a fresh store: nothing has ever been acked, so the block
    /// source resumes at height 0.
    async fn open(context: deterministic::Context, tag: &'static str) -> St {
        St(Some(
            Store::open(context, cfg(tag))
                .await
                .unwrap()
                .recover(0)
                .await
                .unwrap(),
        ))
    }
    fn dealt(seed: u64) -> DealtKey<PsoFpV1> {
        let mut rng = StdRng::seed_from_u64(seed);
        LocalCommittee::<PsoFpV1>::generate(&mut rng, b"fp-state-fs", 5)
            .unwrap()
            .dealt_key()
    }
    fn members_of(d: &DealtKey<PsoFpV1>) -> Vec<(u32, String, IdentityPublic<PsoFpV1>)> {
        d.shares
            .iter()
            .map(|s| {
                let key = ed25519::PrivateKey::random(StdRng::seed_from_u64(s.index.get() as u64))
                    .public_key();
                (s.index.get(), format!("n{}:0", s.index.get()), key)
            })
            .collect()
    }
    fn finalize(d: &DealtKey<PsoFpV1>) -> FsCommand<PsoFpV1> {
        FsCommand::Finalize {
            epoch: 0,
            generation: 0,
            opens_day: 0,
            expires_day: 27,
            sharing: d.sharing.clone(),
            att_sharing: d.att_sharing.clone(),
            members: members_of(d),
        }
    }
    fn claim(f: u8) -> FsCommand<PsoFpV1> {
        FsCommand::ClaimBatch {
            fs_epoch: 0,
            claims: vec![ClaimEntry::new([f; 32], ctx(9))],
        }
    }

    /// A committee signature over `ctx`'s sealed record under `d`'s key, with `t` shares — the
    /// artefact the serving node gathers over the wire, produced directly here.
    fn certificate_for(
        d: &DealtKey<PsoFpV1>,
        record: &SealRecord,
        ctx: &LoaderContext,
        fs_epoch: u32,
    ) -> ([u8; 96], [u8; 48]) {
        let message = fp_core::handle_message(
            &record.attester,
            ctx.as_bytes(),
            &record.seal_id,
            record.count,
            &record.f_fold,
            fs_epoch,
        );
        let need = d.att_sharing.required() as usize;
        let parts: Vec<_> = d.att_shares[..need]
            .iter()
            .map(|sh| PsoFpV1::sign_handle_partial(sh, &message))
            .collect();
        let sig = PsoFpV1::combine_handle(&d.att_sharing, &parts).expect("combine");
        (
            PsoFpV1::compress_key(d.att_sharing.public())
                .try_into()
                .expect("96-byte G2"),
            PsoFpV1::compress(&sig).try_into().expect("48-byte G1"),
        )
    }

    /// Seal `ctx(9)` after one claim and return its record — the fixture every `Certify` case
    /// starts from.
    async fn sealed(s: &mut St, d: &DealtKey<PsoFpV1>) -> SealRecord {
        s.apply(finalize(d), 1, day_at(1)).await.unwrap();
        s.apply(claim(1), 1, day_at(1)).await.unwrap();
        let fold = s.pool_sum(&ctx(9), 0).expect("the claimed pool").sum;
        let cmd = FsCommand::Seal {
            ctx: ctx(9),
            fs_epoch: 0,
            count: 1,
            f_fold: fold,
            attester: ATTESTER,
            seal_id: SEAL_ID,
        };
        match s.apply(cmd, 2, day_at(2)).await {
            Ok(FsOutcome::Dedup(ApplyResult::Sealed(h))) => h.record,
            other => panic!("expected a sealed record, got {:?}", other.is_ok()),
        }
    }

    /// The happy path: a valid certificate lands ON THE RECORD, so any replica's read serves
    /// it — and a second valid one is an idempotent no-op (first write wins), not an error.
    #[test]
    fn certify_stores_the_committee_statement_and_is_idempotent() {
        deterministic::Runner::default().start(|context| async move {
            let d = dealt(0xA1);
            let mut s = open(context.child("c1"), "c1").await;
            let record = sealed(&mut s, &d).await;
            assert!(
                record.certificate.is_none(),
                "a fresh seal carries no certificate"
            );

            let (group_key, signature) = certificate_for(&d, &record, &ctx(9), 0);
            let cmd = FsCommand::Certify {
                ctx: ctx(9),
                pool_epoch: 0,
                seal_id: SEAL_ID,
                group_key,
                signature,
            };
            assert!(matches!(
                s.apply(cmd.clone(), 3, day_at(3)).await,
                Ok(FsOutcome::Dedup(ApplyResult::Sealed(_)))
            ));

            let stored = s
                .seal_of(&ctx(9), 0)
                .await
                .unwrap()
                .expect("sealed")
                .certificate
                .expect("certified");
            assert_eq!(stored.group_key, group_key);
            assert_eq!(stored.signature, signature);

            // The replay a lost `SealBatch` response provokes: applied again, changing nothing.
            s.apply(cmd, 4, day_at(4))
                .await
                .expect("a duplicate certificate is a no-op");
            assert_eq!(
                s.seal_of(&ctx(9), 0)
                    .await
                    .unwrap()
                    .unwrap()
                    .certificate
                    .unwrap()
                    .signature,
                signature,
                "the record keeps its ORIGINAL certificate"
            );
        });
    }

    /// Each attempt carries its own certificate: a second attempt over the grown pool is
    /// certified on its own record, the first attempt keeps the statement made about it, and the
    /// pool head — a copy of the latest attempt — is certified with the attempt it copies. A
    /// certificate over one attempt does not verify against another.
    #[test]
    fn each_attempt_is_certified_on_its_own_record() {
        deterministic::Runner::default().start(|context| async move {
            const RETRY_ID: [u8; 32] = [0x5E; 32];
            let d = dealt(0xA4);
            let mut s = open(context.child("c5"), "c5").await;
            let first = sealed(&mut s, &d).await;
            let certify = |seal_id, record: &SealRecord| {
                let (group_key, signature) = certificate_for(&d, record, &ctx(9), 0);
                FsCommand::Certify {
                    ctx: ctx(9),
                    pool_epoch: 0,
                    seal_id,
                    group_key,
                    signature,
                }
            };
            s.apply(certify(SEAL_ID, &first), 3, day_at(3))
                .await
                .unwrap();

            s.apply(claim(2), 4, day_at(4)).await.unwrap();
            let fold = s.pool_sum(&ctx(9), 0).expect("the claimed pool").sum;
            let retry = FsCommand::Seal {
                ctx: ctx(9),
                fs_epoch: 0,
                count: 2,
                f_fold: fold,
                attester: ATTESTER,
                seal_id: RETRY_ID,
            };
            let second = match s.apply(retry, 5, day_at(5)).await {
                Ok(FsOutcome::Dedup(ApplyResult::Sealed(h))) => h.record,
                other => panic!("expected the new attempt, got {:?}", other.is_ok()),
            };
            assert!(
                second.certificate.is_none(),
                "a new attempt starts uncertified"
            );

            // The first attempt's statement does not certify the second.
            let (group_key, first_sig) = certificate_for(&d, &first, &ctx(9), 0);
            let crossed = FsCommand::Certify {
                ctx: ctx(9),
                pool_epoch: 0,
                seal_id: RETRY_ID,
                group_key,
                signature: first_sig,
            };
            assert!(
                matches!(
                    s.apply(crossed, 6, day_at(6)).await,
                    Err(FsApplyError::Rejected(FsRejection::Dedup(
                        DedupError::CertifyInvalidSignature { .. }
                    )))
                ),
                "a statement about one attempt must not certify another"
            );

            s.apply(certify(RETRY_ID, &second), 7, day_at(7))
                .await
                .unwrap();
            let (_, second_sig) = certificate_for(&d, &second, &ctx(9), 0);
            let cert_of = |r: Option<SealRecord>| r.unwrap().certificate.unwrap().signature;
            assert_eq!(
                cert_of(s.attempt_of(&ctx(9), 0, &SEAL_ID).await.unwrap()),
                first_sig,
                "the first attempt keeps its own statement"
            );
            assert_eq!(
                cert_of(s.attempt_of(&ctx(9), 0, &RETRY_ID).await.unwrap()),
                second_sig
            );
            assert_eq!(
                cert_of(s.seal_of(&ctx(9), 0).await.unwrap()),
                second_sig,
                "the head is certified with the attempt it copies"
            );
        });
    }

    /// The three ways a `Certify` is refused, each a deterministic rejection value: an unsealed
    /// cursor, a signature that does not verify, and a `group_key` that is not the committee's
    /// for the pool epoch. The last is the load-bearing one — a signature verifies under
    /// whatever key is offered with it, so without the directory check any party could sign the
    /// handle under a key of its own and have consensus store it as the committee's.
    #[test]
    fn certify_refuses_an_unsealed_cursor_a_bad_signature_and_a_foreign_key() {
        deterministic::Runner::default().start(|context| async move {
            let d = dealt(0xA1);
            let mut s = open(context.child("c2"), "c2").await;
            let record = sealed(&mut s, &d).await;
            let (group_key, signature) = certificate_for(&d, &record, &ctx(9), 0);

            let unsealed = FsCommand::Certify {
                ctx: ctx(8),
                pool_epoch: 0,
                seal_id: SEAL_ID,
                group_key,
                signature,
            };
            assert!(
                matches!(
                    s.apply(unsealed, 3, day_at(3)).await,
                    Err(FsApplyError::Rejected(FsRejection::Dedup(
                        DedupError::CertifyUnsealed { .. }
                    )))
                ),
                "an unsealed cursor has no handle message to have been signed"
            );

            // A signature over a DIFFERENT batch's contents: the same committee, the same
            // cursor, the same epoch — only the count the message binds differs. It must fail,
            // which is the whole point of the handle binding the record's contents.
            let other = SealRecord {
                count: record.count + 1,
                ..record
            };
            let (_, wrong_contents) = certificate_for(&d, &other, &ctx(9), 0);
            let bad = FsCommand::Certify {
                ctx: ctx(9),
                pool_epoch: 0,
                seal_id: SEAL_ID,
                group_key,
                signature: wrong_contents,
            };
            assert!(
                matches!(
                    s.apply(bad, 3, day_at(3)).await,
                    Err(FsApplyError::Rejected(FsRejection::Dedup(
                        DedupError::CertifyInvalidSignature { .. }
                    )))
                ),
                "a signature over other contents must not certify this record"
            );

            // A well-formed certificate under a committee consensus never finalized.
            let foreign = dealt(0xB2);
            let (foreign_key, foreign_sig) = certificate_for(&foreign, &record, &ctx(9), 0);
            let usurper = FsCommand::Certify {
                ctx: ctx(9),
                pool_epoch: 0,
                seal_id: SEAL_ID,
                group_key: foreign_key,
                signature: foreign_sig,
            };
            assert!(
                matches!(
                    s.apply(usurper, 3, day_at(3)).await,
                    Err(FsApplyError::Rejected(FsRejection::Dedup(
                        DedupError::CertifyKeyMismatch { .. }
                    )))
                ),
                "only the key the directory holds for the epoch may certify"
            );

            assert!(
                s.seal_of(&ctx(9), 0)
                    .await
                    .unwrap()
                    .unwrap()
                    .certificate
                    .is_none(),
                "no rejected certificate touched the record"
            );
        });
    }

    /// A pool whose own epoch the directory has never finalized has no key to certify it
    /// under: a `Certify` for that pool is refused as a key mismatch, whatever key and
    /// signature it offers, and the record stays uncertified.
    #[test]
    fn certify_refuses_a_pool_whose_epoch_the_directory_does_not_hold() {
        deterministic::Runner::default().start(|context| async move {
            let d = dealt(0xA5);
            let mut s = open(context.child("c6"), "c6").await;
            // Claimed and sealed with no `Finalize` applied: the directory holds no epoch.
            s.apply(claim(1), 1, day_at(1)).await.unwrap();
            let fold = s.pool_sum(&ctx(9), 0).expect("the claimed pool").sum;
            let seal = FsCommand::Seal {
                ctx: ctx(9),
                fs_epoch: 0,
                count: 1,
                f_fold: fold,
                attester: ATTESTER,
                seal_id: SEAL_ID,
            };
            let record = match s.apply(seal, 2, day_at(2)).await {
                Ok(FsOutcome::Dedup(ApplyResult::Sealed(h))) => h.record,
                other => panic!("expected a sealed record, got {:?}", other.is_ok()),
            };

            // A certificate that verifies under the key it carries, over the right message.
            let (group_key, signature) = certificate_for(&d, &record, &ctx(9), 0);
            let cmd = FsCommand::Certify {
                ctx: ctx(9),
                pool_epoch: 0,
                seal_id: SEAL_ID,
                group_key,
                signature,
            };
            assert!(matches!(
                s.apply(cmd, 3, day_at(3)).await,
                Err(FsApplyError::Rejected(FsRejection::Dedup(
                    DedupError::CertifyKeyMismatch { fs_epoch: 0, .. }
                )))
            ));
            assert!(
                s.seal_of(&ctx(9), 0)
                    .await
                    .unwrap()
                    .unwrap()
                    .certificate
                    .is_none(),
                "the refused certificate did not touch the record"
            );
        });
    }

    /// Each pool is certified under its OWN epoch's key: a batch pooled under epoch 0 is not
    /// certified by epoch 1's committee, even once epoch 1 is finalized and its key is the one
    /// in the directory — that would be a second statement about the batch under a key that did
    /// not exist when its claims were made. The command names no signing epoch, so the apply
    /// judges the key against the pool epoch's, and the certificate stored is that epoch's.
    #[test]
    fn a_pool_is_certified_under_its_own_epochs_key() {
        deterministic::Runner::default().start(|context| async move {
            let pool_committee = dealt(0xA1);
            let later_committee = dealt(0xC3);
            let mut s = open(context.child("c3"), "c3").await;
            let record = sealed(&mut s, &pool_committee).await;
            assert_eq!(record.fs_epoch, 0, "the claims were pooled under epoch 0");

            // Epoch 1 is finalized with a DIFFERENT key — a rollover the seal outlived.
            let rollover = FsCommand::Finalize {
                epoch: 1,
                generation: 0,
                opens_day: 0,
                expires_day: 27,
                sharing: later_committee.sharing.clone(),
                att_sharing: later_committee.att_sharing.clone(),
                members: members_of(&later_committee),
            };
            s.apply(rollover, 3, day_at(3)).await.unwrap();

            // Epoch 1's key over a message naming epoch 1: valid under the directory's key for
            // epoch 1, and still refused, because epoch 1 is not the pool.
            let (group_key, signature) = certificate_for(&later_committee, &record, &ctx(9), 1);
            let cmd = FsCommand::Certify {
                ctx: ctx(9),
                pool_epoch: 0,
                seal_id: SEAL_ID,
                group_key,
                signature,
            };
            assert!(matches!(
                s.apply(cmd, 4, day_at(4)).await,
                Err(FsApplyError::Rejected(FsRejection::Dedup(
                    DedupError::CertifyKeyMismatch { fs_epoch: 0, .. }
                )))
            ));
            assert!(
                s.seal_of(&ctx(9), 0)
                    .await
                    .unwrap()
                    .unwrap()
                    .certificate
                    .is_none(),
                "the refused certificate did not touch the record"
            );

            // The pool's own epoch certifies it.
            let (group_key, signature) = certificate_for(&pool_committee, &record, &ctx(9), 0);
            let cmd = FsCommand::Certify {
                ctx: ctx(9),
                pool_epoch: 0,
                seal_id: SEAL_ID,
                group_key,
                signature,
            };
            s.apply(cmd, 5, day_at(5))
                .await
                .expect("the pool's own epoch certifies it");
            let stored = s.seal_of(&ctx(9), 0).await.unwrap().unwrap();
            let pool_key = s.mgmt.directory().pk_att(stored.fs_epoch).expect("epoch 0");
            assert_eq!(
                stored.certificate.unwrap().group_key.as_slice(),
                PsoFpV1::compress_key(&pool_key).as_slice(),
                "the stored certificate is under the pool epoch's key"
            );
        });
    }

    /// A mixed log mutates BOTH halves and returns the right outcome per command.
    #[test]
    fn mixed_log_touches_both_halves() {
        deterministic::Runner::default().start(|context| async move {
            let d = dealt(0xA1);
            let mut s = open(context.child("a"), "a").await;

            assert!(matches!(
                s.apply(finalize(&d), 1, day_at(1)).await,
                Ok(FsOutcome::Committee)
            ));
            let agr = FsCommand::AgreeQualifiedLogs {
                round: 0,
                qualified: d.members.iter().map(|id| (id.clone(), [7u8; 32])).collect(),
            };
            assert!(matches!(
                s.apply(agr, 1, day_at(1)).await,
                Ok(FsOutcome::Committee)
            ));
            assert!(matches!(
                s.apply(claim(1), 1, day_at(1)).await,
                Ok(FsOutcome::Dedup(ApplyResult::Claims(_)))
            ));

            // mgmt half mutated (directory has epoch 0, DKG round 0 agreed).
            assert_eq!(
                s.mgmt.directory().get(0, 0).unwrap().pk_e,
                *d.sharing.public()
            );
            assert!(s.mgmt.dkg_qualified(0).is_some());
            // dedup half mutated (F claimed, root non-empty).
            assert!(s.dedup.is_claimed(0, &[1; 32]).await.unwrap().is_some());
            assert_ne!(s.dedup.committed_root(), [0u8; 32]);
        });
    }

    /// The `pool_sum` facade read (Phase 7's per-pool read model, beside `committed_root`):
    /// visible after claims, absent for a foreign cursor/bucket, and a `Seal` whose bindings
    /// fail is a deterministic REJECTION VALUE through `apply_block` — replay-convergent,
    /// never a `Storage` halt.
    #[test]
    fn pool_sum_reads_through_the_facade_and_seal_bindings_reject_as_values() {
        deterministic::Runner::default().start(|context| async move {
            let mut s = open(context.child("ps"), "ps").await;
            s.apply(claim(1), 1, day_at(1)).await.unwrap();
            s.apply(claim(2), 2, day_at(2)).await.unwrap();

            let p = s
                .pool_sum(&ctx(9), 0)
                .expect("the claimed pool is readable");
            assert_eq!((p.fs_epoch, p.count, p.sound), (0, 2, true));
            assert_ne!(
                p.sum, [0u8; 32],
                "two claims folded into the pool accumulator"
            );
            assert!(
                s.pool_sum(&ctx(8), 0).is_none(),
                "a foreign cursor holds no pool"
            );
            assert!(
                s.pool_sum(&ctx(9), 1).is_none(),
                "a non-live bucket holds none"
            );

            // A binding failure is a value in the block fold (slot-positional), not a halt.
            let bad = FsCommand::Seal {
                ctx: ctx(9),
                fs_epoch: 0,
                count: 5,
                f_fold: [0; 32],
                attester: ATTESTER,
                seal_id: SEAL_ID,
            };
            let outcomes = s
                .apply_block(vec![bad], 3, day_at(3))
                .await
                .expect("no storage fault");
            assert!(
                matches!(
                    outcomes.as_slice(),
                    [Err(FsRejection::Dedup(DedupError::SealCountMismatch {
                        declared: 5,
                        counted: 2,
                        ..
                    }))]
                ),
                "a failed binding is a deterministic rejection value in its command slot"
            );

            // The correctly-bound seal (count == the pool's 2, fold == the pool's own) passes
            // every binding. The fold is read back from the pool rather than restated, since this
            // test's subject is the facade read and the reject-as-value discipline.
            let good = FsCommand::Seal {
                ctx: ctx(9),
                fs_epoch: 0,
                count: 2,
                f_fold: p.sum,
                attester: ATTESTER,
                seal_id: SEAL_ID,
            };
            assert!(matches!(
                s.apply(good, 4, day_at(4)).await,
                Ok(FsOutcome::Dedup(ApplyResult::Sealed(_)))
            ));
        });
    }

    /// Determinism ⇒ convergence: the same ordered log yields the same directory + the
    /// same `committed_root` on two independent states.
    #[test]
    fn same_log_converges() {
        deterministic::Runner::default().start(|context| async move {
            let d = dealt(0xA1);
            let mut s1 = open(context.child("s1"), "s1").await;
            let mut s2 = open(context.child("s2"), "s2").await;
            for s in [&mut s1, &mut s2] {
                s.apply(finalize(&d), 1, day_at(1)).await.unwrap();
                s.apply(claim(1), 1, day_at(1)).await.unwrap();
                s.apply(claim(2), 1, day_at(1)).await.unwrap();
            }
            assert_eq!(s1.dedup.committed_root(), s2.dedup.committed_root());
            assert_eq!(
                s1.mgmt.directory().get(0, 0).unwrap().pk_e,
                s2.mgmt.directory().get(0, 0).unwrap().pk_e
            );
        });
    }

    /// `FsState::open_with_keep_generations` threads a non-default `N` into the mgmt directory, so a
    /// reshare chain (successive `Finalize` generations of the SAME `PK_e`) retains exactly `N`
    /// generations in the FS state's directory — the directory half of the three aligned windows.
    #[test]
    fn with_keep_generations_threads_into_directory() {
        deterministic::Runner::default().start(|context| async move {
            let d = dealt(0xA1);
            // N = 2: keep exactly the last 2 reshare generations of epoch 0.
            let mut s = St(Some(
                Store::open_with_keep_generations(
                    context.child("k2"),
                    cfg("k2"),
                    2,
                    Calendar::production(0),
                )
                .await
                .unwrap()
                .recover(0)
                .await
                .unwrap(),
            ));
            for g in 0..4u32 {
                s.apply(
                    FsCommand::Finalize {
                        epoch: 0,
                        generation: g,
                        opens_day: 0,
                        expires_day: 27,
                        sharing: d.sharing.clone(),
                        att_sharing: d.att_sharing.clone(), // same PK_e each generation → no split-brain
                        members: members_of(&d),
                    },
                    1,
                    day_at(1),
                )
                .await
                .unwrap();
            }
            assert_eq!(
                s.mgmt.directory().list_generations(0),
                vec![2, 3],
                "FsState directory retains exactly N=2 generations"
            );
            assert_eq!(s.mgmt.directory().latest_generation(0), Some(3));
        });
    }

    /// **The bar for the management half's durability: after a restart the node must still
    /// SERVE what it served before.** Not "restore returned Ok" — the same directory record
    /// (`PK_e`, members with their re-derived `Y_i`, endpoints, p2p keys, window, sharing), the
    /// same derived status (so the Pending→Live promotion the lifecycle bridge polls still
    /// resolves), the same DKG agreement and the same destruction bookkeeping.
    ///
    /// The management half is NOT in the consensus digest (`marshal`'s root is
    /// `dedup.committed_root()`), so a lost directory does not fork — it silently stops the node
    /// from answering `GetEpoch` / promoting the epoch / gathering with its own `PK_e`. Only a
    /// content assertion catches that.
    #[test]
    fn restart_serves_the_same_directory() {
        deterministic::Runner::default().start(|context| async move {
            let d = dealt(0xA1);
            let quorum = 4; // N3f1 quorum of n=5
            let (pk_e, members, status, qualified, gens) = {
                let mut s = open(context.child("d1"), "dur").await;
                s.apply(finalize(&d), 1, day_at(1)).await.unwrap();
                s.apply(
                    FsCommand::AgreeQualifiedLogs {
                        round: 3,
                        qualified: d.members.iter().map(|id| (id.clone(), [7u8; 32])).collect(),
                    },
                    1,
                    day_at(1),
                )
                .await
                .unwrap();
                for share in d.shares.iter().take(quorum) {
                    s.apply(
                        FsCommand::DestructionAck {
                            epoch: 0,
                            node_id: share.index.get(),
                        },
                        1,
                        day_at(1),
                    )
                    .await
                    .unwrap();
                }
                s.apply(claim(1), 1, day_at(1)).await.unwrap();
                s.sync().await.unwrap();

                let info = s
                    .mgmt
                    .directory()
                    .get(0, 0)
                    .expect("served before the restart");
                assert!(
                    s.mgmt.is_destroyed(0),
                    "quorum acks destroyed epoch 0 pre-restart"
                );
                assert_eq!(s.mgmt.ack_count(0), quorum);
                (
                    info.pk_e,
                    info.members.clone(),
                    info.status,
                    s.mgmt
                        .dkg_qualified(3)
                        .cloned()
                        .expect("agreed pre-restart"),
                    s.mgmt.directory().list_generations(0),
                )
            }; // drop: the "crash"

            // Restart at a NON-ZERO resume height: marshal acked the block above and will never
            // re-deliver it, so nothing but the snapshot can bring the directory back.
            let s = St(Some(
                Store::open(context.child("d2"), cfg("dur"))
                    .await
                    .unwrap()
                    .recover(2)
                    .await
                    .unwrap(),
            ));

            let info = s
                .mgmt
                .directory()
                .get(0, 0)
                .expect("the directory must still serve epoch 0");
            assert_eq!(info.pk_e, pk_e, "same PK_e");
            assert_eq!(
                info.status, status,
                "same derived status (Pending→Live still resolvable)"
            );
            assert_eq!(info.opens_day, 0);
            assert_eq!(info.expires_day, 27);
            assert_eq!(
                *info.sharing.public(),
                pk_e,
                "the served sharing is the finalized one"
            );
            assert_eq!(info.members.len(), members.len());
            for (before, after) in members.iter().zip(&info.members) {
                assert_eq!(before.node_id, after.node_id);
                assert_eq!(before.endpoint, after.endpoint);
                assert_eq!(before.p2p_key, after.p2p_key);
                assert_eq!(
                    before.verification_key.encode(),
                    after.verification_key.encode(),
                    "Y_i must come back identical (re-derived from the restored sharing)"
                );
            }
            assert_eq!(s.mgmt.directory().list_generations(0), gens);
            assert_eq!(
                s.mgmt.dkg_qualified(3),
                Some(&qualified),
                "the DKG agreement survives"
            );
            assert_eq!(s.mgmt.ack_count(0), quorum, "the ack tally survives");
            assert!(s.mgmt.is_destroyed(0), "the destroyed marker survives");
            // The dedup half is unchanged by all this.
            assert!(s.dedup.is_claimed(0, &[1; 32]).await.unwrap().is_some());
        });
    }

    /// The cost argument this whole design rests on: a block that does not move the management
    /// half must not write its snapshot. Asserted on the WRITE COUNT (not on timing), plus the
    /// metadata store's own rewrite counter — a snapshot write is a variable-length value, so it
    /// leaves `Metadata`'s cheap in-place branch, and doing that per block is exactly the
    /// regression the fixed-width `BucketMeta` exists to avoid.
    #[test]
    fn the_management_half_costs_nothing_per_block_when_it_does_not_move() {
        deterministic::Runner::default().start(|context| async move {
            fn metric(dump: &str, name: &str) -> u64 {
                dump.lines()
                    .find(|l| l.starts_with(name) && !l.starts_with("# "))
                    .and_then(|l| l.rsplit(' ').next())
                    .and_then(|v| v.parse().ok())
                    .unwrap_or_else(|| panic!("metric {name} missing from:\n{dump}"))
            }
            let d = dealt(0xA1);
            let metrics = &context;
            let mut s = open(context.child("pb"), "pb").await;

            // The first commit always writes a snapshot (even an empty one), so that a later
            // "absent" is unambiguous evidence of loss rather than of a fresh store.
            s.sync().await.unwrap();
            assert_eq!(
                s.mgmt_writes(),
                1,
                "the first commit writes a snapshot unconditionally"
            );

            // A mgmt command that MOVES the half → exactly one more snapshot.
            s.apply(finalize(&d), 1, day_at(1)).await.unwrap();
            s.sync().await.unwrap();
            assert_eq!(s.mgmt_writes(), 2);

            // The three idempotent arms + a rejection: accepted (or refused) with no mutation, so
            // no snapshot is owed by any of them.
            s.apply(finalize(&d), 2, day_at(2)).await.unwrap(); // identical re-Finalize
            let agr = FsCommand::AgreeQualifiedLogs {
                round: 0,
                qualified: d.members.iter().map(|id| (id.clone(), [7u8; 32])).collect(),
            };
            s.apply(agr.clone(), 2, day_at(2)).await.unwrap();
            s.sync().await.unwrap(); // the agreement DID move the half
            let after_agreement = s.mgmt_writes();
            assert_eq!(after_agreement, 3);
            s.apply(agr, 3, day_at(3)).await.unwrap(); // re-agreement of the same set
            s.apply(
                FsCommand::DestructionAck {
                    epoch: 0,
                    node_id: 1,
                },
                3,
                day_at(3),
            )
            .await
            .unwrap();
            s.sync().await.unwrap(); // the first ack DID move the half
            let after_ack = s.mgmt_writes();
            assert_eq!(after_ack, 4);
            s.apply(
                FsCommand::DestructionAck {
                    epoch: 0,
                    node_id: 1,
                },
                4,
                day_at(4),
            )
            .await
            .unwrap(); // duplicate
            let split_brain = finalize(&dealt(0xB2)); // rejected: never mutates
            assert!(s.apply(split_brain, 4, day_at(4)).await.is_err());
            s.sync().await.unwrap();
            assert_eq!(
                s.mgmt_writes(),
                after_ack,
                "an idempotent re-Finalize / re-agreement / duplicate ack and a rejection must \
                 each write NOTHING"
            );

            // Steady state: claim-only and heartbeat blocks. Zero snapshot writes, and the
            // checkpoint commit stays on the in-place-overwrite branch throughout. The baseline is
            // taken once the epoch-0 bucket key exists in BOTH metadata blobs — introducing a key
            // reorders the keyspace and legitimately rewrites, twice (as the dedup half's own
            // in-place test documents).
            s.apply(claim(5), 5, day_at(5)).await.unwrap();
            s.sync().await.unwrap();
            s.sync().await.unwrap();
            let rewrites = metric(&metrics.encode(), "pb_dedup_ckpt_sync_rewrites_total");
            let before = s.mgmt_writes();
            for h in 6..=12u64 {
                if h % 2 == 0 {
                    s.apply(claim(h as u8), h, day_at(h)).await.unwrap();
                }
                s.sync().await.unwrap();
            }
            assert_eq!(
                s.mgmt_writes(),
                before,
                "claim-only and empty blocks write no snapshot"
            );
            assert_eq!(
                metric(&metrics.encode(), "pb_dedup_ckpt_sync_rewrites_total"),
                rewrites,
                "a stable key set must keep the per-block commit on its in-place branch"
            );
        });
    }

    /// ONE atomic commit means the two halves can never disagree about which height they hold.
    /// A crash after the freezer fsyncs but BEFORE the metadata commit must rewind BOTH halves to
    /// the last committed height — not the dedup half only — and the replay of that un-acked block
    /// (which consensus performs, since it was never acked) must land in exactly the same place as
    /// an uncrashed run.
    #[test]
    fn a_crash_before_the_commit_rewinds_both_halves_together() {
        deterministic::Runner::default().start(|context| async move {
            let d = dealt(0xA1);
            let gen1 = |g: u32| FsCommand::Finalize {
                epoch: 0,
                generation: g,
                opens_day: 0,
                expires_day: 27,
                sharing: d.sharing.clone(), att_sharing: d.att_sharing.clone(), // same PK_e ⇒ a legitimate new generation
                members: members_of(&d),
            };

            // Uncrashed reference: two committed heights.
            let reference_root = {
                let mut a = open(context.child("at1"), "at_ref").await;
                a.apply(gen1(0), 1, day_at(1)).await.unwrap();
                a.apply(claim(1), 1, day_at(1)).await.unwrap();
                a.sync().await.unwrap();
                a.apply(gen1(1), 2, day_at(2)).await.unwrap();
                a.apply(claim(2), 2, day_at(2)).await.unwrap();
                a.sync().await.unwrap();
                assert_eq!(a.mgmt.directory().list_generations(0), vec![0, 1]);
                a.dedup.committed_root()
            };

            // Crashed run: height 2's freezer writes are fsynced, nothing is committed.
            {
                let mut b = open(context.child("at2"), "at").await;
                b.apply(gen1(0), 1, day_at(1)).await.unwrap();
                b.apply(claim(1), 1, day_at(1)).await.unwrap();
                b.sync().await.unwrap(); // marshal acks height 1
                b.apply(gen1(1), 2, day_at(2)).await.unwrap();
                b.apply(claim(2), 2, day_at(2)).await.unwrap();
                // `sync_freezers_only` consumes the dedup half; move it out and back.
                let mut store = b.take();
                store.dedup = store.dedup.sync_freezers_only().await.unwrap();
                b.0 = Some(store); // crash before the metadata commit
            }

            let mut b = St(Some(Store::open(context.child("at3"), cfg("at")).await.unwrap().recover(2).await.unwrap()));
            assert_eq!(
                b.mgmt.directory().list_generations(0),
                vec![0],
                "the management half must rewind to the last COMMITTED height, not to the last applied one"
            );
            assert!(
                b.dedup.is_claimed(0, &[2; 32]).await.unwrap().is_none(),
                "…and the dedup half must rewind to the same height"
            );

            // Consensus never acked height 2, so it is re-delivered — and both halves land where
            // the uncrashed run did.
            b.apply(gen1(1), 2, day_at(2)).await.unwrap();
            b.apply(claim(2), 2, day_at(2)).await.unwrap();
            b.sync().await.unwrap();
            assert_eq!(b.mgmt.directory().list_generations(0), vec![0, 1]);
            assert_eq!(b.dedup.committed_root(), reference_root, "the replay converges");
        });
    }

    /// An unknown snapshot format version HALTS with a message naming both versions — it never
    /// yields a partial or wrong directory. And it halts from `recover`, which means the
    /// envelope decoded structurally: a version-rejecting value codec would instead PANIC inside
    /// commonware's `Metadata::init`, before this code could say anything.
    #[test]
    fn an_unknown_snapshot_version_halts_with_both_versions_named() {
        deterministic::Runner::default().start(|context| async move {
            let d = dealt(0xA1);
            {
                let mut s = open(context.child("v1"), "ver").await;
                s.apply(finalize(&d), 1, day_at(1)).await.unwrap();
                s.sync().await.unwrap();
                // A body a NEWER build wrote: same container, a format this build cannot read.
                let body = s.mgmt.snapshot().to_body();
                // `DedupState::sync` consumes the half; move it out of the handle and back.
                let mut store = s.take();
                store.dedup.stage_sidecar(
                    MGMT_SNAPSHOT_SIDECAR,
                    SidecarRecord {
                        version: 0xFF,
                        body,
                    },
                );
                store.dedup = store.dedup.sync().await.unwrap();
                s.0 = Some(store);
            }
            let err = Store::open(context.child("v2"), cfg("ver"))
                .await
                .unwrap()
                .recover(2)
                .await;
            let Err(ApplyError::Storage(msg)) = err.map(|_| ()) else {
                panic!("an unreadable snapshot format must be a local storage fault (halt)")
            };
            assert!(
                msg.to_string().contains("255"),
                "the message must name the version found: {msg}"
            );
            assert!(
                msg.to_string()
                    .contains(&format!("version {SNAPSHOT_FORMAT}")),
                "…and the version supported: {msg}"
            );
            assert!(
                msg.to_string().contains("Restart the matching binary"),
                "…and what to do: {msg}"
            );
        });
    }

    /// A corrupt body halts too, and the directory is left EMPTY rather than partially populated:
    /// the state is replaced only by a snapshot that decoded in full.
    #[test]
    fn a_corrupt_snapshot_body_halts_without_a_partial_directory() {
        deterministic::Runner::default().start(|context| async move {
            let d = dealt(0xA1);
            {
                let mut s = open(context.child("c1"), "cor").await;
                s.apply(finalize(&d), 1, day_at(1)).await.unwrap();
                s.sync().await.unwrap();
                // Keep a valid container and a valid version; truncate the body.
                let good = s.mgmt.snapshot().to_body();
                let truncated = good.slice(0..good.len() / 2);
                s.dedup.stage_sidecar(
                    MGMT_SNAPSHOT_SIDECAR,
                    SidecarRecord {
                        version: SNAPSHOT_FORMAT,
                        body: truncated,
                    },
                );
                let mut store = s.take();
                store.dedup = store.dedup.sync().await.unwrap();
                s.0 = Some(store);
            }
            let err = Store::open(context.child("c2"), cfg("cor"))
                .await
                .unwrap()
                .recover(2)
                .await;
            let Err(ApplyError::Storage(msg)) = err.map(|_| ()) else {
                panic!("a corrupt snapshot body must be a local storage fault (halt)")
            };
            assert!(
                msg.to_string().contains("did not decode"),
                "the message must say what failed: {msg}"
            );

            // A PRESENT-but-corrupt body is unambiguous at ANY resume height (unlike an absent
            // one, which at height 0 is just a fresh store), so it halts there too rather than
            // quietly starting empty over bytes it could not read.
            let at_zero = Store::open(context.child("c3"), cfg("cor"))
                .await
                .unwrap()
                .recover(0)
                .await;
            assert!(
                matches!(at_zero.map(|_| ()), Err(ApplyError::Storage(_))),
                "a corrupt snapshot must halt even at resume height 0"
            );
            // A partially populated directory is unrepresentable rather than merely untested:
            // `restore` yields `Result<ManagementState, _>`, so the live `mgmt` is replaced only
            // by a snapshot that decoded IN FULL and replayed IN FULL.
        });
    }

    /// The other reading of "no snapshot": at a NON-ZERO resume height the blocks that carried
    /// the management commands were acked and will never be re-delivered, and the first commit
    /// always writes a snapshot — so absence is a LOST partition, not a fresh store. Halt with an
    /// operator message instead of silently coming up unable to serve.
    #[test]
    fn a_lost_snapshot_halts_at_a_nonzero_resume_height_and_starts_fresh_at_zero() {
        deterministic::Runner::default().start(|context| async move {
            let d = dealt(0xA1);
            {
                let mut s = open(context.child("outbe"), "lost").await;
                s.apply(finalize(&d), 1, day_at(1)).await.unwrap();
                s.sync().await.unwrap();
            }
            // The metadata partition is lost (a bad disk, a stray `rm`, a half-restored backup).
            context.remove("lost_ckpt", None).await.unwrap();

            let err = Store::open(context.child("outbe_registry"), cfg("lost"))
                .await
                .unwrap()
                .recover(2)
                .await;
            let Err(ApplyError::Storage(msg)) = err.map(|_| ()) else {
                panic!("a lost snapshot must be a local storage fault (halt)")
            };
            assert!(
                msg.to_string().contains("height 2"),
                "the message must name the resume height: {msg}"
            );
            assert!(
                msg.to_string().contains("lost_ckpt"),
                "…and the partition to restore: {msg}"
            );
            assert!(
                msg.to_string().contains("re-sync"),
                "…and the operator's options: {msg}"
            );

            // At resume height 0 nothing was ever acked, so an absent snapshot is the ordinary
            // fresh-store case — exactly the pre-snapshot behaviour.
            let s = Store::open(context.child("l3"), cfg("lost2"))
                .await
                .unwrap()
                .recover(0)
                .await;
            assert!(
                s.is_ok(),
                "a fresh store must still open at resume height 0"
            );
        });
    }

    /// THE two-tier fold (the applier's fold — there is no other): a deterministic
    /// `Rejected` (split-brain `PK_e`) is recorded as a VALUE in its command's positional
    /// slot and the fold CONTINUES applying the rest of the block; every command gets
    /// exactly one outcome, in order (the caller zips them with its command ids).
    #[test]
    fn apply_block_records_rejection_positionally_and_continues() {
        deterministic::Runner::default().start(|context| async move {
            let a = dealt(0xA1);
            let b = dealt(0xB2); // different committee ⇒ different PK_e
            let mut s = open(context.child("c"), "c").await;
            s.apply(finalize(&a), 1, day_at(1)).await.unwrap();

            // A block: a good claim, then a split-brain re-finalize of epoch 0, then another claim.
            let split_brain = finalize(&b); // same epoch 0, different PK_e
            let outcomes = s
                .apply_block(vec![claim(3), split_brain, claim(4)], 2, day_at(2))
                .await
                .expect("no storage fault");

            assert_eq!(outcomes.len(), 3, "one outcome per command, positionally");
            assert!(matches!(
                &outcomes[0],
                Ok(FsOutcome::Dedup(ApplyResult::Claims(_)))
            ));
            assert!(
                matches!(
                    outcomes[1],
                    Err(FsRejection::Committee(CommitteeError::SplitBrain(0)))
                ),
                "the split-brain finalize is rejected in its own slot (index 1)"
            );
            assert!(matches!(
                &outcomes[2],
                Ok(FsOutcome::Dedup(ApplyResult::Claims(_)))
            ));
            // Both surrounding claims still applied (Rejected did not abort the fold).
            assert!(s.dedup.is_claimed(0, &[3; 32]).await.unwrap().is_some());
            assert!(s.dedup.is_claimed(0, &[4; 32]).await.unwrap().is_some());
            // The original PK_e is untouched.
            assert_eq!(
                s.mgmt.directory().get(0, 0).unwrap().pk_e,
                *a.sharing.public()
            );
            // The facade reads agree with the halves (the applier reads ONLY these).
            assert_eq!(s.committed_root(), s.dedup.committed_root());
            assert_eq!(s.directory().get(0, 0).unwrap().pk_e, *a.sharing.public());
            assert_eq!(s.applied_height(), 2);
        });
    }
}
