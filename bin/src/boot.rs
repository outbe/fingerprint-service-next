//! The **boot decision** and the **expiry ordering** — the two pure pieces of share durability,
//! kept out of the engine wiring so both are unit-testable instead of buried in a spawned actor.
//!
//! # The boot decision
//!
//! A restarted node holds two independent durable artifacts per epoch, and it can only serve if
//! they agree:
//!
//! * `P` — this host's persisted DKG shares for the epoch ([`crate::sharefile`]), one file per
//!   `(epoch, generation)`.
//! * `D` — the restored management directory's retained generations for the epoch, rebuilt from
//!   the snapshot inside the FS state store.
//!
//! [`BootPlan::decide`] is a pure function of the two for ONE epoch, and it **halts rather than
//! guesses** when only one is present. Guessing either way is wrong: without `D` this node would
//! re-run the DKG and submit a `Finalize` whose `PK_e` contradicts the committee's finalized one —
//! the `CommitteeError::SplitBrain` rejection, after which the node is stuck rather than merely
//! empty; without `P` it would come up with a directory it holds no share for and serve nothing.
//!
//! One asymmetry is load-bearing: a reshare round submits `Finalize{g+1}` **before** it installs
//! (and persists) the new share and never waits for it to finalize, so a crash in that window
//! leaves a persisted generation the directory does not record. The halt condition is therefore
//! `P ∩ D = ∅`, **never** `P ⊆ D`. Get that backwards and every crash during a reshare produces an
//! unbootable node.
//!
//! [`BootDecision::decide`] lifts the per-epoch rule over the WHOLE boot set — the same
//! [`schedule::boot_epochs`] set (`[0]` under genesis-relative time) the keyring driver's
//! boot half runs on. The epochs with
//! NEITHER artifact are exactly [`schedule::partition_boot_epochs`]' `to_dkg` half (the gen-0
//! ceremonies the driver still owes); the epochs with BOTH become rejoins, and
//! [`BootDecision::initial_chains`] hands them onward in the driver's `initial` chain-map shape
//! (`BTreeMap<u32, RoundOutput>` — [`fp_consensus::keyring::KeyringDriver::initial`]); any single
//! halt halts the whole boot. A rejoined epoch also stops the driver's "RESTART GAP" log from
//! firing: the epoch is recovered *and* this process now holds its chain.
//!
//! The same rule also covers every **rolled-over** epoch the recovered directory still holds
//! in-window ([`BootDecision::restore_epochs`]) — the boot set alone is `[0]`, so without this a
//! restart after a rollover never read the later epoch's share back. One difference: a
//! rolled-over epoch with a directory record but no share file is
//! [`shareless`](BootDecision::shareless) (RelayOnly), not a halt — the rest of the committee
//! ran that rollover and serves it.
//!
//! # The expiry ordering
//!
//! [`Expiry::expiry_action`] is the S4 forward-secrecy erase, and its whole content is an
//! ordering: the **disk** copy goes first, the in-memory keyring second. A crash between the two
//! then leaves no on-disk share and a live in-memory one — today's posture, and the safe
//! direction. The reverse order would leave a live on-disk share with no in-memory trace,
//! silently destroying the very property `FpNode::forget_epoch` exists to provide, and nothing
//! else in this codebase would fail. That is why it is a named method with an ordering test
//! rather than two statements.
//!
//! It consumes the lifecycle bridge's WHOLE-MAP verdicts — the exact
//! [`fp_p2p::EvalMailbox::apply_statuses`] shape, where a held epoch missing from the map is
//! treated as `Pending`, never `Expired` — and owns BOTH memory effects behind the [`StatusSink`]
//! seam: the view retire ([`fp_p2p::EvalMailbox::retire_epoch`], the gather half of S4) and the
//! share-erasing status forward each happen only AFTER the epoch's disk erase has succeeded.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use commonware_codec::Encode as _;
use commonware_utils::Participant;

use fp_canonical::Calendar;
use fp_consensus::keyring::{schedule, RoundOutput};
use fp_core::ed25519::PublicKey;
use fp_core::{EpochStatus, FpSuite, Sharing};
use fp_state::management::{canonical_window, EpochDirectory};
use fp_types::Suite;

use crate::sharefile::{PersistedShare, ShareFileStore};

/// The BLS variant under our OPRF `Suite`.
type Var = <Suite as FpSuite>::Variant;

/// What the boot decision resolved to, for ONE epoch.
#[derive(Debug, PartialEq, Eq)]
pub enum BootPlan {
    /// Neither artifact is present: the fresh-network path, byte-identical to the behaviour
    /// before shares were durable. The keyring driver's boot half runs the gen-0 ceremony,
    /// submits `Finalize{0}`, persists, installs at generation 0.
    RunDkg,
    /// Both are present and consistent: skip the DKG **and** the gen-0 `Finalize` entirely.
    Rejoin {
        /// Every persisted generation, ascending — all installed into the share ring, so a round
        /// still pinned to an older generation is answered.
        generations: Vec<u32>,
        /// The generation this host's own gathers pin, and whose restored record supplies the
        /// window: `max(P ∩ D)`. Never a persisted generation the directory does not know.
        install_view: u32,
        /// The generation the reshare chain resumes from: `max(P)`, which may be **one ahead** of
        /// `install_view` (the crash-after-persist-before-`Finalize`-applied window).
        reshare_from: u32,
    },
    /// The two artifacts disagree. The message names both, says which is missing, and gives the
    /// remedies. Never a warning: proceeding is either a split brain or serving nothing.
    Halt(String),
}

impl BootPlan {
    /// Decide how to boot ONE epoch from the persisted shares `P` and the restored directory `D`.
    ///
    /// `persisted` must be ascending by generation (as [`crate::sharefile`]'s epoch loader
    /// returns it). `day` is only used to look records up; no status is read from them here.
    ///
    /// The three cross-checks on the rejoin path are each a **local pre-emption of a rejection
    /// the network would otherwise deliver**, done before anything is submitted:
    ///
    /// 1. the restored record's `PK_e` equals this host's `output.public().public()` — the exact
    ///    per-epoch comparison `EpochDirectory::finalize_epoch` makes before returning
    ///    `SplitBrain`;
    /// 2. `record.sharing.partial_public(Participant(share.index))` equals
    ///    `share.public::<Var>()` — the same derivation `finalize_epoch` uses for `Y_i`, proving
    ///    this *secret* belongs to that *published* sharing;
    /// 3. the member at this share's index carries **our own** p2p key, proving the file was not
    ///    copied from a sibling host.
    ///
    /// Any failure halts. A cross-check that fails is not a transient condition.
    pub fn decide(
        persisted: &[PersistedShare],
        dir: &EpochDirectory<Suite>,
        epoch: u32,
        my_pk: &PublicKey,
        day: u64,
        artifacts: &Artifacts,
    ) -> BootPlan {
        let p: Vec<u32> = persisted.iter().map(|r| r.generation).collect();
        let d = dir.list_generations(epoch);
        let both: Vec<u32> = p.iter().copied().filter(|g| d.contains(g)).collect();

        match (p.is_empty(), d.is_empty()) {
            // 1. NEITHER — the fresh-network path, unchanged.
            (true, true) => BootPlan::RunDkg,
            // 4. DIRECTORY WITHOUT SHARE — also the migration case.
            (true, false) => BootPlan::Halt(artifacts.halt_directory_without_share(epoch, &d)),
            // 3. SHARE WITHOUT DIRECTORY (or a disjoint pair).
            (false, true) => BootPlan::Halt(artifacts.halt_share_without_directory(epoch, &p, &d)),
            (false, false) if both.is_empty() => {
                BootPlan::Halt(artifacts.halt_share_without_directory(epoch, &p, &d))
            }
            // 2. BOTH AND CONSISTENT — the rejoin path.
            (false, false) => {
                for record in persisted.iter().filter(|r| both.contains(&r.generation)) {
                    if let Err(msg) = Self::cross_check(record, dir, epoch, my_pk, day, artifacts) {
                        return BootPlan::Halt(msg);
                    }
                }
                let install_view = *both.last().expect("non-empty");
                let reshare_from = *p.last().expect("non-empty");
                // Persisted generations above the directory's latest are the LEGITIMATE
                // crash-after-persist window, not a halt: the reshare round submits
                // `Finalize{g+1}` before it installs, and never waits for it to be applied.
                for ahead in p.iter().filter(|g| !d.contains(g)) {
                    tracing::warn!(
                        epoch,
                        generation = ahead,
                        directory_latest = ?dir.latest_generation(epoch),
                        "a persisted DKG share is AHEAD of the restored directory — a reshare \
                         round persisted it before its Finalize was applied. Installing it; it \
                         becomes usable when that generation finalizes."
                    );
                }
                BootPlan::Rejoin {
                    generations: p,
                    install_view,
                    reshare_from,
                }
            }
        }
    }

    /// The one cross-check body, per consistent generation.
    fn cross_check(
        record: &PersistedShare,
        dir: &EpochDirectory<Suite>,
        epoch: u32,
        my_pk: &PublicKey,
        day: u64,
        artifacts: &Artifacts,
    ) -> Result<(), String> {
        let generation = record.generation;
        let path = artifacts.share_path(epoch, generation);
        let Some(info) = dir.get_generation(epoch, generation, day) else {
            // Unreachable via `decide` (the caller filtered on `D`), but stating it beats an
            // `expect`.
            return Err(format!(
                "the restored epoch directory lost the record for (epoch {epoch}, generation \
                 {generation}) between listing it and reading it back"
            ));
        };
        let ours = record.sharing();
        // 1. The SplitBrain comparison, made locally.
        if info.pk_e.encode() != ours.public().encode() {
            return Err(format!(
                "SPLIT BRAIN, caught locally: the persisted DKG share {} was dealt under a \
                 DIFFERENT PK_e than the one this network finalized for (epoch {epoch}, \
                 generation {generation}) in {store}. Submitting anything from this share would \
                 be rejected as a split brain. This node's storage directory mixes state from \
                 two different networks or two different DKGs. OPERATOR: restore BOTH artifacts \
                 from the same backup, or delete BOTH (every {shares} and the whole {store}) so \
                 the committee re-runs the DKG.",
                path.display(),
                store = artifacts.store_glob(),
                shares = artifacts.share_glob(epoch),
            ));
        }
        // …and the full sharing, not just `PK_e`: the whole `Sharing` is what every peer's shard
        // is verified against, so a difference below `PK_e` would silently reject honest shards.
        if info.sharing.encode() != ours.encode() {
            return Err(format!(
                "the persisted DKG share {} carries the same PK_e as (epoch {epoch}, generation \
                 {generation}) in {store} but a DIFFERENT public sharing, so every peer's shard \
                 would be verified against the wrong Y_i. OPERATOR: restore BOTH artifacts from \
                 the same backup, or delete BOTH (every {shares} and the whole {store}).",
                path.display(),
                store = artifacts.store_glob(),
                shares = artifacts.share_glob(epoch),
            ));
        }
        // …and the attestation sharing, the same way: the certificate key every replica checks
        // a seal against is `PK_att`, so a divergent attestation lane would sign handles the
        // network refuses.
        if info.att_sharing.encode() != record.att_sharing().encode() {
            return Err(format!(
                "the persisted DKG share {} carries a DIFFERENT attestation sharing (PK_att) than \
                 the one this network finalized for (epoch {epoch}, generation {generation}) in \
                 {store}, so every seal certificate this host signs would be refused. OPERATOR: \
                 restore BOTH artifacts from the same backup, or delete BOTH (every {shares} and \
                 the whole {store}).",
                path.display(),
                store = artifacts.store_glob(),
                shares = artifacts.share_glob(epoch),
            ));
        }
        // 2. This secret belongs to that published sharing — on both lanes.
        let index = record.index();
        for (lane, sharing, share) in [
            ("OPRF", ours, &record.share),
            ("attestation", record.att_sharing(), &record.att_share),
        ] {
            let expected = sharing.partial_public(Participant::new(index)).map_err(|_| {
                format!(
                    "the persisted DKG share {} claims participant index {index}, which is not a \
                     member of the {lane} sharing finalized for (epoch {epoch}, generation {generation}).",
                    path.display()
                )
            })?;
            if expected.encode() != share.public::<Var>().encode() {
                return Err(format!(
                    "the persisted DKG share {} does not match Y_{index} of the {lane} sharing \
                     finalized for (epoch {epoch}, generation {generation}): the secret in this \
                     file was not dealt by that DKG. OPERATOR: this file is not this host's share \
                     for this network — delete every {shares} and the whole {store} so the \
                     committee re-runs the DKG.",
                    path.display(),
                    store = artifacts.store_glob(),
                    shares = artifacts.share_glob(epoch),
                ));
            }
        }
        // 3. …and it is OUR share, not a sibling host's.
        let Some(member) = info.members.iter().find(|m| m.node_id == index) else {
            return Err(format!(
                "the persisted DKG share {} claims participant index {index}, which the \
                 committee finalized for (epoch {epoch}, generation {generation}) does not list.",
                path.display()
            ));
        };
        if &member.p2p_key != my_pk {
            return Err(format!(
                "the persisted DKG share {} is participant index {index}, whom the committee \
                 lists with p2p key {} — but this process's identity is {my_pk}. This share file \
                 was COPIED FROM ANOTHER HOST; running it would put two hosts on one committee \
                 index. OPERATOR: give this host its own storage directory, or delete every \
                 {shares} and the whole {store} on this host so it re-joins from a clean state.",
                path.display(),
                member.p2p_key,
                store = artifacts.store_glob(),
                shares = artifacts.share_glob(epoch),
            ));
        }
        Ok(())
    }
}

/// The two durable artifacts by name, so a halt message can point at real paths on the box rather
/// than describe them. Also the one place the share-file naming is stated for operator text —
/// the format must match [`crate::sharefile`]'s (its name-parser round-trip test pins the same
/// `share-e{epoch}-g{generation}.bin` shape, and this module's halt tests assert the literal
/// name).
pub struct Artifacts {
    /// This node's storage directory — `$FP_STORAGE_DIR/node{index}` when the variable is set,
    /// and commonware's per-process temp directory when it is not.
    pub storage_dir: PathBuf,
    /// The FS store's partition prefix (`fs-st-{index}` / `fs-{index}`), whose `_ckpt` partition
    /// carries the management snapshot.
    pub store_prefix: String,
}

impl Artifacts {
    /// Name the artifacts for node `index` under `storage_dir`.
    pub fn new(storage_dir: impl Into<PathBuf>, index: u32) -> Self {
        Self {
            storage_dir: storage_dir.into(),
            store_prefix: format!("fs-st-{index}"),
        }
    }

    /// The path of one persisted share (operator text only — reads/writes go through
    /// [`crate::sharefile`]).
    fn share_path(&self, epoch: u32, generation: u32) -> PathBuf {
        self.storage_dir
            .join(format!("share-e{epoch}-g{generation}.bin"))
    }

    /// Operator-facing glob for this epoch's share files.
    fn share_glob(&self, epoch: u32) -> String {
        self.storage_dir
            .join(format!("share-e{epoch}-g*.bin"))
            .display()
            .to_string()
    }

    /// Operator-facing glob for the FS store partitions that carry the management snapshot.
    fn store_glob(&self) -> String {
        self.storage_dir
            .join(format!("{}_ckpt", self.store_prefix))
            .display()
            .to_string()
    }

    /// `P` present, `D` absent (or disjoint) — the share has no directory record to serve under.
    fn halt_share_without_directory(&self, epoch: u32, p: &[u32], d: &[u32]) -> String {
        let found: Vec<String> = p
            .iter()
            .map(|g| self.share_path(epoch, *g).display().to_string())
            .collect();
        let held = if d.is_empty() {
            "no record at all for this epoch".to_string()
        } else {
            format!("only generations {d:?}, none of which this host holds a share for")
        };
        format!(
            "HALT — this node holds a DKG SHARE but the management directory has no matching \
             record. Present: {} (generations {p:?} of epoch {epoch}). Missing: the restored \
             management snapshot in {store} holds {held}. \
             Booting either way is wrong: re-running the DKG would submit a Finalize whose PK_e \
             contradicts the one this network already finalized (rejected as a split brain, \
             leaving this node permanently stuck), and coming up without a directory record \
             would serve nothing. OPERATOR, pick one: (a) restore this node's whole storage \
             directory {dir} from the SAME backup the share files came from, or (b) delete BOTH \
             artifacts — every {shares} AND the whole {store_all} — so this node re-joins a \
             fresh committee-wide DKG. Do not delete only one.",
            found.join(", "),
            store = self.store_glob(),
            store_all = self
                .storage_dir
                .join(format!("{}_*", self.store_prefix))
                .display(),
            dir = self.storage_dir.display(),
            shares = self.share_glob(epoch),
        )
    }

    /// `D` present, `P` absent — the migration case for any node that ran before shares were
    /// durable.
    fn halt_directory_without_share(&self, epoch: u32, d: &[u32]) -> String {
        format!(
            "HALT — the management directory was restored but this node holds NO DKG SHARE. \
             Present: the management snapshot in {store} records epoch {epoch} generations \
             {d:?}. Missing: every {shares}. \
             This is also the MIGRATION case: a node that has been running since the management \
             snapshot was introduced has been WRITING that snapshot without ever persisting its \
             share, so its first restart after this change lands exactly here. Booting on would \
             re-run the DKG and submit a Finalize whose PK_e contradicts the finalized one — \
             rejected as a split brain, leaving this node stuck instead of merely empty. \
             OPERATOR, pick one: (a) restore this node's whole storage directory {dir} from a \
             backup that contains BOTH the share files and the FS store, or (b) MIGRATION: wipe \
             {dir} on EVERY host and let the committee re-run the DKG from scratch. (This halt \
             is not the 'no management snapshot at all' one — that message says the {store} \
             partition was LOST; this one says it is intact and the share is what is absent.)",
            store = self.store_glob(),
            shares = self.share_glob(epoch),
            dir = self.storage_dir.display(),
        )
    }
}

/// One rejoined epoch's boot material: everything the wiring needs to come up serving it
/// without a ceremony — the records for the share ring, the pinned view, and the generation the
/// reshare chain resumes from.
pub struct RejoinEpoch {
    /// Every persisted record, ascending by generation — ALL installed into the share ring
    /// (`EvalMailbox::install_generation` per record), so a round still pinned to an older
    /// generation is answered.
    pub records: Vec<PersistedShare>,
    /// The generation this host's own gathers pin: `max(P ∩ D)` (see
    /// [`BootPlan::Rejoin::install_view`]).
    pub install_view: u32,
    /// The newest persisted generation: `max(P)`, possibly one ahead of
    /// [`install_view`](Self::install_view) (the crash-after-persist window — persisted, but
    /// its `Finalize` never applied). Informational (the ahead case is WARN-logged by
    /// [`BootPlan::decide`]): the chain the driver resumes is seeded from `install_view`'s
    /// record, not this one — see [`BootDecision::initial_chains`].
    pub reshare_from: u32,
}

impl RejoinEpoch {
    /// The public sharing of the pinned view (`install_view`'s record) — what the Evaluate
    /// actor's seed/`install_view` call publishes.
    pub fn view_sharing(&self) -> &Sharing<Var> {
        self.records
            .iter()
            .find(|r| r.generation == self.install_view)
            .expect("install_view = max(P ∩ D) ⊆ P")
            .sharing()
    }
}

/// The WHOLE-boot decision: [`BootPlan::decide`] lifted over the boot set (the engine
/// computes it once via [`schedule::boot_epochs`] and reuses it here, for the keyring
/// driver, and for the directory-server bridge) AND over every later epoch the recovered
/// directory still holds in-window — the rolled-over epochs (see
/// [`BootDecision::restore_epochs`]).
pub struct BootDecision {
    /// In-window epochs with NEITHER artifact — exactly [`schedule::partition_boot_epochs`]'
    /// `to_dkg` half: the gen-0 ceremonies the keyring driver's boot half still owes. This node
    /// does nothing for them at boot; the driver derives the same list from the same directory.
    pub to_dkg: Vec<u32>,
    /// The epochs this host rejoins from disk, keyed by epoch.
    pub rejoins: BTreeMap<u32, RejoinEpoch>,
    /// Rolled-over epochs (outside the boot set) the directory holds in-window but this host
    /// has NO share file for — it missed that epoch's rollover ceremony, or lost the file. Not
    /// a halt: the epoch was born by a rollover the rest of the committee ran, so the host
    /// comes up [`EpochServing::RelayOnly`] for it — view installed, gathering and relaying,
    /// unable to answer `"Q"` until a reshare round re-admits it.
    pub shareless: BTreeSet<u32>,
}

impl BootDecision {
    /// Every epoch the boot decision covers, ascending: the boot set, plus every epoch the
    /// recovered directory records whose window has not closed by `day`.
    ///
    /// The second half is the rolled-over epochs. The boot set is fixed at `[0]` (only epoch 0
    /// is born at boot), so a node restarted after a rollover would otherwise never read the
    /// later epoch's share file back, nor install its view — the eval actor would hold no
    /// view for it, and every compute keyed to it would fail with "no committee serving epoch
    /// N" for the rest of its window, on a node whose share sits intact on disk.
    ///
    /// The engine loads the persisted shares for exactly these epochs before calling
    /// [`Self::decide`], which walks the same list.
    pub fn restore_epochs(boot_epochs: &[u32], dir: &EpochDirectory<Suite>, day: u64) -> Vec<u32> {
        let mut epochs: BTreeSet<u32> = boot_epochs.iter().copied().collect();
        epochs.extend(
            dir.latest_generations()
                .keys()
                .copied()
                .filter(|&e| canonical_window(e).1 >= day),
        );
        epochs.into_iter().collect()
    }

    /// Decide the whole boot: run [`BootPlan::decide`] for every epoch of
    /// [`Self::restore_epochs`] against the recovered directory and the per-epoch loads in
    /// `persisted` (a missing key = nothing on disk for that epoch; entries for any other
    /// epoch are ignored — out-of-window share files are the expiry verdicts' job,
    /// [`Expiry::expiry_action`], never a boot concern).
    ///
    /// `day` is consensus "today" (the engine dates a restart off the first applied-height
    /// ping; a fresh network uses day 0 — genesis — where the whole boot set is in-window by
    /// construction). A boot epoch whose window has already CLOSED by `day` is **skipped, not
    /// decided**: the directory keeps an expired epoch as a tombstone (that is what drives
    /// the S4 verdicts) while its share file was — or is about to be — erased, so the
    /// per-epoch rule would misread that ordinary mature-restart state as the
    /// directory-without-share halt. Skipping is not guessing: an expired epoch is never
    /// served, never re-DKG'd (the driver's rollover cursor is floored past everything ever
    /// finalized), and any straggler share file (e.g. an erase the previous run could not
    /// complete, or an epoch that expired while the node was down) belongs to
    /// [`Expiry::expiry_action`], which re-fires on every height ping.
    ///
    /// A rolled-over epoch (outside `boot_epochs`) with no share file on disk is
    /// [`shareless`](Self::shareless), not a halt — see that field. Every other rule applies
    /// to it unchanged: a share file the directory contradicts still halts.
    ///
    /// `Err` is the FIRST halt message, verbatim — one inconsistent epoch halts the whole boot,
    /// because serving the others while silently skipping it is indistinguishable from data loss
    /// for the operator.
    pub fn decide(
        boot_epochs: &[u32],
        mut persisted: BTreeMap<u32, Vec<PersistedShare>>,
        dir: &EpochDirectory<Suite>,
        my_pk: &PublicKey,
        day: u64,
        artifacts: &Artifacts,
    ) -> Result<Self, String> {
        let recovered: BTreeSet<u32> = dir.latest_generations().keys().copied().collect();
        let (to_dkg, _) = schedule::partition_boot_epochs(boot_epochs, &recovered);
        let mut rejoins = BTreeMap::new();
        let mut shareless = BTreeSet::new();
        for epoch in Self::restore_epochs(boot_epochs, dir, day) {
            if canonical_window(epoch).1 < day {
                tracing::info!(
                    epoch,
                    day,
                    "boot: epoch already expired — not decided (its directory record is the \
                     S4 tombstone; any leftover share file is the expiry verdicts' to erase)"
                );
                continue;
            }
            let records = persisted.remove(&epoch).unwrap_or_default();
            let rolled_over = !boot_epochs.contains(&epoch);
            if rolled_over && records.is_empty() {
                tracing::warn!(
                    epoch,
                    "boot: no share file for rolled-over epoch {epoch} — relaying for it, cannot \
                     answer its \"Q\" until a reshare round re-admits this host"
                );
                shareless.insert(epoch);
                continue;
            }
            match BootPlan::decide(&records, dir, epoch, my_pk, day, artifacts) {
                BootPlan::RunDkg => {
                    // Neither artifact ⇒ not recovered ⇒ the partition's to_dkg half.
                    debug_assert!(
                        to_dkg.contains(&epoch),
                        "RunDkg outside the to_dkg partition"
                    );
                }
                BootPlan::Rejoin {
                    install_view,
                    reshare_from,
                    ..
                } => {
                    rejoins.insert(
                        epoch,
                        RejoinEpoch {
                            records,
                            install_view,
                            reshare_from,
                        },
                    );
                }
                BootPlan::Halt(msg) => return Err(msg),
            }
        }
        debug_assert!(
            rejoins.keys().all(|e| recovered.contains(e)),
            "a rejoin is by definition an already-finalized epoch"
        );
        Ok(Self {
            to_dkg,
            rejoins,
            shareless,
        })
    }

    /// The rejoined epochs in the keyring driver's `initial` chain-map shape
    /// ([`fp_consensus::keyring::KeyringDriver::initial`]): per epoch, the
    /// [`RoundOutput`]-shaped seed of the **`install_view`** generation — `max(P ∩ D)`, the
    /// newest generation the directory actually records a `Y_i` set for. The driver pairs
    /// this seed with that same directory generation (it re-reads `latest_generations` at
    /// start), so the chain's `(generation, previous)` pair is consistent across every
    /// rejoining node by construction. Deliberately NOT the `reshare_from` record: in the
    /// crash-after-persist window (`max(P)` one ahead, its `Finalize` never applied) seeding
    /// the unfinalized record would hand the next reshare a `previous` no peer agrees on;
    /// seeding `install_view` instead makes the next due reshare simply re-run that ahead
    /// generation — rewriting the stale file via [`crate::sharefile::write_share`]'s
    /// documented rename-over path — and the committee self-heals.
    pub fn initial_chains(&self) -> BTreeMap<u32, RoundOutput> {
        self.rejoins
            .iter()
            .map(|(&epoch, rejoin)| {
                let rec = rejoin
                    .records
                    .iter()
                    .find(|r| r.generation == rejoin.install_view)
                    .expect("install_view = max(P ∩ D) ⊆ P");
                (
                    epoch,
                    RoundOutput {
                        sharing: rec.sharing().clone(),
                        share: rec.share.clone(),
                        output: rec.output.clone(),
                        att_sharing: rec.att_sharing().clone(),
                        att_share: rec.att_share.clone(),
                        att_output: rec.att_output.clone(),
                    },
                )
            })
            .collect()
    }
}

// ----- the S4 expiry erase: disk before memory -----

/// The durable half of the erase — the filesystem in production ([`ShareFileStore`]), a recorder
/// in the ordering test.
pub trait ShareDisk {
    /// Delete every persisted generation of `epoch`, durably — and with them the epoch's
    /// dealer-log transcripts on both lanes (every round `key_round(epoch, g)` packs the epoch
    /// into its high 32 bits and the attestation lane adds `ATT_LANE_BIT`, so
    /// `crate::sharefile::delete_epoch` recovers it from each transcript name with
    /// `fp_types::round_epoch` and sweeps both artifacts in this one call). Returns the
    /// generations deleted.
    fn delete_epoch(&self, epoch: u32) -> anyhow::Result<Vec<u32>>;
}

/// The production [`ShareDisk`] is the same store the reshare driver persists through — one
/// type owns the storage directory.
impl ShareDisk for ShareFileStore {
    fn delete_epoch(&self, epoch: u32) -> anyhow::Result<Vec<u32>> {
        crate::sharefile::delete_epoch(self.path(), epoch)
    }
}

/// The S4 **wall-clock backstop** verdicts (`docs/consensus-time.md` §6): every epoch with
/// share material still on disk whose calendar expiry lies more than `margin_secs` of real
/// time in the past — `wall_deadline(e) = genesis + (expires_day(e) + 1) × day_secs +
/// margin`. Consensus time is driven by finalized-block timestamps, so a halted chain
/// freezes the normal ping-driven erasure; this is the only place a wall clock enters the
/// lifecycle, and it can never fire early: consensus time runs at most the drift bound
/// (seconds) ahead of wall time, and a resumed chain stamps real "now" — past this deadline
/// it necessarily reads the epoch Expired, so no schedule exists on which consensus still
/// wants the erased share. Pure, so the deadline rule is table-testable.
pub fn s4_backstop_verdicts(
    on_disk: &BTreeSet<u32>,
    calendar: &Calendar,
    now_secs: u64,
    margin_secs: u64,
) -> BTreeMap<u32, EpochStatus> {
    on_disk
        .iter()
        .copied()
        .filter(|&e| {
            let expires_day = canonical_window(e).1;
            let deadline = calendar
                .genesis_secs
                .saturating_add((expires_day + 1).saturating_mul(calendar.day_secs))
                .saturating_add(margin_secs);
            now_secs >= deadline
        })
        .map(|e| (e, EpochStatus::Expired))
        .collect()
}

/// The in-memory half — [`fp_p2p::EvalMailbox`] in production, a recorder in the ordering test.
/// Mirrors the mailbox's two lifecycle methods exactly (whole-map verdicts + once-per-epoch view
/// retire), so the seam adds no semantics of its own.
pub trait StatusSink {
    /// Hand a whole-map status verdict to the share ring (a held epoch missing from the map is
    /// `Pending`, never `Expired`).
    fn apply_statuses(&self, verdicts: BTreeMap<u32, EpochStatus>);

    /// Drop every view of `epoch` — subsequent combine rounds fail `UnknownEpoch` (the gather
    /// half of S4).
    fn retire_epoch(&self, epoch: u32);
}

/// A running node's status sink is its ONE Evaluate mailbox — the actor that owns the share
/// ring. Lives here rather than in the engine because of the orphan rule (both the trait and
/// this crate are what the wiring sees as foreign).
impl StatusSink for fp_p2p::EvalMailbox {
    fn apply_statuses(&self, verdicts: BTreeMap<u32, EpochStatus>) {
        fp_p2p::EvalMailbox::apply_statuses(self, verdicts);
    }

    fn retire_epoch(&self, epoch: u32) {
        fp_p2p::EvalMailbox::retire_epoch(self, epoch);
    }
}

/// The S4 expiry bookkeeping — which epochs' disk shares are already erased and which epochs'
/// views are already retired this process life — plus [`expiry_action`](Self::expiry_action),
/// the ordering those guards protect. Owned by the lifecycle bridge actor (single-owner state,
/// no lock, per the actor convention); constructed once per process.
#[derive(Default)]
pub struct Expiry {
    /// One-shot per epoch: the verdict re-fires on every finalized-height ping and the delete is
    /// a whole-epoch glob, so it must not be walked forever once it has succeeded.
    erased: BTreeSet<u32>,
    /// Once-per-epoch view retire (`retire_epoch` is idempotent at the actor but re-sending
    /// every ping would only spam its mailbox).
    retired: BTreeSet<u32>,
}

impl Expiry {
    /// Fresh guards: nothing erased, nothing retired.
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one height ping's whole-map `verdicts` to the ring, erasing each newly-`Expired`
    /// epoch's **disk** copy first.
    ///
    /// **Ordering, which is the entire point.** On `Expired` the durable copy is deleted BEFORE
    /// either memory effect — the view retire ([`StatusSink::retire_epoch`]) and the
    /// share-erasing verdict forward ([`StatusSink::apply_statuses`], → `FpNode::forget_epoch`).
    /// If the delete FAILS, that epoch's verdict is **withheld** this tick (removed from the
    /// forwarded map, so the actor treats it as `Pending` and keeps the share): forwarding it
    /// would erase the in-memory share and leave a live share on disk with no in-memory trace —
    /// the exact inversion that silently destroys S4. The next height ping re-fires the verdict
    /// and retries. Every other epoch's verdict still flows.
    ///
    /// Returns the epochs whose erase failed and were withheld (empty on the happy path).
    pub fn expiry_action(
        &mut self,
        mut verdicts: BTreeMap<u32, EpochStatus>,
        disk: &impl ShareDisk,
        sink: &impl StatusSink,
    ) -> Vec<u32> {
        // 1. DISK first, for every newly-expired epoch.
        let expired: Vec<u32> = verdicts
            .iter()
            .filter(|&(_, &status)| status == EpochStatus::Expired)
            .map(|(&epoch, _)| epoch)
            .collect();
        let mut held = Vec::new();
        for epoch in expired {
            if self.erased.contains(&epoch) {
                continue;
            }
            match disk.delete_epoch(epoch) {
                Ok(generations) => {
                    self.erased.insert(epoch);
                    if !generations.is_empty() {
                        tracing::info!(
                            epoch,
                            ?generations,
                            "epoch expired — erased this host's persisted DKG shares from DISK \
                             before erasing them from memory (S4 forward secrecy)"
                        );
                    }
                }
                Err(err) => {
                    // Deliberately withholding the verdict: the in-memory share is the only
                    // trace left of a share still on disk, so keep it until the disk is
                    // actually clean.
                    tracing::error!(
                        epoch,
                        error = %format!("{err:#}"),
                        "epoch expired but this host's persisted DKG share could NOT be \
                         deleted; holding the in-memory share too (deleting it first would \
                         leave a live share on disk with no in-memory trace). Retrying on the \
                         next finalized height."
                    );
                    verdicts.remove(&epoch);
                    held.push(epoch);
                }
            }
        }

        // 2. Memory, view half: drop the expired epochs' serving views (once per epoch), only
        //    for epochs whose disk is clean.
        for (&epoch, &status) in &verdicts {
            if status == EpochStatus::Expired && self.retired.insert(epoch) {
                tracing::info!(
                    epoch,
                    "epoch expired — retiring its view (UnknownEpoch from now on)"
                );
                sink.retire_epoch(epoch);
            }
        }

        // 3. Memory, share half: the whole-map forward (an all-withheld map forwards nothing —
        //    verdicts re-fire every ping, and an empty map carries no information the actor
        //    needs).
        if !verdicts.is_empty() {
            sink.apply_statuses(verdicts);
        }
        held
    }
}

// ----- the per-epoch serving state (docs/engine-state-machine.md §2.3) -----

/// One epoch's runtime serving state — the per-epoch sub-machine of
/// `docs/engine-state-machine.md` §2.3. The lifecycle bridge owns the authoritative
/// `BTreeMap<u32, EpochServing>` (single-owner actor state, per the house rule) and derives
/// it on every verdict tick through the pure [`serving_transition`]; before this type the
/// states lived scattered across `FpNode`'s [`EpochStatus`], [`Expiry`]'s private sets, and
/// the keyring driver's shareless-log dedup, and the two interesting ones —
/// [`EraseWithheld`](Self::EraseWithheld) and [`RelayOnly`](Self::RelayOnly) — had no
/// representation at all. A logs/tests surface only: the gRPC health protocol stays boolean
/// per service (the settled §4 decision), so this map is never wired onto it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EpochServing {
    /// No Live verdict yet: the window has not opened, or no verdict has been finalized for
    /// the epoch at all. The load-bearing D4 default — an epoch missing from a verdict map
    /// is treated as Pending, never demoted, so nothing regresses on a partial map.
    Pending,
    /// In-window and served: this host answers `"Q"` for it and gathers.
    Live,
    /// Past its window: the disk share is erased and the view retired (S4); the directory
    /// record that remains is the public tombstone. Terminal — the calendar is monotone.
    Expired,
    /// The expiry verdict fired but the DISK erase FAILED: [`Expiry::expiry_action`]
    /// withheld the verdict (the in-memory share is the only trace of a share still on
    /// disk) and retries on the next ping / wall-clock backstop. Its `held` return is what
    /// drives this state — it is no longer discarded at the call sites.
    EraseWithheld,
    /// A recovered directory record this host holds NO local share for (the restart gap):
    /// the epoch's view is installed so the host still gathers/relays compute for the
    /// committee, but it cannot answer `"Q"`. The one true back-edge of the machine:
    /// a reshare round re-admitting this host (`install_generation`) flips it
    /// [`Live`](Self::Live).
    RelayOnly,
}

/// The pure per-epoch serving transition (§2.3): compute the next serving map from the
/// previous one, this tick's day-derived `verdicts`, [`Expiry::expiry_action`]'s `held`
/// return, and the bridge's current relay-only set (boot-seeded, cleared per epoch when a
/// share install is observed). Table-testable; the lifecycle bridge calls it and logs the
/// result on change.
///
/// Precedence per epoch (over `prev ∪ verdicts ∪ relay_only`):
///
/// 1. `held` → [`EraseWithheld`](EpochServing::EraseWithheld) — the erase failed this tick,
///    whatever the map said before;
/// 2. an `Expired` verdict → [`Expired`](EpochServing::Expired) — including a relay-only
///    epoch (nothing was held for it, its record is the S4 tombstone);
/// 3. membership in `relay_only` → [`RelayOnly`](EpochServing::RelayOnly) — a Live verdict
///    does not override it: the committee serves the epoch, this host still cannot answer
///    `"Q"` for it until a share install clears the set (the one back-edge);
/// 4. a `Pending`/`Live` verdict → the matching state;
/// 5. no verdict → the previous state, defaulting to
///    [`Pending`](EpochServing::Pending) (the D4 rule: absence never demotes).
pub fn serving_transition(
    prev: &BTreeMap<u32, EpochServing>,
    verdicts: &BTreeMap<u32, EpochStatus>,
    held: &[u32],
    relay_only: &BTreeSet<u32>,
) -> BTreeMap<u32, EpochServing> {
    let epochs: BTreeSet<u32> = prev
        .keys()
        .chain(verdicts.keys())
        .chain(relay_only.iter())
        .copied()
        .collect();
    epochs
        .into_iter()
        .map(|e| {
            let state = if held.contains(&e) {
                EpochServing::EraseWithheld
            } else {
                match (verdicts.get(&e), relay_only.contains(&e)) {
                    (Some(EpochStatus::Expired), _) => EpochServing::Expired,
                    (_, true) => EpochServing::RelayOnly,
                    (Some(EpochStatus::Live), false) => EpochServing::Live,
                    (Some(EpochStatus::Pending), false) => EpochServing::Pending,
                    (None, false) => prev.get(&e).copied().unwrap_or(EpochServing::Pending),
                }
            };
            (e, state)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::cell::RefCell;
    use std::path::Path;
    use std::rc::Rc;

    use commonware_cryptography::bls12381::dkg::feldman_desmedt::deal;
    use commonware_cryptography::bls12381::primitives::sharing::Mode;
    use commonware_cryptography::ed25519;
    use commonware_cryptography::Signer as _;
    use commonware_math::algebra::Random as _;
    use commonware_utils::ordered::Set;
    use fp_core::{IdentityPublic, N3f1};
    use fp_state::management::canonical_window;
    use rand::{rngs::StdRng, SeedableRng};

    use crate::engine::wiring::relay_only_for;
    use crate::sharefile;

    type Members = Vec<(u32, String, IdentityPublic<Suite>)>;

    /// A whole committee's worth of fixture: the node keys, the dealt records (one per node),
    /// and the `finalize_epoch` member triples — the same shapes the engine wiring builds.
    struct Committee {
        keys: Vec<ed25519::PrivateKey>,
        records: Vec<PersistedShare>,
        members: Members,
        sharing: fp_core::Sharing<Var>,
        att_sharing: fp_core::Sharing<Var>,
    }

    fn committee(seed: u64, n: usize, epoch: u32, generation: u32) -> Committee {
        let mut rng = StdRng::seed_from_u64(seed);
        let keys: Vec<ed25519::PrivateKey> = (0..n)
            .map(|_| ed25519::PrivateKey::random(&mut rng))
            .collect();
        let players: Set<ed25519::PublicKey> =
            Set::try_from(keys.iter().map(|k| k.public_key()).collect::<Vec<_>>()).expect("set");
        let (output, shares) =
            deal::<Var, ed25519::PublicKey, N3f1>(&mut rng, Mode::NonZeroCounter, players.clone())
                .expect("deal");
        let (att_output, att_shares) =
            deal::<Var, ed25519::PublicKey, N3f1>(&mut rng, Mode::NonZeroCounter, players.clone())
                .expect("deal");
        // `deal` indexes players by their SORTED position, exactly as `node_set` does, so member
        // `i` here is the holder of share index `i` — the invariant cross-check 3 relies on.
        let sorted: Vec<ed25519::PublicKey> = players.iter().cloned().collect();
        let members: Members = sorted
            .iter()
            .enumerate()
            .map(|(i, pk)| (i as u32, format!("n{i}:9000"), pk.clone()))
            .collect();
        let records = (0..n)
            .map(|i| PersistedShare {
                epoch,
                generation,
                share: shares.values()[i].clone(),
                output: output.clone(),
                att_share: att_shares.values()[i].clone(),
                att_output: att_output.clone(),
            })
            .collect();
        let sharing = output.public().clone();
        let att_sharing = att_output.public().clone();
        // Keys sorted the same way as the members, so `keys_sorted[i]` owns share index `i`.
        let mut by_pk: Vec<ed25519::PrivateKey> = keys;
        by_pk.sort_by_key(|k| k.public_key());
        Committee {
            keys: by_pk,
            records,
            members,
            sharing,
            att_sharing,
        }
    }

    fn a_directory(c: &Committee, epoch: u32, generations: &[u32]) -> EpochDirectory<Suite> {
        let (opens, expires) = canonical_window(epoch);
        let mut dir = EpochDirectory::<Suite>::new();
        for g in generations {
            dir.finalize_epoch(
                epoch,
                *g,
                &c.sharing,
                &c.att_sharing,
                &c.members,
                opens,
                expires,
            )
            .expect("finalize")
            .is_yes()
            .then_some(())
            .expect("a fresh generation mutates the directory");
        }
        dir
    }

    fn artifacts() -> Artifacts {
        Artifacts::new(PathBuf::from("/data/node0"), 0)
    }

    const EPOCH: u32 = 11;
    /// Any day inside the window; no status is read from the record here.
    fn day() -> u64 {
        canonical_window(EPOCH).0
    }

    // ----- the four boot cases -----

    #[test]
    fn neither_artifact_runs_the_dkg() {
        let dir = EpochDirectory::<Suite>::new();
        let plan = BootPlan::decide(&[], &dir, EPOCH, &a_pk(), day(), &artifacts());
        assert_eq!(plan, BootPlan::RunDkg);
    }

    #[test]
    fn both_and_consistent_rejoins() {
        let c = committee(1, 4, EPOCH, 0);
        let dir = a_directory(&c, EPOCH, &[0]);
        let me = c.keys[2].public_key();
        let plan = BootPlan::decide(&c.records[2..3], &dir, EPOCH, &me, day(), &artifacts());
        assert_eq!(
            plan,
            BootPlan::Rejoin {
                generations: vec![0],
                install_view: 0,
                reshare_from: 0
            },
            "a share matching the restored directory must rejoin, not re-DKG"
        );
    }

    #[test]
    fn a_share_without_a_directory_halts_naming_both() {
        let c = committee(2, 4, EPOCH, 0);
        let dir = EpochDirectory::<Suite>::new();
        let me = c.keys[0].public_key();
        let BootPlan::Halt(msg) =
            BootPlan::decide(&c.records[0..1], &dir, EPOCH, &me, day(), &artifacts())
        else {
            panic!("a share with no directory record must halt")
        };
        assert!(
            msg.contains("holds a DKG SHARE but the management directory has no matching"),
            "{msg}"
        );
        assert!(
            msg.contains("share-e11-g0.bin"),
            "must name the share file: {msg}"
        );
        assert!(
            msg.contains("fs-st-0_ckpt"),
            "must name the FS store partition: {msg}"
        );
        assert!(msg.contains("Missing"), "must say which is missing: {msg}");
    }

    #[test]
    fn a_directory_without_a_share_halts_naming_both_and_the_migration() {
        let c = committee(3, 4, EPOCH, 0);
        let dir = a_directory(&c, EPOCH, &[0]);
        let BootPlan::Halt(msg) = BootPlan::decide(&[], &dir, EPOCH, &a_pk(), day(), &artifacts())
        else {
            panic!("a directory with no share must halt")
        };
        assert!(msg.contains("holds NO DKG SHARE"), "{msg}");
        assert!(
            msg.contains("share-e11-g*.bin"),
            "must name the share files: {msg}"
        );
        assert!(
            msg.contains("fs-st-0_ckpt"),
            "must name the FS store partition: {msg}"
        );
        assert!(
            msg.contains("MIGRATION"),
            "the migration remedy must be spelled out: {msg}"
        );
        // The two halts must be distinguishable at a glance.
        let other = artifacts().halt_share_without_directory(EPOCH, &[0], &[]);
        assert_ne!(msg, other);
        assert!(!other.contains("holds NO DKG SHARE"));
    }

    /// A disjoint pair is the halt case too — the shares are for generations the directory has
    /// already aged out, so no `Y_i` published anywhere matches them.
    #[test]
    fn a_disjoint_pair_halts() {
        let c = committee(4, 4, EPOCH, 0);
        let dir = a_directory(&c, EPOCH, &[5, 6, 7]);
        let me = c.keys[1].public_key();
        let BootPlan::Halt(msg) =
            BootPlan::decide(&c.records[1..2], &dir, EPOCH, &me, day(), &artifacts())
        else {
            panic!("P ∩ D = ∅ must halt")
        };
        assert!(
            msg.contains("only generations [5, 6, 7]"),
            "must name what the directory holds: {msg}"
        );
    }

    /// The crash-after-persist window: a share for a generation ABOVE the directory's latest is
    /// installed and warned about, NEVER a halt. The halt condition is `P ∩ D = ∅`, not `P ⊆ D`.
    #[test]
    fn a_share_ahead_of_the_directory_is_installed_not_halted() {
        let c = committee(5, 4, EPOCH, 0);
        let dir = a_directory(&c, EPOCH, &[0]);
        let me = c.keys[3].public_key();
        // Same dealt output for both generations — what matters here is the generation
        // bookkeeping.
        let ahead = PersistedShare {
            epoch: EPOCH,
            generation: 1,
            share: c.records[3].share.clone(),
            output: c.records[3].output.clone(),
            att_share: c.records[3].att_share.clone(),
            att_output: c.records[3].att_output.clone(),
        };
        let persisted = vec![
            PersistedShare {
                epoch: EPOCH,
                generation: 0,
                share: c.records[3].share.clone(),
                output: c.records[3].output.clone(),
                att_share: c.records[3].att_share.clone(),
                att_output: c.records[3].att_output.clone(),
            },
            ahead,
        ];
        let plan = BootPlan::decide(&persisted, &dir, EPOCH, &me, day(), &artifacts());
        assert_eq!(
            plan,
            BootPlan::Rejoin {
                generations: vec![0, 1],
                install_view: 0,
                reshare_from: 1
            },
            "the pinned view is max(P ∩ D) but the reshare chain resumes from max(P)"
        );
    }

    // ----- the three cross-checks -----

    #[test]
    fn a_foreign_pk_e_halts_as_a_local_split_brain() {
        let mine = committee(6, 4, EPOCH, 0);
        let theirs = committee(7, 4, EPOCH, 0); // a different DKG ⇒ a different PK_e
        let dir = a_directory(&theirs, EPOCH, &[0]);
        let me = mine.keys[0].public_key();
        let BootPlan::Halt(msg) =
            BootPlan::decide(&mine.records[0..1], &dir, EPOCH, &me, day(), &artifacts())
        else {
            panic!("a share from another DKG must halt")
        };
        assert!(msg.contains("SPLIT BRAIN, caught locally"), "{msg}");
        assert!(
            msg.contains("share-e11-g0.bin"),
            "must name the share file: {msg}"
        );
    }

    #[test]
    fn a_share_that_is_not_the_indexed_y_i_halts() {
        let c = committee(8, 4, EPOCH, 0);
        let dir = a_directory(&c, EPOCH, &[0]);
        // Node 1's index with node 2's secret: same sharing, same PK_e, wrong Y_i.
        let mixed = PersistedShare {
            epoch: EPOCH,
            generation: 0,
            share: fp_core::Share::new(
                c.records[1].share.index,
                c.records[2].share.private.clone(),
            ),
            output: c.records[1].output.clone(),
            att_share: c.records[1].att_share.clone(),
            att_output: c.records[1].att_output.clone(),
        };
        let me = c.keys[1].public_key();
        let BootPlan::Halt(msg) = BootPlan::decide(&[mixed], &dir, EPOCH, &me, day(), &artifacts())
        else {
            panic!("a secret that is not Y_i for its index must halt")
        };
        assert!(msg.contains("was not dealt by"), "{msg}");
    }

    #[test]
    fn a_share_copied_from_another_host_halts() {
        let c = committee(9, 4, EPOCH, 0);
        let dir = a_directory(&c, EPOCH, &[0]);
        // Node 2's share file, but this process's identity is node 0's.
        let me = c.keys[0].public_key();
        let BootPlan::Halt(msg) =
            BootPlan::decide(&c.records[2..3], &dir, EPOCH, &me, day(), &artifacts())
        else {
            panic!("a sibling host's share must halt")
        };
        assert!(msg.contains("COPIED FROM ANOTHER HOST"), "{msg}");
        assert!(
            msg.contains(&me.to_string()),
            "must name this process's identity: {msg}"
        );
    }

    fn a_pk() -> PublicKey {
        ed25519::PrivateKey::random(StdRng::seed_from_u64(0xFEED)).public_key()
    }

    // ----- the whole-boot decision over the D5 set -----

    /// The aggregate splits the boot set exactly as the driver's partition does — the epoch
    /// with neither artifact stays a driver boot round, the recovered-with-share epoch becomes
    /// a rejoin — and the chain seed it hands the driver is the `reshare_from` record.
    #[test]
    fn the_boot_set_splits_into_dkg_and_rejoin_and_seeds_the_chains() {
        let c = committee(10, 4, EPOCH, 0);
        let dir = a_directory(&c, EPOCH, &[0]);
        let me = c.keys[2].public_key();
        let mine = PersistedShare {
            epoch: EPOCH,
            generation: 0,
            share: c.records[2].share.clone(),
            output: c.records[2].output.clone(),
            att_share: c.records[2].att_share.clone(),
            att_output: c.records[2].att_output.clone(),
        };
        let persisted = BTreeMap::from([(EPOCH, vec![mine])]);
        let boot_epochs = [EPOCH - 1, EPOCH];
        let decision =
            BootDecision::decide(&boot_epochs, persisted, &dir, &me, day(), &artifacts())
                .expect("a consistent boot set must not halt");
        assert_eq!(
            decision.to_dkg,
            vec![EPOCH - 1],
            "the epoch with NEITHER artifact stays a driver boot round"
        );
        assert_eq!(
            decision.rejoins.keys().copied().collect::<Vec<_>>(),
            vec![EPOCH]
        );
        let rejoin = &decision.rejoins[&EPOCH];
        assert_eq!((rejoin.install_view, rejoin.reshare_from), (0, 0));
        assert_eq!(
            rejoin.view_sharing().public().encode(),
            c.sharing.public().encode(),
            "the pinned view's sharing is the finalized one"
        );
        let chains = decision.initial_chains();
        assert_eq!(chains.keys().copied().collect::<Vec<_>>(), vec![EPOCH]);
        assert_eq!(
            chains[&EPOCH].sharing.public().encode(),
            c.sharing.public().encode(),
            "the driver's chain seed carries PK_e forward"
        );
    }

    /// One inconsistent epoch halts the WHOLE boot — the aggregate never serves around a halt.
    #[test]
    fn a_halt_anywhere_in_the_boot_set_halts_the_whole_boot() {
        let c = committee(11, 4, EPOCH, 0);
        let dir = a_directory(&c, EPOCH, &[0]);
        let Err(err) = BootDecision::decide(
            &[EPOCH],
            BTreeMap::new(),
            &dir,
            &a_pk(),
            day(),
            &artifacts(),
        ) else {
            panic!("a directory-without-share epoch must halt the whole boot")
        };
        assert!(err.contains("holds NO DKG SHARE"), "{err}");
    }

    /// The mature-restart case: a boot epoch whose window has CLOSED by consensus-today is
    /// skipped, never decided — with only the directory tombstone left (S4 erased the share
    /// file in a prior run) it must NOT halt, and with both artifacts still present (the node
    /// was down when the epoch expired) it must NOT rejoin either — the leftover file is the
    /// expiry verdicts' to erase.
    #[test]
    fn an_expired_boot_epoch_is_skipped_not_decided() {
        let c = committee(12, 4, EPOCH, 0);
        let dir = a_directory(&c, EPOCH, &[0]);
        let expired_day = canonical_window(EPOCH).1 + 1;

        // Tombstone only (the ordinary mature restart): no halt, no rejoin, no DKG.
        let decision = BootDecision::decide(
            &[EPOCH],
            BTreeMap::new(),
            &dir,
            &a_pk(),
            expired_day,
            &artifacts(),
        )
        .expect("a directory tombstone for an EXPIRED epoch must not halt the boot");
        assert!(decision.rejoins.is_empty());
        assert!(
            decision.to_dkg.is_empty(),
            "an expired finalized epoch is never a DKG target"
        );

        // Both artifacts (expired while the node was down): still skipped — never rejoined.
        let me = c.keys[1].public_key();
        let mine = || PersistedShare {
            epoch: EPOCH,
            generation: 0,
            share: c.records[1].share.clone(),
            output: c.records[1].output.clone(),
            att_share: c.records[1].att_share.clone(),
            att_output: c.records[1].att_output.clone(),
        };
        let persisted = BTreeMap::from([(EPOCH, vec![mine()])]);
        let decision =
            BootDecision::decide(&[EPOCH], persisted, &dir, &me, expired_day, &artifacts())
                .expect("an expired epoch with both artifacts must not halt either");
        assert!(
            decision.rejoins.is_empty(),
            "an expired epoch is never rejoined"
        );

        // …and on the day it expires it is still in-window (the boundary is INCLUSIVE), so
        // the same pair rejoins.
        let last_day = canonical_window(EPOCH).1;
        let persisted = BTreeMap::from([(EPOCH, vec![mine()])]);
        let decision = BootDecision::decide(&[EPOCH], persisted, &dir, &me, last_day, &artifacts())
            .expect("in-window through the last day");
        assert_eq!(
            decision.rejoins.len(),
            1,
            "expires_day itself is still in-window"
        );
    }

    // ----- rolled-over epochs (outside the boot set) -----

    /// The boot epoch is `EPOCH - 1`; `EPOCH` is the one a rollover produced. Both are
    /// finalized under the same committee, so one identity holds a share in each.
    const BOOT: u32 = EPOCH - 1;

    /// A directory holding both the boot epoch and the rolled-over epoch.
    fn a_rolled_over_directory(c: &Committee) -> EpochDirectory<Suite> {
        let mut dir = a_directory(c, BOOT, &[0]);
        let (opens, expires) = canonical_window(EPOCH);
        dir.finalize_epoch(EPOCH, 0, &c.sharing, &c.att_sharing, &c.members, opens, expires)
            .expect("finalize")
            .is_yes()
            .then_some(())
            .expect("a fresh epoch mutates the directory");
        dir
    }

    /// Node `i`'s persisted generation-0 record for `epoch`.
    fn record_of(c: &Committee, i: usize, epoch: u32) -> PersistedShare {
        PersistedShare {
            epoch,
            generation: 0,
            share: c.records[i].share.clone(),
            output: c.records[i].output.clone(),
            att_share: c.records[i].att_share.clone(),
            att_output: c.records[i].att_output.clone(),
        }
    }

    /// The production incident: a node restarted after a rollover held the rolled-over
    /// epoch's share on disk, but the decision only walked the boot set, so the share was
    /// never read back and the epoch never got a view — "no committee serving epoch N". The
    /// rolled-over epoch must rejoin exactly like a boot epoch, and seed its driver chain.
    #[test]
    fn a_rolled_over_epoch_with_its_share_rejoins() {
        let c = committee(13, 4, EPOCH, 0);
        let dir = a_rolled_over_directory(&c);
        let me = c.keys[1].public_key();
        assert_eq!(
            BootDecision::restore_epochs(&[BOOT], &dir, day()),
            vec![BOOT, EPOCH],
            "an in-window rolled-over epoch is restored alongside the boot set"
        );
        let persisted = BTreeMap::from([
            (BOOT, vec![record_of(&c, 1, BOOT)]),
            (EPOCH, vec![record_of(&c, 1, EPOCH)]),
        ]);
        let decision = BootDecision::decide(&[BOOT], persisted, &dir, &me, day(), &artifacts())
            .expect("a consistent rolled-over epoch must not halt");
        assert_eq!(
            decision.rejoins.keys().copied().collect::<Vec<_>>(),
            vec![BOOT, EPOCH]
        );
        assert!(decision.shareless.is_empty());
        assert!(decision.to_dkg.is_empty());
        assert_eq!(
            decision.initial_chains().keys().copied().collect::<Vec<_>>(),
            vec![BOOT, EPOCH],
            "the rolled-over epoch's chain resumes in the driver"
        );
    }

    /// A host that missed the rollover ceremony (or lost the file) has a directory record
    /// and no share for the rolled-over epoch. Unlike the boot epoch, that is not a halt: the
    /// rest of the committee serves it, so this host comes up shareless — RelayOnly.
    #[test]
    fn a_rolled_over_epoch_without_its_share_is_shareless_not_a_halt() {
        let c = committee(14, 4, EPOCH, 0);
        let dir = a_rolled_over_directory(&c);
        let me = c.keys[2].public_key();
        let persisted = BTreeMap::from([(BOOT, vec![record_of(&c, 2, BOOT)])]);
        let decision = BootDecision::decide(&[BOOT], persisted, &dir, &me, day(), &artifacts())
            .expect("a missing rolled-over share must not halt the boot");
        assert_eq!(decision.rejoins.keys().copied().collect::<Vec<_>>(), vec![BOOT]);
        assert_eq!(decision.shareless, BTreeSet::from([EPOCH]));
    }

    /// The relaxation is ONLY for a missing file: a rolled-over share the directory
    /// contradicts halts exactly as a boot epoch's would.
    #[test]
    fn a_contradicted_rolled_over_share_still_halts() {
        let c = committee(15, 4, EPOCH, 0);
        let foreign = committee(16, 4, EPOCH, 0);
        let dir = a_rolled_over_directory(&c);
        let me = c.keys[0].public_key();
        let persisted = BTreeMap::from([
            (BOOT, vec![record_of(&c, 0, BOOT)]),
            (EPOCH, vec![record_of(&foreign, 0, EPOCH)]),
        ]);
        let Err(err) = BootDecision::decide(&[BOOT], persisted, &dir, &me, day(), &artifacts())
        else {
            panic!("a rolled-over share from another DKG must halt")
        };
        assert!(err.contains("SPLIT BRAIN, caught locally"), "{err}");
    }

    /// A rolled-over epoch whose window has closed is not restored at all — its record is the
    /// S4 tombstone, exactly as for a boot epoch.
    #[test]
    fn an_expired_rolled_over_epoch_is_not_restored() {
        let c = committee(17, 4, EPOCH, 0);
        let dir = a_rolled_over_directory(&c);
        let expired_day = canonical_window(EPOCH).1 + 1;
        assert_eq!(
            BootDecision::restore_epochs(&[BOOT], &dir, expired_day),
            vec![BOOT],
            "the boot set is always listed (decide skips it if expired); a closed rolled-over \
             epoch is not"
        );
    }

    // ----- the expiry ordering -----

    /// Records the order in which the two halves of the erase are touched.
    #[derive(Default)]
    struct Recorder {
        calls: Rc<RefCell<Vec<String>>>,
        /// The real filesystem, so the assertion is against DISK, not a keyring.
        dir: PathBuf,
        fail: bool,
    }

    impl ShareDisk for Recorder {
        fn delete_epoch(&self, epoch: u32) -> anyhow::Result<Vec<u32>> {
            self.calls.borrow_mut().push(format!("disk:{epoch}"));
            if self.fail {
                anyhow::bail!("simulated read-only filesystem");
            }
            // Through the production impl, so the test covers the same call site the bridge
            // uses.
            ShareDisk::delete_epoch(&ShareFileStore::new(self.dir.clone()), epoch)
        }
    }

    impl StatusSink for Recorder {
        fn apply_statuses(&self, verdicts: BTreeMap<u32, EpochStatus>) {
            let joined = verdicts
                .iter()
                .map(|(e, s)| format!("{e}:{s:?}"))
                .collect::<Vec<_>>()
                .join(",");
            self.calls.borrow_mut().push(format!("mailbox:{joined}"));
        }

        fn retire_epoch(&self, epoch: u32) {
            self.calls.borrow_mut().push(format!("retire:{epoch}"));
        }
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("fp-boot-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch");
        dir
    }

    fn a_persisted(dir: &Path, epoch: u32, generation: u32) {
        let c = committee(0xB0, 4, epoch, generation);
        sharefile::write_share(dir, &c.records[0]).expect("write");
        assert!(!on_disk(dir, epoch).is_empty(), "fixture must be on disk");
    }

    /// The share files of `epoch` present under `dir`, by name — a plain `read_dir`, so the
    /// assertion is against the filesystem and nothing else.
    fn on_disk(dir: &Path, epoch: u32) -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut names: Vec<String> = entries
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(&format!("share-e{epoch}-")) && n.ends_with(".bin"))
            .collect();
        names.sort();
        names
    }

    /// **S4 forward secrecy, asserted against the filesystem.** After the expiry verdict the
    /// share files AND the epoch's dealer-log transcripts are GONE FROM DISK, and the disk
    /// delete is observed strictly BEFORE either in-memory effect (the view retire, then the
    /// share-erasing forward) is enqueued. The ordering is the only thing standing between
    /// this change and a silent S4 regression, and no other unit test in the repo would
    /// notice it.
    #[test]
    fn expiry_erases_the_disk_before_the_memory() {
        use fp_p2p::ShareStore as _;

        let dir = scratch("expiry");
        a_persisted(&dir, 4, 0);
        a_persisted(&dir, 4, 1);
        // The epoch's durable round transcripts (pinned dealer logs) retire with it — through
        // the SAME `delete_epoch` call, which parses the epoch back out of each round id.
        let store = ShareFileStore::new(dir.clone());
        let t4a = sharefile::transcript_path(&dir, fp_types::key_round(4, 0), &[0xAA; 32]);
        let t4b = sharefile::transcript_path(&dir, fp_types::key_round(4, 1), &[0xBB; 32]);
        let att4 = fp_types::att_round(fp_types::key_round(4, 0));
        let t4att = sharefile::transcript_path(&dir, att4, &[0xAD; 32]);
        let t8 = sharefile::transcript_path(&dir, fp_types::key_round(8, 0), &[0xCC; 32]);
        store
            .persist_log(fp_types::key_round(4, 0), &[0xAA; 32], b"pinned log")
            .expect("fixture");
        store
            .persist_log(fp_types::key_round(4, 1), &[0xBB; 32], b"pinned log")
            .expect("fixture");
        store
            .persist_log(att4, &[0xAD; 32], b"pinned attestation log")
            .expect("fixture");
        store
            .persist_log(fp_types::key_round(8, 0), &[0xCC; 32], b"pinned log")
            .expect("fixture");
        assert!(
            t4a.exists() && t4b.exists() && t4att.exists() && t8.exists(),
            "transcript fixtures on disk"
        );
        let rec = Recorder {
            calls: Rc::default(),
            dir: dir.clone(),
            fail: false,
        };
        let calls = rec.calls.clone();
        let mut expiry = Expiry::new();

        let held = expiry.expiry_action(BTreeMap::from([(4, EpochStatus::Live)]), &rec, &rec);
        assert!(held.is_empty(), "Live is forwarded");
        assert_eq!(
            &*calls.borrow(),
            &["mailbox:4:Live"],
            "no disk touch while Live"
        );
        assert_eq!(
            on_disk(&dir, 4).len(),
            2,
            "a Live epoch must not erase anything"
        );
        assert!(
            t4a.exists() && t4b.exists() && t4att.exists(),
            "a Live epoch's transcripts stay"
        );

        let held = expiry.expiry_action(BTreeMap::from([(4, EpochStatus::Expired)]), &rec, &rec);
        assert!(held.is_empty());
        assert_eq!(
            &*calls.borrow(),
            &["mailbox:4:Live", "disk:4", "retire:4", "mailbox:4:Expired"],
            "the DISK delete must be observed strictly before either in-memory erase is enqueued"
        );
        assert!(
            on_disk(&dir, 4).is_empty(),
            "no persisted share of an expired epoch may remain ON DISK"
        );
        assert!(
            !t4a.exists() && !t4b.exists() && !t4att.exists(),
            "no transcript of an expired epoch's rounds, on either lane, may remain ON DISK"
        );
        assert!(
            t8.exists(),
            "another epoch's transcripts are untouched by the erase"
        );

        // One-shot: the verdict re-fires every height; the glob must not be walked forever and
        // the view is retired exactly once.
        calls.borrow_mut().clear();
        let held = expiry.expiry_action(BTreeMap::from([(4, EpochStatus::Expired)]), &rec, &rec);
        assert!(held.is_empty());
        assert_eq!(
            &*calls.borrow(),
            &["mailbox:4:Expired"],
            "the erase and the retire are one-shot per process"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A failed erase must NOT let the verdict reach the ring: erasing memory while the disk
    /// copy survives is the one inversion that silently destroys S4. Every OTHER epoch's
    /// verdict still flows the same tick.
    #[test]
    fn a_failed_disk_erase_keeps_the_in_memory_share() {
        let dir = scratch("expiry-fail");
        a_persisted(&dir, 9, 0);
        let rec = Recorder {
            calls: Rc::default(),
            dir: dir.clone(),
            fail: true,
        };
        let calls = rec.calls.clone();
        let mut expiry = Expiry::new();

        let held = expiry.expiry_action(BTreeMap::from([(9, EpochStatus::Expired)]), &rec, &rec);
        assert_eq!(held, vec![9], "the failed erase must be reported");
        assert_eq!(
            &*calls.borrow(),
            &["disk:9"],
            "neither the retire nor the status may reach the ring"
        );
        assert!(
            !on_disk(&dir, 9).is_empty(),
            "the fixture is still on disk, which is exactly why memory must keep its copy"
        );

        // A mixed map: the healthy epoch's verdict flows, the failing epoch is withheld
        // (missing from the forwarded map = Pending at the actor = the share is kept).
        calls.borrow_mut().clear();
        let held = expiry.expiry_action(
            BTreeMap::from([(8, EpochStatus::Live), (9, EpochStatus::Expired)]),
            &rec,
            &rec,
        );
        assert_eq!(held, vec![9]);
        assert_eq!(
            &*calls.borrow(),
            &["disk:9", "mailbox:8:Live"],
            "the healthy epoch's verdict must not be held hostage by the failing one"
        );
        assert!(
            !on_disk(&dir, 9).is_empty(),
            "the failing epoch's file survives to retry"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ----- the per-epoch serving transition (docs/engine-state-machine.md §2.3) -----

    fn served(entries: &[(u32, EpochServing)]) -> BTreeMap<u32, EpochServing> {
        entries.iter().copied().collect()
    }

    /// `Live → EraseWithheld` on a held epoch: the expiry verdict fired but the disk erase
    /// failed, and the `held` return (no longer discarded) drives the state.
    #[test]
    fn a_held_erase_moves_live_to_erase_withheld() {
        let next = serving_transition(
            &served(&[(4, EpochServing::Live)]),
            &BTreeMap::from([(4, EpochStatus::Expired)]),
            &[4],
            &BTreeSet::new(),
        );
        assert_eq!(next, served(&[(4, EpochServing::EraseWithheld)]));
    }

    /// `EraseWithheld → Expired` once the retry succeeds: the epoch is still
    /// Expired-verdicted but no longer held.
    #[test]
    fn a_successful_erase_retry_moves_erase_withheld_to_expired() {
        let next = serving_transition(
            &served(&[(4, EpochServing::EraseWithheld)]),
            &BTreeMap::from([(4, EpochStatus::Expired)]),
            &[],
            &BTreeSet::new(),
        );
        assert_eq!(next, served(&[(4, EpochServing::Expired)]));
    }

    /// The load-bearing D4 default: an epoch missing from the verdict map is never demoted —
    /// a Pending epoch stays Pending, and a Live epoch keeps its state too.
    #[test]
    fn missing_from_verdicts_never_demotes() {
        let prev = served(&[(7, EpochServing::Pending), (8, EpochServing::Live)]);
        let next = serving_transition(&prev, &BTreeMap::new(), &[], &BTreeSet::new());
        assert_eq!(
            next, prev,
            "absence from a verdict map carries no information"
        );
    }

    /// The one true back-edge: a relay-only epoch holds RelayOnly even under a Live verdict
    /// (the committee serves it; this host cannot answer "Q"), and flips Live only once the
    /// observed share install clears it from the relay-only set.
    #[test]
    fn relay_only_goes_live_only_on_a_share_install() {
        let live_verdict = BTreeMap::from([(9, EpochStatus::Live)]);
        // Derived the way the bridge derives it — from the share material this host holds —
        // rather than hand-seeded, so the test covers the derivation and not just the
        // transition table.
        let mut have_shares = BTreeSet::new();
        let relay_only = relay_only_for(&live_verdict, &have_shares);
        let next = serving_transition(&BTreeMap::new(), &live_verdict, &[], &relay_only);
        assert_eq!(
            next,
            served(&[(9, EpochServing::RelayOnly)]),
            "a Live verdict must not override a missing share"
        );
        // The driver's reshare round installs a share → the feed adds it → Live.
        have_shares.insert(9);
        let relay_only = relay_only_for(&live_verdict, &have_shares);
        let next = serving_transition(&next, &live_verdict, &[], &relay_only);
        assert_eq!(next, served(&[(9, EpochServing::Live)]));
    }

    /// The regression [`relay_only_for`] exists for: an epoch whose window opens AFTER boot.
    ///
    /// Boot's decision only covers `boot_epochs`, so a set seeded there could never name a
    /// later epoch. When the calendar opened one, the directory published a Live verdict for
    /// it, the transition found it absent from the set and resolved it to `Live`, and the
    /// node advertised a committee for an epoch it held no share for — every request then
    /// failed with "no committee serving epoch N" while the node reported itself healthy.
    ///
    /// Deriving the set from share material each tick is what makes the later epoch nameable.
    #[test]
    fn an_epoch_opening_after_boot_is_relay_only_until_its_share_arrives() {
        // Boot saw epoch 0 only, and this host holds its share.
        let mut have_shares: BTreeSet<u32> = [0].into_iter().collect();
        let mut serving = served(&[(0, EpochServing::Live)]);

        // The day rolls and the directory publishes epoch 1 as Live as well. Nothing about
        // epoch 1 was known at boot.
        let verdicts = BTreeMap::from([(0, EpochStatus::Live), (1, EpochStatus::Live)]);
        let relay_only = relay_only_for(&verdicts, &have_shares);
        assert_eq!(
            relay_only,
            [1].into_iter().collect::<BTreeSet<u32>>(),
            "the rollover epoch has no share here and must be named relay-only"
        );
        serving = serving_transition(&serving, &verdicts, &[], &relay_only);
        assert_eq!(
            serving,
            served(&[(0, EpochServing::Live), (1, EpochServing::RelayOnly)]),
            "the node must relay for the rollover epoch, never advertise it as served"
        );

        // A reshare round admits this host: the ShareInstalled feed grows the set → Live.
        have_shares.insert(1);
        let relay_only = relay_only_for(&verdicts, &have_shares);
        serving = serving_transition(&serving, &verdicts, &[], &relay_only);
        assert_eq!(
            serving,
            served(&[(0, EpochServing::Live), (1, EpochServing::Live)])
        );
    }

    /// An expired epoch this host never held is Expired, not RelayOnly — `relay_only_for`
    /// leaves expired verdicts out so the S4 tombstone reads cleanly.
    #[test]
    fn relay_only_for_omits_expired_epochs() {
        let verdicts = BTreeMap::from([(3, EpochStatus::Expired), (4, EpochStatus::Live)]);
        assert_eq!(
            relay_only_for(&verdicts, &BTreeSet::new()),
            [4].into_iter().collect::<BTreeSet<u32>>()
        );
    }

    /// An expired relay-only epoch is Expired, not RelayOnly: nothing was ever held for it
    /// and its directory record is the S4 tombstone.
    #[test]
    fn an_expired_relay_only_epoch_is_expired() {
        let seeded: BTreeSet<u32> = [3].into_iter().collect();
        let next = serving_transition(
            &served(&[(3, EpochServing::RelayOnly)]),
            &BTreeMap::from([(3, EpochStatus::Expired)]),
            &[],
            &seeded,
        );
        assert_eq!(next, served(&[(3, EpochServing::Expired)]));
    }

    /// The S4 wall-clock backstop deadline table (`docs/consensus-time.md` §6):
    /// `deadline(e) = genesis + (expires_day(e) + 1) × day_secs + margin`, inclusive at the
    /// boundary; only epochs actually on disk are ever named; an epoch inside (or exactly
    /// at) its expiry day is never due — the margin keeps wall-triggered erasure strictly
    /// behind the true calendar expiry.
    #[test]
    fn s4_backstop_deadline_table() {
        const G: u64 = 1_000_000; // genesis
        const M: u64 = 3_600; // margin
        let cal = Calendar::new(G, 86_400);
        let e0_expires = canonical_window(0).1; // day 27
        let deadline0 = G + (e0_expires + 1) * 86_400 + M;
        let on_disk: BTreeSet<u32> = [0u32, 1].into_iter().collect();
        let cases: &[(u64, &[u32], &str)] = &[
            (G, &[], "at genesis nothing is due"),
            (
                G + e0_expires * 86_400,
                &[],
                "inside epoch 0's expiry day: not due",
            ),
            (
                deadline0 - 1,
                &[],
                "one second before the deadline: not due",
            ),
            (
                deadline0,
                &[0],
                "at the deadline exactly: epoch 0 due, epoch 1 not",
            ),
            (
                deadline0 + 7 * 86_400,
                &[0, 1],
                "a week later epoch 1's deadline passed too",
            ),
        ];
        for &(now, want, note) in cases {
            let got: Vec<u32> = s4_backstop_verdicts(&on_disk, &cal, now, M)
                .keys()
                .copied()
                .collect();
            assert_eq!(got, want, "{note}");
            for (_, s) in s4_backstop_verdicts(&on_disk, &cal, now, M) {
                assert_eq!(
                    s,
                    EpochStatus::Expired,
                    "backstop verdicts are always Expired"
                );
            }
        }
        // Only what is on disk is ever named: epoch 0 absent from the disk set → absent
        // from the verdicts even long past its deadline.
        let only_1: BTreeSet<u32> = [1u32].into_iter().collect();
        assert!(!s4_backstop_verdicts(&only_1, &cal, deadline0, M).contains_key(&0));
    }
}
