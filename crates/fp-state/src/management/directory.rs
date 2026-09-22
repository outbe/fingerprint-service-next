//! FS epoch directory — the `GetEpoch` surface (spec-0004 §6, `FingerprintDirectory`).
//!
//! The canonical, consensus-finalized `(epoch → PK_e, PK_att, committee, window)` map
//! that every SRA reads identically — the **S6 network-uniformity anchor**: a
//! single `PK_e` per epoch, or cross-SRA dedup silently forks. The gateway reads
//! it to find node endpoints + the sharings to combine against; the BDP reads it
//! for `PK_att` (to verify seal certificates) and each `Y_{e,i}` (per-shard fallback).
//!
//! Every epoch record carries **two** public sharings from the one DKG ceremony: the OPRF
//! sharing (`PK_e` + each `Y_{e,i}`, what fingerprints are evaluated and verified under)
//! and the attestation sharing (`PK_att` + each `Y_att_{e,i}`, what seal handles and the
//! epoch entry chain are signed and verified under). A reshare refreshes both.
//!
//! This is committee / mgmt-plane state: in production the records are written
//! by the mgmt half of the unified FS consensus (spec-0004 §5) on DKG
//! finalization. Here the directory is the in-memory map + the day-derived
//! [`EpochStatus`] lifecycle; the DKG lives alongside it at [`super::dkg`].

use std::collections::BTreeMap;

use commonware_codec::Encode;
use commonware_utils::Participant;
use fp_core::{EpochStatus, FpSuite, GroupKey, IdentityPublic, Sharing};

use super::error::CommitteeError;
use super::snapshot::{SnapshotEpoch, SnapshotGeneration};

/// Whether an accepted (`Ok`) management transition actually **mutated** the management half.
///
/// All three management commands have an accept-but-unchanged arm (an identical re-`Finalize`, a
/// duplicate `DestructionAck`, a re-agreement of the same qualified set), so `Ok(())` alone
/// cannot tell "the half moved" from "the half is exactly as it was". The durable snapshot is
/// written only when the half moved — that is the whole reason the management half costs nothing
/// per block — so the distinction is part of the type, not a comment. `#[must_use]`: dropping it
/// silently is how a snapshot goes stale.
#[must_use]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Changed {
    /// The transition mutated the management half — the snapshot is now stale.
    Yes,
    /// The transition was accepted and mutated nothing (an idempotent arm).
    No,
}

impl Changed {
    /// Whether this is [`Changed::Yes`].
    pub fn is_yes(self) -> bool {
        matches!(self, Changed::Yes)
    }
}

impl From<bool> for Changed {
    fn from(changed: bool) -> Self {
        if changed {
            Changed::Yes
        } else {
            Changed::No
        }
    }
}

/// How many reshare generations of an epoch the directory retains by default. A
/// proactive reshare publishes a new generation's `Y_i` (same `PK_e`); the last few
/// are kept so an in-flight OPRF round pinned to a generation still finds its `Y_i`
/// while the newest rolls out. Tunable via [`EpochDirectory::with_keep_generations`].
pub const DEFAULT_KEEP_GENERATIONS: usize = 3;

/// The canonical `[opens_day, expires_day]` validity window for an epoch:
/// `[e·L, e·L + L − 1 + W]` in **genesis-relative** days (day 0 = the network's
/// genesis instant, so epoch 0 opens at genesis and the calendar never enters).
///
/// `L`/`W` come from [`fp_canonical`] — the single cross-repo home of the window
/// constants (spec-0001 §5 / spec-0004 §4). Day arithmetic is `u64`, so the `u32`
/// constants are widened exactly (`as u64` on values ≤ 21 is lossless); the whole
/// expression stays overflow-free for every `u32` epoch (`max ≈ 3·10^10 ≪ 2^64`).
/// Agreement with the dedup retention arithmetic is pinned by
/// `dedup::window`'s `expiry_agrees_with_the_directorys_canonical_window` test.
pub fn canonical_window(epoch: u32) -> (u64, u64) {
    let l = fp_canonical::EPOCH_LEN_DAYS as u64;
    let w = fp_canonical::WINDOW_DAYS as u64;
    let opens = epoch as u64 * l;
    let e_end = opens + l - 1;
    (opens, e_end + w)
}

/// One committee member as published in the directory: its participant index,
/// network endpoint (for fan-out), verification key `Y_{e,i} ∈ G2`, and ed25519
/// p2p public key.
pub struct Member<S: FpSuite> {
    /// Participant index (`node_id`).
    pub node_id: u32,
    /// Network endpoint the gateway / BDP fan out to.
    pub endpoint: String,
    /// `Y_{e,i} = [s_{e,i}]g_2` — the per-shard verification key (S3) of the OPRF sharing.
    pub verification_key: GroupKey<S>,
    /// `Y_att_{e,i}` — the per-shard verification key of the attestation sharing, what a
    /// node's handle / epoch-entry partial signature is checked against.
    pub att_verification_key: GroupKey<S>,
    /// The node's ed25519 p2p public key — how a gateway / storage-less light node
    /// authenticates and routes to it over the mesh. Published so a light node can
    /// gateway to the committee without running its own DKG/consensus. Public data.
    pub p2p_key: IdentityPublic<S>,
}

impl<S: FpSuite> Clone for Member<S> {
    fn clone(&self) -> Self {
        Self {
            node_id: self.node_id,
            endpoint: self.endpoint.clone(),
            verification_key: self.verification_key,
            att_verification_key: self.att_verification_key,
            p2p_key: self.p2p_key.clone(),
        }
    }
}

/// A directory record served for one epoch (mirrors the `EpochInfo` message):
/// the day-derived status plus the finalized key material and window.
pub struct EpochInfo<S: FpSuite> {
    /// The epoch number.
    pub epoch: u32,
    /// The reshare generation this record is for (0 = the initial DKG).
    pub generation: u32,
    /// Status derived from the queried day and the window.
    pub status: EpochStatus,
    /// Group public key `PK_e ∈ G2` — the OPRF key.
    pub pk_e: GroupKey<S>,
    /// The attestation public key `PK_att ∈ G2` — what seal certificates and the epoch
    /// entry chain verify under. Independent of `PK_e`.
    pub pk_att: GroupKey<S>,
    /// Committee members + their `Y_{e,i}` / `Y_att_{e,i}`.
    pub members: Vec<Member<S>>,
    /// First valid day (`e_start`).
    pub opens_day: u64,
    /// Last valid day (`e_end + W`).
    pub expires_day: u64,
    /// The finalized public sharing (`PK_e` + the commitment polynomial). Carried so a
    /// storage-less light node can reconstruct a gateway (Lagrange combine) from the
    /// directory alone — `commonware`'s `Sharing` has no public reconstruction API, so the
    /// only way a non-DKG participant obtains one is to receive it. Public data (no secret).
    pub sharing: Sharing<S::Variant>,
    /// The finalized attestation sharing (`PK_att` + the commitment polynomial), served for
    /// the same reason: a gatherer combines and verifies handle partials against it.
    pub att_sharing: Sharing<S::Variant>,
}

/// The finalized, immutable-once-set state for an epoch (the consensus output).
struct EpochRecord<S: FpSuite> {
    pk_e: GroupKey<S>,
    pk_att: GroupKey<S>,
    members: Vec<Member<S>>,
    opens_day: u64,
    expires_day: u64,
    /// The finalized public sharings — retained so the directory can serve them to a light
    /// node (see [`EpochInfo::sharing`]).
    sharing: Sharing<S::Variant>,
    att_sharing: Sharing<S::Variant>,
}

// Manual `Clone` so the marker `S` need not be `Clone` (the fields are).
impl<S: FpSuite> Clone for EpochRecord<S> {
    fn clone(&self) -> Self {
        Self {
            pk_e: self.pk_e, // `Public` is `Copy`
            pk_att: self.pk_att,
            members: self.members.clone(),
            opens_day: self.opens_day,
            expires_day: self.expires_day,
            sharing: self.sharing.clone(),
            att_sharing: self.att_sharing.clone(),
        }
    }
}

/// The canonical epoch directory: `epoch → (generation → record)`. A reshare adds a
/// new generation for the same epoch (same `PK_e`, new `Y_i`); the last
/// [`keep_generations`](EpochDirectory::with_keep_generations) are retained.
pub struct EpochDirectory<S: FpSuite> {
    epochs: BTreeMap<u32, BTreeMap<u32, EpochRecord<S>>>,
    keep_generations: usize,
}

impl<S: FpSuite> Clone for EpochDirectory<S> {
    fn clone(&self) -> Self {
        Self { epochs: self.epochs.clone(), keep_generations: self.keep_generations }
    }
}

impl<S: FpSuite> Default for EpochDirectory<S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S: FpSuite> EpochDirectory<S> {
    /// An empty directory retaining `DEFAULT_KEEP_GENERATIONS` generations per epoch.
    pub fn new() -> Self {
        Self { epochs: BTreeMap::new(), keep_generations: DEFAULT_KEEP_GENERATIONS }
    }

    /// Retain the last `n` reshare generations per epoch (≥ 1). Should be ≥ the
    /// gateway's active-generation window so an in-flight round is never orphaned.
    pub fn with_keep_generations(mut self, n: usize) -> Self {
        self.keep_generations = n.max(1);
        self
    }

    /// Finalize `(epoch, generation)` from a DKG/reshare's public `sharing` (`PK_e` +
    /// each `Y_{e,i}`) and `att_sharing` (`PK_att` + each `Y_att_{e,i}`) and the committee
    /// `members` (`(node_id, endpoint)`), over the `[opens_day, expires_day]` window. A new
    /// generation with the **same** keys **coexists** (a proactive reshare — old `Y_i` kept
    /// until aged out); the split-brain guard stays a pure per-epoch `PK_e` / `PK_att` check
    /// (both are reshare-stable, so it never fires on a legit new generation).
    /// Re-finalizing the same `(epoch, generation)` is idempotent for an identical `Y_i`
    /// set, else [`GenerationConflict`](CommitteeError::GenerationConflict). The sharings
    /// carry no secrets — only public keys.
    ///
    /// Returns [`Changed::No`] for that idempotent arm (nothing was mutated, so a durable
    /// snapshot of this directory is still accurate) and [`Changed::Yes`] when a record was
    /// inserted.
    // KEPT at 8 parameters: these are exactly the `Finalize` command's fields, and the record
    // is the one consensus-ordered input to the directory — a struct would only rename them.
    #[allow(clippy::too_many_arguments)]
    pub fn finalize_epoch(
        &mut self,
        epoch: u32,
        generation: u32,
        sharing: &Sharing<S::Variant>,
        att_sharing: &Sharing<S::Variant>,
        members: &[(u32, String, IdentityPublic<S>)],
        opens_day: u64,
        expires_day: u64,
    ) -> Result<Changed, CommitteeError> {
        let pk_e = *sharing.public();
        let pk_att = *att_sharing.public();

        // Per-EPOCH split-brain: both keys are stable across generations, so compare against
        // any existing generation of this epoch — a legit reshare has the same PK_e / PK_att.
        if let Some(existing) = self.epochs.get(&epoch).and_then(|gens| gens.values().next()) {
            if Self::pk_bytes(&existing.pk_e) != Self::pk_bytes(&pk_e)
                || Self::pk_bytes(&existing.pk_att) != Self::pk_bytes(&pk_att)
            {
                return Err(CommitteeError::SplitBrain(epoch));
            }
        }

        let members: Vec<Member<S>> = members
            .iter()
            .map(|(node_id, endpoint, p2p_key)| {
                let unknown = || CommitteeError::UnknownMember { epoch, node_id: *node_id };
                let participant = Participant::new(*node_id);
                let verification_key = sharing.partial_public(participant).map_err(|_| unknown())?;
                let att_verification_key = att_sharing.partial_public(participant).map_err(|_| unknown())?;
                Ok(Member {
                    node_id: *node_id,
                    endpoint: endpoint.clone(),
                    verification_key,
                    att_verification_key,
                    p2p_key: p2p_key.clone(),
                })
            })
            .collect::<Result<Vec<_>, CommitteeError>>()?;

        let keep = self.keep_generations; // capture before the &mut entry borrow
        let gens = self.epochs.entry(epoch).or_default();
        if let Some(existing) = gens.get(&generation) {
            // Idempotent for an identical reshare record; a different Y_i set conflicts.
            if !Self::members_match(&existing.members, &members) {
                return Err(CommitteeError::GenerationConflict { epoch, generation });
            }
            // Accepted and mutated NOTHING — no snapshot write is owed.
            Ok(Changed::No)
        } else {
            gens.insert(
                generation,
                EpochRecord {
                    pk_e,
                    pk_att,
                    members,
                    opens_day,
                    expires_day,
                    sharing: sharing.clone(),
                    att_sharing: att_sharing.clone(),
                },
            );
            // Keep only the last N generations — a superseded share's Y_i is dropped.
            while gens.len() > keep {
                let oldest = *gens.keys().next().expect("non-empty after insert");
                gens.remove(&oldest);
            }
            Ok(Changed::Yes)
        }
    }

    /// Whether two committee member lists are byte-identical (`node_id` + encoded
    /// `Y_i` + encoded `Y_att_i`, in order) — the idempotent-vs-conflict test for a
    /// re-finalized generation.
    fn members_match(a: &[Member<S>], b: &[Member<S>]) -> bool {
        a.len() == b.len()
            && a.iter().zip(b).all(|(x, y)| {
                x.node_id == y.node_id
                    && x.verification_key.encode() == y.verification_key.encode()
                    && x.att_verification_key.encode() == y.att_verification_key.encode()
            })
    }

    /// The record for `epoch`'s **latest** generation as seen on `current_day` (status
    /// derived from the window), or `None` if the epoch was never finalized.
    pub fn get(&self, epoch: u32, current_day: u64) -> Option<EpochInfo<S>> {
        let (generation, rec) = self.epochs.get(&epoch)?.iter().next_back()?;
        Some(Self::info(epoch, *generation, rec, current_day))
    }

    /// The record for a **specific** `(epoch, generation)` — the gateway's
    /// gather-of-one-generation entry point (one combine must use one polynomial's `Y_i`).
    pub fn get_generation(&self, epoch: u32, generation: u32, current_day: u64) -> Option<EpochInfo<S>> {
        let rec = self.epochs.get(&epoch)?.get(&generation)?;
        Some(Self::info(epoch, generation, rec, current_day))
    }

    /// The epoch's group public key `PK_e`, if the epoch has been finalized — **generation-
    /// invariant** (a reshare refreshes each `Y_i` under the same `PK_e`), so it is read off
    /// whichever generation is retained.
    ///
    /// Day-independent on purpose, unlike [`Self::get`]: the caller is asking what key this
    /// epoch's committee holds, not whether the epoch is currently serving. The `Certify`
    /// apply is that caller — it must judge a certificate's declared key against the one
    /// consensus finalized, on every replica, with no clock in the decision.
    pub fn pk_e(&self, epoch: u32) -> Option<GroupKey<S>> {
        self.epochs.get(&epoch)?.values().next_back().map(|rec| rec.pk_e)
    }

    /// The epoch's attestation public key `PK_att`, if the epoch has been finalized —
    /// generation-invariant and day-independent exactly like [`Self::pk_e`]. The key a seal
    /// certificate's `group_key` must equal, and the key an epoch entry's predecessor
    /// signature verifies under.
    pub fn pk_att(&self, epoch: u32) -> Option<GroupKey<S>> {
        self.epochs.get(&epoch)?.values().next_back().map(|rec| rec.pk_att)
    }

    /// The newest finalized generation of `epoch`, if any.
    pub fn latest_generation(&self, epoch: u32) -> Option<u32> {
        self.epochs.get(&epoch)?.keys().next_back().copied()
    }

    /// The retained generations of `epoch`, ascending.
    pub fn list_generations(&self, epoch: u32) -> Vec<u32> {
        self.epochs.get(&epoch).map(|g| g.keys().copied().collect()).unwrap_or_default()
    }

    /// The derived status of `epoch` on `current_day` (`None` if unknown). The window is
    /// generation-invariant, so the latest generation's window is authoritative.
    pub fn status(&self, epoch: u32, current_day: u64) -> Option<EpochStatus> {
        let rec = self.epochs.get(&epoch)?.values().next_back()?;
        Some(Self::derive_status(rec.opens_day, rec.expires_day, current_day))
    }

    /// The derived status of **every** finalized epoch on `current_day` — the whole-map
    /// verdict the keyring lifecycle bridge feeds to the share ring each height ping (D4). A
    /// held-but-unfinalized epoch is simply absent (the bridge's default is `Pending`, never
    /// `Expired`); an expired epoch stays present as a tombstone verdict, which is what
    /// drives the share erasure (S4).
    pub fn statuses(&self, current_day: u64) -> BTreeMap<u32, EpochStatus> {
        self.epochs
            .iter()
            .filter_map(|(&epoch, gens)| {
                let rec = gens.values().next_back()?;
                Some((epoch, Self::derive_status(rec.opens_day, rec.expires_day, current_day)))
            })
            .collect()
    }

    /// The newest finalized generation of EVERY epoch — the change-detection snapshot the
    /// directory server's refresh feed compares between height pings (any new epoch OR a
    /// generation bump on any epoch must push a fresh snapshot to light nodes).
    pub fn latest_generations(&self) -> BTreeMap<u32, u32> {
        self.epochs
            .iter()
            .filter_map(|(&e, gens)| gens.keys().next_back().map(|&g| (e, g)))
            .collect()
    }

    /// The number of committee members for `epoch`'s latest generation (`None` if
    /// unknown) — the `n` from which the threshold `t` is derived.
    pub fn committee_size(&self, epoch: u32) -> Option<usize> {
        self.epochs.get(&epoch)?.values().next_back().map(|r| r.members.len())
    }

    /// How many reshare generations per epoch this directory retains (`N`). Comes from live
    /// config, so it is deliberately NOT part of a snapshot: a restored directory replays under
    /// the CONFIGURED `N`, which is what a live node would converge to on the next `Finalize`.
    pub fn keep_generations(&self) -> usize {
        self.keep_generations
    }

    /// The directory as snapshot input, in ASCENDING `(epoch, generation)` order.
    ///
    /// Carries the `finalize_epoch` INPUTS (window, both sharings, and the `(node_id, endpoint,
    /// p2p_key)` triples), never the derived `Y_i`: a restore replays `finalize_epoch`, so
    /// `Y_i = f(sharing)` holds by construction and a member outside the sharing fails loudly as
    /// [`CommitteeError::UnknownMember`] instead of yielding a plausible-but-wrong key.
    ///
    /// Ascending order is load-bearing: the retention prune drops the LOWEST generation, so a
    /// descending replay would discard the newest records. `BTreeMap` iteration gives it for
    /// free, and the snapshot codec re-checks it on decode.
    pub(super) fn snapshot_epochs(&self) -> Vec<SnapshotEpoch<S>> {
        self.epochs
            .iter()
            .map(|(epoch, gens)| SnapshotEpoch {
                epoch: *epoch,
                generations: gens
                    .iter()
                    .map(|(generation, rec)| SnapshotGeneration {
                        generation: *generation,
                        opens_day: rec.opens_day,
                        expires_day: rec.expires_day,
                        sharing: rec.sharing.clone(),
                        att_sharing: rec.att_sharing.clone(),
                        members: rec
                            .members
                            .iter()
                            .map(|m| (m.node_id, m.endpoint.clone(), m.p2p_key.clone()))
                            .collect(),
                    })
                    .collect(),
            })
            .collect()
    }

    fn info(epoch: u32, generation: u32, rec: &EpochRecord<S>, current_day: u64) -> EpochInfo<S> {
        EpochInfo {
            epoch,
            generation,
            status: Self::derive_status(rec.opens_day, rec.expires_day, current_day),
            pk_e: rec.pk_e,
            pk_att: rec.pk_att,
            members: rec.members.clone(),
            opens_day: rec.opens_day,
            expires_day: rec.expires_day,
            sharing: rec.sharing.clone(),
            att_sharing: rec.att_sharing.clone(),
        }
    }

    fn derive_status(opens: u64, expires: u64, day: u64) -> EpochStatus {
        if day < opens {
            EpochStatus::Pending
        } else if day <= expires {
            EpochStatus::Live
        } else {
            EpochStatus::Expired
        }
    }

    fn pk_bytes(pk: &GroupKey<S>) -> Vec<u8> {
        pk.encode().to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::management::dkg::LocalCommittee;
    use commonware_cryptography::Signer;
    use commonware_math::algebra::Random as _;
    use fp_core::{ed25519, PsoFpV1};
    use rand::{rngs::StdRng, SeedableRng};

    type Suite = PsoFpV1;

    /// The directory retains EXACTLY `keep_generations` reshare generations per epoch — the
    /// window is config-driven (not hardcoded to 3). This is the directory half of the three
    /// aligned retention windows the reshare crossover relies on.
    #[test]
    fn keep_generations_retains_exactly_n() {
        let mut rng = StdRng::seed_from_u64(0xD17);
        let dealt = LocalCommittee::<Suite>::generate(&mut rng, b"dir-keep", 5).unwrap().dealt_key();
        let members: Vec<(u32, String, IdentityPublic<Suite>)> = dealt
            .shares
            .iter()
            .map(|s| {
                let k = ed25519::PrivateKey::random(StdRng::seed_from_u64(s.index.get() as u64)).public_key();
                (s.index.get(), format!("n{}", s.index.get()), k)
            })
            .collect();
        let (opens, expires) = canonical_window(0);

        // keep = 2 → finalizing generations 0..4 (same PK_e each time) retains only the last 2.
        let mut dir = EpochDirectory::<Suite>::new().with_keep_generations(2);
        for g in 0..5 {
            assert!(dir.finalize_epoch(0, g, &dealt.sharing, &dealt.att_sharing, &members, opens, expires).unwrap().is_yes());
        }
        assert_eq!(dir.list_generations(0), vec![3, 4], "keep=2 retains exactly the last 2");
        assert_eq!(dir.latest_generation(0), Some(4));

        // The default keeps 3.
        let mut d3 = EpochDirectory::<Suite>::new();
        for g in 0..5 {
            assert!(d3.finalize_epoch(0, g, &dealt.sharing, &dealt.att_sharing, &members, opens, expires).unwrap().is_yes());
        }
        assert_eq!(d3.list_generations(0), vec![2, 3, 4], "default keeps the last 3");
    }

    /// `statuses(day)` derives the whole-map verdict: one entry per finalized epoch, each
    /// from its own canonical window — a Pending/Live/Expired mix on one day — and an
    /// unfinalized epoch is simply absent (the bridge treats missing as Pending, D4).
    #[test]
    fn statuses_covers_every_finalized_epoch() {
        let mut rng = StdRng::seed_from_u64(0xD18);
        let dealt = LocalCommittee::<Suite>::generate(&mut rng, b"dir-statuses", 5).unwrap().dealt_key();
        let members: Vec<(u32, String, IdentityPublic<Suite>)> = dealt
            .shares
            .iter()
            .map(|s| {
                let k = ed25519::PrivateKey::random(StdRng::seed_from_u64(s.index.get() as u64)).public_key();
                (s.index.get(), format!("n{}", s.index.get()), k)
            })
            .collect();

        // Epochs 0..=4 finalized (reusing one sharing — windows are what matter here).
        let mut dir = EpochDirectory::<Suite>::new();
        for e in 0..5u32 {
            let (opens, expires) = canonical_window(e);
            assert!(dir.finalize_epoch(e, 0, &dealt.sharing, &dealt.att_sharing, &members, opens, expires).unwrap().is_yes());
        }

        // Day 27: epoch 0 on its LAST in-window day (expires_day 27 inclusive), 1..=3 live
        // (opens 7/14/21 ≤ 27 ≤ expires 34/41/48), 4 still pending (opens day 28).
        let verdicts = dir.statuses(27);
        let expected: BTreeMap<u32, EpochStatus> = BTreeMap::from([
            (0, EpochStatus::Live), // last in-window day (expires_day inclusive)
            (1, EpochStatus::Live),
            (2, EpochStatus::Live),
            (3, EpochStatus::Live),
            (4, EpochStatus::Pending), // opens day 28
        ]);
        assert_eq!(verdicts, expected);

        // Day 28: epoch 0 flips Expired (tombstone verdict — drives S4 erasure), 4 opens.
        let verdicts = dir.statuses(28);
        assert_eq!(verdicts[&0], EpochStatus::Expired);
        assert_eq!(verdicts[&4], EpochStatus::Live);
        // An unfinalized epoch is ABSENT, not Expired.
        assert!(!verdicts.contains_key(&9), "unfinalized epoch must be missing");
    }

    /// `latest_generations` — the directory server's refresh-feed change-detection
    /// snapshot — returns the NEWEST generation per epoch, and changes on exactly the two
    /// events a light node must see: a reshare bumping a held epoch's generation, and a
    /// rollover finalizing a brand-new epoch.
    #[test]
    fn latest_generations_tracks_reshare_bumps_and_new_epochs() {
        let mut rng = StdRng::seed_from_u64(0xD19);
        let dealt = LocalCommittee::<Suite>::generate(&mut rng, b"dir-latest", 5).unwrap().dealt_key();
        let members: Vec<(u32, String, IdentityPublic<Suite>)> = dealt
            .shares
            .iter()
            .map(|s| {
                let k = ed25519::PrivateKey::random(StdRng::seed_from_u64(s.index.get() as u64)).public_key();
                (s.index.get(), format!("n{}", s.index.get()), k)
            })
            .collect();

        let mut dir = EpochDirectory::<Suite>::new();
        assert!(dir.latest_generations().is_empty(), "empty directory → empty snapshot");

        // Gen-0 finalize of epoch 0.
        let (o0, x0) = canonical_window(0);
        assert!(dir.finalize_epoch(0, 0, &dealt.sharing, &dealt.att_sharing, &members, o0, x0).unwrap().is_yes());
        assert_eq!(dir.latest_generations(), BTreeMap::from([(0, 0)]));

        // A reshare bump (same PK_e, generation 1) CHANGES the snapshot for that epoch.
        assert!(dir.finalize_epoch(0, 1, &dealt.sharing, &dealt.att_sharing, &members, o0, x0).unwrap().is_yes());
        assert_eq!(dir.latest_generations(), BTreeMap::from([(0, 1)]), "reshare bump must be visible");

        // A rollover (brand-new epoch, gen 0) ADDS a key without touching the others.
        let (o1, x1) = canonical_window(1);
        assert!(dir.finalize_epoch(1, 0, &dealt.sharing, &dealt.att_sharing, &members, o1, x1).unwrap().is_yes());
        assert_eq!(dir.latest_generations(), BTreeMap::from([(0, 1), (1, 0)]), "new epoch must be visible");
    }
}
