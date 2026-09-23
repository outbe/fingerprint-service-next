//! FS management state machine — the mgmt half of the unified FS log, driven by
//! the committee's **own consensus** (spec-0004 §5).
//!
//! Management commands ride the **same** always-on FS Simplex log as dedup (as
//! `FsCommand` variants): consensus totally-orders the [`Command`]s, and every
//! node deterministically [`apply`]s that log to reach **one** canonical
//! [`EpochDirectory`]. That determinism — same ordered log ⇒ same
//! `(epoch → PK_e, committee)` map on every node — **is** the S6
//! network-uniformity guarantee: no split-brain `PK_e`, so cross-SRA dedup
//! can't silently fork.
//!
//! This module is the consensus *application* (the state machine); the unified
//! Simplex engine that produces the order (fp-consensus' `FsEngine` over the
//! runtime / p2p) feeds [`apply`](ManagementState::apply) through the unified
//! `FsState` dispatcher. The eval hot path is **not** ordered here (O2); consensus
//! only pins the *inputs* (`PK_e`, membership) that all clients then read alike.
//!
//! [`apply`]: ManagementState::apply

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

use bytes::{Buf, BufMut};
use commonware_codec::{EncodeSize, Error as CodecError, RangeCfg, Read, ReadExt, Write};
use commonware_cryptography::bls12381::primitives::sharing::ModeVersion;
use commonware_utils::Faults;
use fp_canonical::Calendar;
use fp_core::{FpSuite, IdentityPublic, Sharing};

// Decode bounds + the members codec live in [`crate::wire`] — the single source of truth
// shared with the byte-compatible `FsCommand` codec and fp-p2p's directory frame.
use crate::wire::{members_size, read_members, write_members, MAX_PARTICIPANTS, MAX_QUALIFIED};

// Command wire tags — fixed (never renumber, or old logs mis-decode).
const TAG_FINALIZE: u8 = 0;
const TAG_DESTRUCTION_ACK: u8 = 1;
const TAG_AGREE_QUALIFIED: u8 = 2;
const TAG_CERTIFY_EPOCH: u8 = 3;

/// The canonical qualified-dealer-log set agreed for a DKG round: each qualified
/// dealer's identity paired with the SHA-256 digest of its `SignedDealerLog`.
/// Sorted by dealer key, so the agreement is order-independent.
pub type QualifiedLogs<S> = Vec<(IdentityPublic<S>, [u8; 32])>;

use super::directory::{Changed, EpochDirectory};
use super::error::CommitteeError;
use super::snapshot::MgmtSnapshot;

/// A management decision that consensus totally-orders. These are the only
/// inputs to the canonical directory; the payloads are codec-serializable
/// (`Sharing` is `Write`/`Read`) for the real Simplex log.
pub enum Command<S: FpSuite> {
    /// Finalize the canonical record for `epoch` — the schedule (window) plus the
    /// DKG/reshare result (`PK_e`, committee). The **same** `PK_e` with new
    /// members *is* a reshare (committee change within the key's life); a
    /// **different** `PK_e` for a finalized epoch is rejected ([`CommitteeError::SplitBrain`],
    /// S6). Covers §5.1 (schedule), §5.2 (DKG finalize), §5.3 (committee/reshare).
    Finalize {
        /// Epoch number.
        epoch: u32,
        /// Reshare generation (0 = the initial DKG). A new generation carries the same
        /// `PK_e` with refreshed `Y_i`; it coexists with prior generations (S5).
        generation: u32,
        /// First valid day (`e_start`).
        opens_day: u64,
        /// Last valid day (`e_end + W`).
        expires_day: u64,
        /// The finalized public OPRF sharing (`PK_e` + each `Y_{e,i}`).
        sharing: Sharing<S::Variant>,
        /// The finalized public attestation sharing (`PK_att` + each `Y_att_{e,i}`), dealt in
        /// the same ceremony and resharded with it.
        att_sharing: Sharing<S::Variant>,
        /// Committee members `(node_id, endpoint, ed25519 p2p public key)`. The p2p key is
        /// published so a storage-less light node can gateway to the committee.
        members: Vec<(u32, String, IdentityPublic<S>)>,
    },
    /// A committee node confirms it erased its share of `epoch` (S4, §5.4). When
    /// `t` distinct nodes have confirmed, the key is provably destroyed.
    DestructionAck {
        /// The epoch whose share was erased.
        epoch: u32,
        /// The confirming node's participant index.
        node_id: u32,
    },
    /// Agree the **canonical qualified-dealer-log set** for a DKG `round`, so every
    /// node finalizes its share over the *same* logs and computes the **same**
    /// `PK_e` (no async/Byzantine fork). Accepted once per round; a *different* set
    /// for the same round is rejected ([`CommitteeError::DkgAgreementConflict`]).
    AgreeQualifiedLogs {
        /// The DKG round (epoch).
        round: u64,
        /// `(dealer identity, log digest)`, sorted by dealer key.
        qualified: QualifiedLogs<S>,
    },
    /// Attach the epoch `e−1` committee's threshold signature over epoch `e`'s canonical
    /// entry digest (see [`EpochDirectory::certify_epoch`]). Verified on every replica under
    /// the directory's own `PK_att` of epoch `e−1`; a second signature for an already-signed entry is an
    /// idempotent no-op.
    CertifyEpoch {
        /// The epoch whose entry is certified (`≥ 1`).
        epoch: u32,
        /// The signature: BLS12-381 G1, compressed.
        signature: [u8; 48],
    },
}

// Manual `Clone` so the marker `S` need not be `Clone` (the payloads are).
impl<S: FpSuite> Clone for Command<S> {
    fn clone(&self) -> Self {
        match self {
            Command::Finalize {
                epoch,
                generation,
                opens_day,
                expires_day,
                sharing,
                att_sharing,
                members,
            } => Command::Finalize {
                epoch: *epoch,
                generation: *generation,
                opens_day: *opens_day,
                expires_day: *expires_day,
                sharing: sharing.clone(),
                att_sharing: att_sharing.clone(),
                members: members.clone(),
            },
            Command::DestructionAck { epoch, node_id } => Command::DestructionAck {
                epoch: *epoch,
                node_id: *node_id,
            },
            Command::AgreeQualifiedLogs { round, qualified } => Command::AgreeQualifiedLogs {
                round: *round,
                qualified: qualified.clone(),
            },
            Command::CertifyEpoch { epoch, signature } => Command::CertifyEpoch {
                epoch: *epoch,
                signature: *signature,
            },
        }
    }
}

// Deterministic, self-describing codec for the real Simplex log — the mgmt block
// carries its commands **inline** and disseminates them over a real relay (spec-0004
// §5); the shared-memory shortcut that made this unnecessary is gone for multi-process.
impl<S: FpSuite> Write for Command<S> {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Command::Finalize {
                epoch,
                generation,
                opens_day,
                expires_day,
                sharing,
                att_sharing,
                members,
            } => {
                TAG_FINALIZE.write(buf);
                epoch.write(buf);
                generation.write(buf);
                opens_day.write(buf);
                expires_day.write(buf);
                sharing.write(buf);
                att_sharing.write(buf);
                write_members::<S>(members, buf);
            }
            Command::DestructionAck { epoch, node_id } => {
                TAG_DESTRUCTION_ACK.write(buf);
                epoch.write(buf);
                node_id.write(buf);
            }
            Command::AgreeQualifiedLogs { round, qualified } => {
                TAG_AGREE_QUALIFIED.write(buf);
                round.write(buf);
                qualified.write(buf);
            }
            Command::CertifyEpoch { epoch, signature } => {
                TAG_CERTIFY_EPOCH.write(buf);
                epoch.write(buf);
                signature.write(buf);
            }
        }
    }
}

impl<S: FpSuite> EncodeSize for Command<S> {
    fn encode_size(&self) -> usize {
        1 + match self {
            Command::Finalize {
                epoch,
                generation,
                opens_day,
                expires_day,
                sharing,
                att_sharing,
                members,
            } => {
                epoch.encode_size()
                    + generation.encode_size()
                    + opens_day.encode_size()
                    + expires_day.encode_size()
                    + sharing.encode_size()
                    + att_sharing.encode_size()
                    + members_size::<S>(members)
            }
            Command::DestructionAck { epoch, node_id } => {
                epoch.encode_size() + node_id.encode_size()
            }
            Command::AgreeQualifiedLogs { round, qualified } => {
                round.encode_size() + qualified.encode_size()
            }
            Command::CertifyEpoch { .. } => 4 + 48,
        }
    }
}

impl<S: FpSuite> Read for Command<S> {
    type Cfg = ();
    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        match u8::read(buf)? {
            TAG_FINALIZE => {
                let epoch = u32::read(buf)?;
                let generation = u32::read(buf)?;
                let opens_day = u64::read(buf)?;
                let expires_day = u64::read(buf)?;
                let cfg = (
                    NonZeroU32::new(MAX_PARTICIPANTS).expect("nonzero"),
                    ModeVersion::v0(),
                );
                let sharing = Sharing::<S::Variant>::read_cfg(buf, &cfg)?;
                let att_sharing = Sharing::<S::Variant>::read_cfg(buf, &cfg)?;
                let members = read_members::<S>(buf, "Command")?;
                Ok(Command::Finalize {
                    epoch,
                    generation,
                    opens_day,
                    expires_day,
                    sharing,
                    att_sharing,
                    members,
                })
            }
            TAG_DESTRUCTION_ACK => {
                let epoch = u32::read(buf)?;
                let node_id = u32::read(buf)?;
                Ok(Command::DestructionAck { epoch, node_id })
            }
            TAG_AGREE_QUALIFIED => {
                let round = u64::read(buf)?;
                let qual_cfg = (RangeCfg::from(0..=MAX_QUALIFIED), ((), ()));
                let qualified = Vec::<(IdentityPublic<S>, [u8; 32])>::read_cfg(buf, &qual_cfg)?;
                Ok(Command::AgreeQualifiedLogs { round, qualified })
            }
            TAG_CERTIFY_EPOCH => {
                let epoch = u32::read(buf)?;
                let signature = <[u8; 48]>::read(buf)?;
                Ok(Command::CertifyEpoch { epoch, signature })
            }
            _ => Err(CodecError::Invalid("Command", "unknown variant tag")),
        }
    }
}

/// The replicated management state: the canonical directory plus the
/// destruction-ack tally. Built solely by [`apply`](ManagementState::apply)ing
/// the consensus-ordered command log, so it is identical on every node. `Clone` (a
/// manual impl, so the marker `S` need not be `Clone`) so the management actor can
/// hand out a lock-free snapshot for reads.
pub struct ManagementState<S: FpSuite> {
    directory: EpochDirectory<S>,
    acks: BTreeMap<u32, BTreeSet<u32>>,
    destroyed: BTreeSet<u32>,
    /// The consensus-agreed canonical qualified-log set per DKG round (S6 for the
    /// DKG: every node finalizes over the same logs).
    dkg_agreements: BTreeMap<u64, QualifiedLogs<S>>,
}

impl<S: FpSuite> Clone for ManagementState<S> {
    fn clone(&self) -> Self {
        Self {
            directory: self.directory.clone(),
            acks: self.acks.clone(),
            destroyed: self.destroyed.clone(),
            dkg_agreements: self.dkg_agreements.clone(),
        }
    }
}

impl<S: FpSuite> Default for ManagementState<S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S: FpSuite> ManagementState<S> {
    /// Empty management state (no epochs finalized), whose directory retains the default number
    /// of reshare generations per epoch.
    pub fn new() -> Self {
        Self::with_keep_generations(super::directory::DEFAULT_KEEP_GENERATIONS)
    }

    /// Empty management state whose directory retains the last `keep_generations` reshare
    /// generations per epoch (`N = active_generations`) — threaded so a non-default `N` keeps
    /// the directory window aligned with the node ring and the gateway's pinned-generation window.
    pub fn with_keep_generations(keep_generations: usize) -> Self {
        Self {
            directory: EpochDirectory::new().with_keep_generations(keep_generations),
            acks: BTreeMap::new(),
            destroyed: BTreeSet::new(),
            dkg_agreements: BTreeMap::new(),
        }
    }

    /// Date the directory's epoch entries under the deployment `calendar` (see
    /// [`EpochDirectory::with_calendar`]).
    pub fn with_calendar(mut self, calendar: Calendar) -> Self {
        self.directory = self.directory.with_calendar(calendar);
        self
    }

    /// Apply one consensus-ordered command, deterministically. A rejected
    /// command (e.g. a split-brain `Finalize`) leaves the state unchanged and
    /// returns the error — and because the transition is deterministic, **every**
    /// node rejects it identically, so they stay consistent (S6).
    ///
    /// An accepted command reports whether it actually MUTATED this state
    /// ([`Changed`]): all three commands have an accept-but-unchanged arm (an identical
    /// re-`Finalize`, a duplicate `DestructionAck`, a re-agreement of the same set), and the
    /// durable snapshot is written only when the half moved. A REJECTED command never mutates,
    /// so `Err` implies no snapshot is owed either.
    pub fn apply(&mut self, command: Command<S>) -> Result<Changed, CommitteeError> {
        match command {
            Command::Finalize {
                epoch,
                generation,
                opens_day,
                expires_day,
                sharing,
                att_sharing,
                members,
            } => self.directory.finalize_epoch(
                epoch,
                generation,
                &sharing,
                &att_sharing,
                &members,
                opens_day,
                expires_day,
            ),
            Command::DestructionAck { epoch, node_id } => {
                // `BTreeSet::insert` reports whether this node had already acked — a duplicate
                // ack mutates nothing (and cannot have created the entry, or it would be new).
                let (inserted, count) = {
                    let acks = self.acks.entry(epoch).or_default();
                    let inserted = acks.insert(node_id);
                    (inserted, acks.len() as u32)
                };
                let mut newly_destroyed = false;
                if let Some(n) = self.directory.committee_size(epoch) {
                    if count >= S::Faults::quorum(n) {
                        newly_destroyed = self.destroyed.insert(epoch);
                    }
                }
                Ok(Changed::from(inserted || newly_destroyed))
            }
            Command::AgreeQualifiedLogs {
                round,
                mut qualified,
            } => {
                // Normalize order so agreement is independent of proposal order.
                qualified.sort_by(|a, b| a.0.cmp(&b.0));
                match self.dkg_agreements.get(&round) {
                    // Idempotent re-agreement of the same set: accept silently.
                    Some(existing) if *existing == qualified => Ok(Changed::No),
                    // A different set for an already-agreed round: reject (S6).
                    Some(_) => Err(CommitteeError::DkgAgreementConflict(round)),
                    None => {
                        self.dkg_agreements.insert(round, qualified);
                        Ok(Changed::Yes)
                    }
                }
            }
            Command::CertifyEpoch { epoch, signature } => {
                self.directory.certify_epoch(epoch, &signature)
            }
        }
    }

    /// This state as a durable snapshot — encoded with [`MgmtSnapshot::to_body`].
    ///
    /// The directory contributes its `finalize_epoch` INPUTS (ascending, `Y_i` re-derived on
    /// restore) plus each epoch's entry and signature verbatim; the three bookkeeping
    /// structures go in verbatim.
    pub fn snapshot(&self) -> MgmtSnapshot<S> {
        MgmtSnapshot {
            epochs: self.directory.snapshot_epochs(),
            acks: self.acks.clone(),
            destroyed: self.destroyed.clone(),
            dkg_agreements: self.dkg_agreements.clone(),
        }
    }

    /// Rebuild the state from a decoded [`MgmtSnapshot`], under the CONFIGURED
    /// `keep_generations` (retention is live config, never snapshotted).
    ///
    /// The directory is rebuilt through [`EpochDirectory::finalize_epoch`] — the one
    /// constructor — in ascending `(epoch, generation)` order, so:
    /// * every `Y_i` is re-derived from the restored sharing (`Y_i = f(sharing)` by construction),
    ///   and a member outside the sharing fails loudly as [`CommitteeError::UnknownMember`]
    ///   rather than yielding a plausible-but-wrong verification key;
    /// * the retention prune drops the OLDEST generation, so shrinking `N` across a restart keeps
    ///   the newest `N` (what a live node would converge to on its next `Finalize`).
    ///
    /// The entries are seeded verbatim before the replay (they are signed artefacts, not
    /// derivable from the retained generations), and `acks` / `destroyed` / `dkg_agreements`
    /// are assigned VERBATIM. `destroyed` in particular
    /// MUST NOT be recomputed: an epoch enters it only when the quorum-th ack applies *while the
    /// directory already knows the committee size*, so replaying acks against a restored
    /// directory could destroy an epoch the original run had not.
    pub fn restore(
        snapshot: MgmtSnapshot<S>,
        keep_generations: usize,
        calendar: Calendar,
    ) -> Result<Self, CommitteeError> {
        let mut directory = EpochDirectory::new()
            .with_keep_generations(keep_generations)
            .with_calendar(calendar);
        // Entries first: they were built from the generation the epoch FIRST appeared with
        // (since pruned, possibly) and signed by the previous committee, so the replay below
        // must find them present rather than rebuild them from whatever generation survived.
        for e in &snapshot.epochs {
            if let Some(entry) = &e.entry {
                directory.seed_entry(e.epoch, entry.clone());
            }
        }
        for e in &snapshot.epochs {
            for g in &e.generations {
                let _ = directory.finalize_epoch(
                    e.epoch,
                    g.generation,
                    &g.sharing,
                    &g.att_sharing,
                    &g.members,
                    g.opens_day,
                    g.expires_day,
                )?;
            }
        }
        Ok(Self {
            directory,
            acks: snapshot.acks,
            destroyed: snapshot.destroyed,
            dkg_agreements: snapshot.dkg_agreements,
        })
    }

    /// The canonical directory produced by consensus — what nodes / the gateway /
    /// the BDP read.
    pub fn directory(&self) -> &EpochDirectory<S> {
        &self.directory
    }

    /// Whether `≥ t` nodes have confirmed erasure of `epoch`'s key (S4 complete).
    pub fn is_destroyed(&self, epoch: u32) -> bool {
        self.destroyed.contains(&epoch)
    }

    /// How many distinct nodes have confirmed erasure of `epoch`.
    pub fn ack_count(&self, epoch: u32) -> usize {
        self.acks.get(&epoch).map_or(0, BTreeSet::len)
    }

    /// The consensus-agreed canonical qualified-log set for a DKG `round` (sorted
    /// by dealer key), or `None` if not yet agreed. A finalizing node uses exactly
    /// these `(dealer, digest)` pairs so every node computes the same `PK_e`.
    pub fn dkg_qualified(&self, round: u64) -> Option<&QualifiedLogs<S>> {
        self.dkg_agreements.get(&round)
    }
}

#[cfg(test)]
mod tests {
    use super::{Command, ManagementState};
    use crate::management::dkg::{DealtKey, LocalCommittee};
    use crate::management::error::CommitteeError;
    use commonware_codec::{DecodeExt, Encode, EncodeSize};
    use commonware_cryptography::ed25519;
    use commonware_cryptography::Signer;
    use commonware_math::algebra::Random as _;
    use fp_core::{IdentityPublic, PsoFpV1};
    use rand::{rngs::StdRng, SeedableRng};

    type Suite = PsoFpV1;

    fn pk(seed: u64) -> IdentityPublic<Suite> {
        ed25519::PrivateKey::random(StdRng::seed_from_u64(seed)).public_key()
    }

    fn dealt() -> DealtKey<Suite> {
        let mut rng = StdRng::seed_from_u64(0xF1);
        LocalCommittee::<Suite>::generate(&mut rng, b"mgmt-codec", 5)
            .unwrap()
            .dealt_key()
    }

    /// `Command::Finalize` (carrying the ed25519 p2p keys) round-trips byte-for-byte through
    /// the mgmt codec, and `encode_size` matches the encoding — the wire contract every node
    /// must agree on (`Command` has no `PartialEq`, so re-encode equality is the check).
    #[test]
    fn finalize_round_trips_with_p2p_keys() {
        let d = dealt();
        let members: Vec<(u32, String, IdentityPublic<Suite>)> = d
            .shares
            .iter()
            .map(|s| {
                (
                    s.index.get(),
                    format!("node-{}:9000", s.index.get()),
                    pk(s.index.get() as u64),
                )
            })
            .collect();
        let cmd = Command::<Suite>::Finalize {
            epoch: 2907,
            generation: 1,
            opens_day: 10,
            expires_day: 40,
            sharing: d.sharing.clone(),
            att_sharing: d.att_sharing.clone(),
            members,
        };
        let bytes = cmd.encode();
        assert_eq!(bytes.len(), cmd.encode_size(), "encode_size mismatch");
        let back = Command::<Suite>::decode(bytes.clone()).expect("decode");
        assert_eq!(
            back.encode(),
            bytes,
            "Command::Finalize round-trip not byte-stable"
        );
        // The decoded members carry the exact ed25519 keys (not just the endpoints).
        if let Command::Finalize { members, .. } = back {
            assert_eq!(members.len(), 5);
            assert_eq!(
                members[0].2,
                pk(members[0].0 as u64),
                "p2p key survived the round-trip"
            );
        } else {
            panic!("decoded a different variant");
        }
    }

    /// `AgreeQualifiedLogs` is accept-first, order-independent, idempotent for the
    /// same set, and rejects a conflicting set for an already-agreed round (S6).
    #[test]
    fn agree_qualified_logs_accept_idempotent_reject_conflict() {
        let (a, b, c) = (pk(1), pk(2), pk(3));
        let mut state = ManagementState::<Suite>::new();

        // First agreement for round 7 (proposed in arbitrary order).
        let proposed = vec![(b.clone(), [2u8; 32]), (a.clone(), [1u8; 32])];
        assert!(state
            .apply(Command::AgreeQualifiedLogs {
                round: 7,
                qualified: proposed
            })
            .is_ok());

        // Stored sorted by dealer key (order-independent agreement).
        let mut expected = vec![(a.clone(), [1u8; 32]), (b.clone(), [2u8; 32])];
        expected.sort_by(|x, y| x.0.cmp(&y.0));
        assert_eq!(state.dkg_qualified(7), Some(&expected));

        // Idempotent: the same set (any order) is accepted, state unchanged.
        let same = vec![(a.clone(), [1u8; 32]), (b.clone(), [2u8; 32])];
        assert!(state
            .apply(Command::AgreeQualifiedLogs {
                round: 7,
                qualified: same
            })
            .is_ok());
        assert_eq!(state.dkg_qualified(7), Some(&expected));

        // Conflict: a different set for round 7 is rejected, original untouched.
        let conflicting = vec![(a, [1u8; 32]), (c.clone(), [9u8; 32])];
        let err = state
            .apply(Command::AgreeQualifiedLogs {
                round: 7,
                qualified: conflicting,
            })
            .unwrap_err();
        assert!(matches!(err, CommitteeError::DkgAgreementConflict(7)));
        assert_eq!(state.dkg_qualified(7), Some(&expected));

        // A different round is independent; an un-agreed round is None.
        assert!(state
            .apply(Command::AgreeQualifiedLogs {
                round: 8,
                qualified: vec![(c, [9u8; 32])]
            })
            .is_ok());
        assert!(state.dkg_qualified(9).is_none());
    }
}
