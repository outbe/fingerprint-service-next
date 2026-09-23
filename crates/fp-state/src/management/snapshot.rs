//! The durable snapshot of the management half — what makes a restarted node able to **serve**
//! what it served before its restart.
//!
//! The dedup half is rebuilt from its freezer checkpoints; the management half has no log to
//! replay (marshal never re-delivers an acked block), so without this it comes back EMPTY: no
//! `GetEpoch` for light nodes, no Pending→Live promotion, no `PK_e`/members for this host's own
//! gather. That is not a fork — the consensus digest is the dedup root alone — it is a node that
//! cannot do its job until a fresh `Finalize` happens to arrive.
//!
//! **Snapshot-on-change, not replay-from-log.** The management half moves only on the three
//! management commands (rarely); the dedup half moves every block. A snapshot written only when
//! the half actually moved therefore costs nothing per block, which is the entire reason this
//! design was chosen over replaying an archive — see [`Changed`](super::Changed).
//!
//! **What is encoded.** Only the `finalize_epoch` INPUTS per `(epoch, generation)` (window,
//! sharing, `(node_id, endpoint, p2p_key)` triples) plus the three bookkeeping structures
//! verbatim. Deliberately NOT encoded: `Member::verification_key` (re-derived from the sharing on
//! restore, so `Y_i = f(sharing)` cannot be violated by a corrupt snapshot) and
//! `keep_generations` (live config).
//!
//! **Two layers.** This module owns the BODY (its bytes and its format version); the durable
//! container is the storage layer's version-tagged `SidecarRecord`, which rides the dedup half's
//! atomic checkpoint commit. The split is deliberate: that container's decode is total over the
//! version byte (commonware's `Metadata::load` `expect`s its value codec, so a codec that rejected
//! an unknown version would PANIC inside `Metadata::init`, before the caller knows the resume
//! height and before any operator message could be printed), and the version is judged HERE, on
//! the recovery path, by [`MgmtSnapshot::from_body`].

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

use bytes::{Buf, BufMut, Bytes};
use commonware_codec::varint::UInt;
use commonware_codec::{EncodeSize, Error as CodecError, RangeCfg, Read, ReadExt, Write};
use commonware_cryptography::bls12381::primitives::sharing::ModeVersion;
use fp_core::epoch_entry::{EpochEntry, PK_ATT_LEN};
use fp_core::{FpSuite, IdentityPublic, Point, Sharing};

use crate::wire::{
    members_size, read_members, write_members, MAX_ACKS_PER_EPOCH, MAX_ACK_EPOCHS, MAX_DKG_ROUNDS,
    MAX_PARTICIPANTS, MAX_QUALIFIED, MAX_SNAPSHOT_EPOCHS, MAX_SNAPSHOT_GENERATIONS,
};

use super::directory::EpochEntryRecord;
use super::state::QualifiedLogs;

/// The snapshot body format this build writes and understands. **Never renumber** (the same
/// discipline as the `Command` wire tags): a restore that mis-reads a body would serve a wrong
/// directory. A body written with any other version is refused on the recovery path with an
/// operator message — never decoded on a best-effort basis.
///
/// Version 2 adds each generation's attestation sharing after its OPRF sharing; version 3
/// adds each epoch's canonical entry and predecessor signature after its generations.
pub const SNAPSHOT_FORMAT: u8 = 3;

/// The management-half bookkeeping maps, as stored (`acks`, `destroyed`, `dkg_agreements`).
type Acks = BTreeMap<u32, BTreeSet<u32>>;

/// Why a stored body could not be turned back into a [`MgmtSnapshot`].
#[derive(Debug, thiserror::Error)]
pub enum SnapshotError {
    /// The stored body carries a format version this build does not implement.
    #[error(
        "management snapshot format version {found} is not supported (this build writes and reads \
         version {supported}); a different build wrote this state. Restart the matching binary, \
         or wipe this node's FS store and re-sync from a peer"
    )]
    UnsupportedVersion {
        /// The version byte found in the store.
        found: u8,
        /// The version this build implements ([`SNAPSHOT_FORMAT`]).
        supported: u8,
    },
    /// The live state exceeds a bound this build's decoder enforces, so encoding it would
    /// produce a snapshot the same build could not read back.
    #[error(
        "management snapshot cannot be written: {len} {what} exceeds the decode bound of {max}. \
         Writing it would produce a snapshot THIS build cannot read at the next restart. The \
         unbounded bookkeeping is `dkg_agreements` (insert-only, never pruned); pruning it needs \
         its own change. Until then this node halts here rather than committing state it could \
         not recover"
    )]
    TooLarge {
        /// Which collection overflowed.
        what: &'static str,
        /// Its length.
        len: usize,
        /// The decoder's bound.
        max: usize,
    },
    /// The body's bytes did not decode (truncated / corrupt).
    #[error("management snapshot body did not decode: {0}")]
    Codec(#[from] CodecError),
}

/// One retained `(epoch, generation)` record's `finalize_epoch` inputs.
pub struct SnapshotGeneration<S: FpSuite> {
    /// The reshare generation (0 = the initial DKG).
    pub generation: u32,
    /// First valid day (`e_start`).
    pub opens_day: u64,
    /// Last valid day (`e_end + W`).
    pub expires_day: u64,
    /// The finalized public sharing (`PK_e` + the commitment polynomial) — every `Y_i` is
    /// re-derived from it on restore.
    pub sharing: Sharing<S::Variant>,
    /// The finalized attestation sharing (`PK_att` + its commitment polynomial) — every
    /// `Y_att_i` is re-derived from it on restore.
    pub att_sharing: Sharing<S::Variant>,
    /// Committee members as `(node_id, endpoint, ed25519 p2p key)`.
    pub members: Vec<(u32, String, IdentityPublic<S>)>,
}

/// One epoch's retained generations, ascending, plus its canonical entry.
pub struct SnapshotEpoch<S: FpSuite> {
    /// The epoch number.
    pub epoch: u32,
    /// The retained generations, ASCENDING (the retention prune drops the lowest).
    pub generations: Vec<SnapshotGeneration<S>>,
    /// The epoch's canonical entry and predecessor signature, verbatim — built from the
    /// generation the epoch first appeared with, which the prune may since have dropped.
    pub entry: Option<EpochEntryRecord<S>>,
}

/// The whole management half, as durable bytes.
pub struct MgmtSnapshot<S: FpSuite> {
    /// The directory's `finalize_epoch` inputs, ascending by epoch (and by generation within).
    pub epochs: Vec<SnapshotEpoch<S>>,
    /// `epoch → acking node ids` — verbatim, never recomputed.
    pub acks: Acks,
    /// The epochs whose key is provably destroyed — verbatim, because it is PATH-DEPENDENT: an
    /// epoch enters it only if the directory already knew the committee size when the quorum-th
    /// ack applied, so replaying acks against a restored directory can produce a different set.
    pub destroyed: BTreeSet<u32>,
    /// `DKG round → agreed qualified-log set`.
    pub dkg_agreements: BTreeMap<u64, QualifiedLogs<S>>,
}

/// Read config for a `BTreeSet<u32>` (`(len bound, element cfg)`).
type SetCfg = (RangeCfg<usize>, ());
/// Read config for `acks`: `BTreeMap<u32, BTreeSet<u32>>`.
type AcksCfg = (RangeCfg<usize>, ((), SetCfg));
/// Read config for `dkg_agreements`: `BTreeMap<u64, Vec<(IdentityPublic, [u8; 32])>>`.
type AgreementsCfg = (RangeCfg<usize>, ((), (RangeCfg<usize>, ((), ()))));

/// Read config for `acks`: `BTreeMap<u32, BTreeSet<u32>>`.
fn acks_cfg() -> AcksCfg {
    (
        RangeCfg::from(0..=MAX_ACK_EPOCHS),
        ((), (RangeCfg::from(0..=MAX_ACKS_PER_EPOCH), ())),
    )
}

/// Read config for `destroyed`: `BTreeSet<u32>`.
fn destroyed_cfg() -> SetCfg {
    (RangeCfg::from(0..=MAX_ACK_EPOCHS), ())
}

/// Read config for `dkg_agreements` — the qualified-set cfg is the one the mgmt `Command` codec
/// uses, so a snapshot can hold exactly what a command could carry.
fn agreements_cfg() -> AgreementsCfg {
    (
        RangeCfg::from(0..=MAX_DKG_ROUNDS),
        ((), (RangeCfg::from(0..=MAX_QUALIFIED), ((), ()))),
    )
}

impl<S: FpSuite> Write for MgmtSnapshot<S> {
    fn write(&self, buf: &mut impl BufMut) {
        UInt(self.epochs.len() as u64).write(buf);
        for e in &self.epochs {
            e.epoch.write(buf);
            UInt(e.generations.len() as u64).write(buf);
            for g in &e.generations {
                g.generation.write(buf);
                g.opens_day.write(buf);
                g.expires_day.write(buf);
                g.sharing.write(buf);
                g.att_sharing.write(buf);
                write_members::<S>(&g.members, buf);
            }
            write_entry::<S>(&e.entry, buf);
        }
        self.acks.write(buf);
        self.destroyed.write(buf);
        self.dkg_agreements.write(buf);
    }
}

impl<S: FpSuite> EncodeSize for MgmtSnapshot<S> {
    fn encode_size(&self) -> usize {
        UInt(self.epochs.len() as u64).encode_size()
            + self
                .epochs
                .iter()
                .map(|e| {
                    e.epoch.encode_size()
                        + UInt(e.generations.len() as u64).encode_size()
                        + e.generations
                            .iter()
                            .map(|g| {
                                g.generation.encode_size()
                                    + g.opens_day.encode_size()
                                    + g.expires_day.encode_size()
                                    + g.sharing.encode_size()
                                    + g.att_sharing.encode_size()
                                    + members_size::<S>(&g.members)
                            })
                            .sum::<usize>()
                        + entry_size::<S>(&e.entry)
                })
                .sum::<usize>()
            + self.acks.encode_size()
            + self.destroyed.encode_size()
            + self.dkg_agreements.encode_size()
    }
}

impl<S: FpSuite> Read for MgmtSnapshot<S> {
    type Cfg = ();
    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let n_epochs = bounded_len(buf, MAX_SNAPSHOT_EPOCHS, "too many epochs")?;
        let mut epochs: Vec<SnapshotEpoch<S>> = Vec::with_capacity(n_epochs.min(1024));
        for _ in 0..n_epochs {
            let epoch = u32::read(buf)?;
            // Ascending order is what makes the retention prune drop the OLDEST generation on
            // replay; enforce it here so a hand-edited or mis-ordered body cannot silently
            // discard the newest records.
            if let Some(last) = epochs.last() {
                if epoch <= last.epoch {
                    return Err(CodecError::Invalid("MgmtSnapshot", "epochs not ascending"));
                }
            }
            let n_gens = bounded_len(buf, MAX_SNAPSHOT_GENERATIONS, "too many generations")?;
            let mut generations: Vec<SnapshotGeneration<S>> = Vec::with_capacity(n_gens.min(1024));
            for _ in 0..n_gens {
                let generation = u32::read(buf)?;
                if let Some(last) = generations.last() {
                    if generation <= last.generation {
                        return Err(CodecError::Invalid(
                            "MgmtSnapshot",
                            "generations not ascending",
                        ));
                    }
                }
                let opens_day = u64::read(buf)?;
                let expires_day = u64::read(buf)?;
                // The `Sharing` cfg is the one the mgmt `Command` codec uses (same bound, same
                // mode version), so a snapshot can hold exactly what a command could carry.
                let cfg = (
                    NonZeroU32::new(MAX_PARTICIPANTS).expect("nonzero"),
                    ModeVersion::v0(),
                );
                let sharing = Sharing::<S::Variant>::read_cfg(buf, &cfg)?;
                let att_sharing = Sharing::<S::Variant>::read_cfg(buf, &cfg)?;
                let members = read_members::<S>(buf, "MgmtSnapshot")?;
                generations.push(SnapshotGeneration {
                    generation,
                    opens_day,
                    expires_day,
                    sharing,
                    att_sharing,
                    members,
                });
            }
            let entry = read_entry::<S>(buf, epoch)?;
            epochs.push(SnapshotEpoch {
                epoch,
                generations,
                entry,
            });
        }
        let acks = Acks::read_cfg(buf, &acks_cfg())?;
        let destroyed = BTreeSet::<u32>::read_cfg(buf, &destroyed_cfg())?;
        let dkg_agreements = BTreeMap::<u64, QualifiedLogs<S>>::read_cfg(buf, &agreements_cfg())?;
        Ok(Self {
            epochs,
            acks,
            destroyed,
            dkg_agreements,
        })
    }
}

/// `Option<EpochEntryRecord>`: a presence byte, then the entry's fields (the epoch number is
/// the enclosing record's), then a presence byte and the compressed G1 signature.
fn write_entry<S: FpSuite>(entry: &Option<EpochEntryRecord<S>>, buf: &mut impl BufMut) {
    let Some(rec) = entry else {
        0u8.write(buf);
        return;
    };
    1u8.write(buf);
    rec.entry.pk_att.write(buf);
    (rec.entry.dst.len() as u8).write(buf);
    buf.put_slice(&rec.entry.dst);
    rec.entry.start_wwd.write(buf);
    rec.entry.members_hash.write(buf);
    rec.entry.prev_hash.write(buf);
    match &rec.sig_prev {
        Some(sig) => {
            1u8.write(buf);
            sig.write(buf);
        }
        None => 0u8.write(buf),
    }
}

/// Encoded size of [`write_entry`]'s output.
fn entry_size<S: FpSuite>(entry: &Option<EpochEntryRecord<S>>) -> usize {
    match entry {
        None => 1,
        Some(rec) => {
            1 + PK_ATT_LEN
                + 1
                + rec.entry.dst.len()
                + 4
                + 32
                + 32
                + 1
                + rec.sig_prev.as_ref().map_or(0, |s| s.encode_size())
        }
    }
}

/// Inverse of [`write_entry`]. The entry's own rules (`dst` length, `pk_att` shape) are
/// re-checked through [`EpochEntry::new`], so a corrupt body cannot seed an entry a live node
/// would never have built.
fn read_entry<S: FpSuite>(
    buf: &mut impl Buf,
    epoch: u32,
) -> Result<Option<EpochEntryRecord<S>>, CodecError> {
    match u8::read(buf)? {
        0 => return Ok(None),
        1 => {}
        _ => return Err(CodecError::Invalid("MgmtSnapshot", "entry presence byte")),
    }
    let pk_att = <[u8; PK_ATT_LEN]>::read(buf)?;
    let dst_len = u8::read(buf)? as usize;
    if buf.remaining() < dst_len {
        return Err(CodecError::Invalid("MgmtSnapshot", "entry dst truncated"));
    }
    let mut dst = vec![0u8; dst_len];
    buf.copy_to_slice(&mut dst);
    let start_wwd = u32::read(buf)?;
    let members_hash = <[u8; 32]>::read(buf)?;
    let prev_hash = <[u8; 32]>::read(buf)?;
    let entry = EpochEntry::new(epoch, pk_att, dst, start_wwd, members_hash, prev_hash)
        .map_err(|_| CodecError::Invalid("MgmtSnapshot", "entry violates the layout rules"))?;
    let sig_prev = match u8::read(buf)? {
        0 => None,
        1 => Some(<Point<S>>::read(buf)?),
        _ => {
            return Err(CodecError::Invalid(
                "MgmtSnapshot",
                "entry signature presence byte",
            ))
        }
    };
    Ok(Some(EpochEntryRecord { entry, sig_prev }))
}

/// Read a `UInt` count and reject it above `max` BEFORE anything allocates.
fn bounded_len(buf: &mut impl Buf, max: usize, msg: &'static str) -> Result<usize, CodecError> {
    let n: u64 = UInt::<u64>::read(buf)?.into();
    let n = usize::try_from(n).map_err(|_| CodecError::Invalid("MgmtSnapshot", "len"))?;
    if n > max {
        return Err(CodecError::Invalid("MgmtSnapshot", msg));
    }
    Ok(n)
}

impl<S: FpSuite> MgmtSnapshot<S> {
    /// The encoded body — what a [`SNAPSHOT_FORMAT`]-versioned durable record carries.
    pub fn to_body(&self) -> Bytes {
        let mut body = Vec::with_capacity(self.encode_size());
        self.write(&mut body);
        Bytes::from(body)
    }

    /// Refuse to encode a snapshot this build could not read back.
    ///
    /// [`Self::write`] cannot fail — `Write` returns `()` — so nothing stops it emitting a
    /// length that [`Self::from_body`]'s bounds reject. That asymmetry is a delayed, deterministic
    /// self-brick: the node keeps committing snapshots happily and then cannot decode its own
    /// state at the next restart, with no earlier signal. `dkg_agreements` makes it reachable
    /// rather than theoretical — it is insert-only and never pruned, so a long-running node walks
    /// towards [`MAX_DKG_ROUNDS`] on its own.
    ///
    /// So check the write side against the read side's bounds and fail HERE, at the commit that
    /// would have written it, where the operator still has an intact store and a legible error.
    /// Pruning the unbounded bookkeeping is the real fix and is safe in principle — the management
    /// half is not in the consensus root — but it changes management semantics, so it belongs in
    /// its own change rather than being smuggled into an encoder.
    pub fn validate(&self) -> Result<(), SnapshotError> {
        let over = |what: &'static str, len: usize, max: usize| {
            (len > max).then_some(SnapshotError::TooLarge { what, len, max })
        };
        let first = over("epochs", self.epochs.len(), MAX_SNAPSHOT_EPOCHS)
            .or_else(|| over("acks epochs", self.acks.len(), MAX_ACK_EPOCHS))
            .or_else(|| over("destroyed epochs", self.destroyed.len(), MAX_ACK_EPOCHS))
            .or_else(|| over("dkg rounds", self.dkg_agreements.len(), MAX_DKG_ROUNDS))
            .or_else(|| {
                self.epochs.iter().find_map(|e| {
                    over(
                        "generations of one epoch",
                        e.generations.len(),
                        MAX_SNAPSHOT_GENERATIONS,
                    )
                })
            })
            .or_else(|| {
                self.acks
                    .values()
                    .find_map(|a| over("acks of one epoch", a.len(), MAX_ACKS_PER_EPOCH))
            })
            .or_else(|| {
                self.dkg_agreements
                    .values()
                    .find_map(|q| over("qualified logs of one round", q.len(), MAX_QUALIFIED))
            });
        match first {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Decode a stored body, refusing any `version` this build does not implement — never
    /// decoding one on a best-effort basis, and never returning a partial snapshot.
    pub fn from_body(version: u8, body: &Bytes) -> Result<Self, SnapshotError> {
        if version != SNAPSHOT_FORMAT {
            return Err(SnapshotError::UnsupportedVersion {
                found: version,
                supported: SNAPSHOT_FORMAT,
            });
        }
        let mut buf = body.clone();
        let snapshot = Self::read_cfg(&mut buf, &())?;
        if buf.has_remaining() {
            return Err(SnapshotError::Codec(CodecError::Invalid(
                "MgmtSnapshot",
                "trailing bytes after the body",
            )));
        }
        Ok(snapshot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::management::dkg::{DealtKey, LocalCommittee};
    use commonware_codec::Encode;
    use commonware_cryptography::{ed25519, Signer};
    use commonware_math::algebra::Random as _;
    use fp_core::PsoFpV1;
    use rand::{rngs::StdRng, SeedableRng};

    type Suite = PsoFpV1;

    fn dealt(seed: u64) -> DealtKey<Suite> {
        let mut rng = StdRng::seed_from_u64(seed);
        LocalCommittee::<Suite>::generate(&mut rng, b"snapshot", 5)
            .unwrap()
            .dealt_key()
    }

    fn members(d: &DealtKey<Suite>) -> Vec<(u32, String, IdentityPublic<Suite>)> {
        d.shares
            .iter()
            .map(|s| {
                let key = ed25519::PrivateKey::random(StdRng::seed_from_u64(s.index.get() as u64))
                    .public_key();
                (s.index.get(), format!("node-{}:9000", s.index.get()), key)
            })
            .collect()
    }

    /// A snapshot of every field — three epochs, three generations each, a non-empty ack tally, a
    /// destroyed epoch and two DKG rounds — round-trips byte-for-byte, and `encode_size` matches
    /// the encoding (the contract the durable store's in-place-overwrite branch relies on).
    fn full_snapshot() -> MgmtSnapshot<Suite> {
        let d = dealt(0xF1);
        let epochs = (0..3u32)
            .map(|epoch| SnapshotEpoch {
                epoch,
                entry: None,
                generations: (0..3u32)
                    .map(|generation| SnapshotGeneration {
                        generation,
                        opens_day: epoch as u64 * 7,
                        expires_day: epoch as u64 * 7 + 27,
                        sharing: d.sharing.clone(),
                        att_sharing: d.att_sharing.clone(),
                        members: members(&d),
                    })
                    .collect(),
            })
            .collect();
        MgmtSnapshot {
            epochs,
            acks: BTreeMap::from([(0, BTreeSet::from([1, 2, 3])), (2, BTreeSet::from([4]))]),
            destroyed: BTreeSet::from([0]),
            dkg_agreements: BTreeMap::from([
                (
                    0u64,
                    d.members
                        .iter()
                        .map(|id| (id.clone(), [7u8; 32]))
                        .collect::<QualifiedLogs<Suite>>(),
                ),
                (9u64, vec![(d.members[0].clone(), [9u8; 32])]),
            ]),
        }
    }

    #[test]
    fn snapshot_round_trips_byte_for_byte() {
        let snap = full_snapshot();
        let bytes = snap.to_body();
        assert_eq!(
            bytes.len(),
            snap.encode_size(),
            "encode_size must match the encoding"
        );
        let back = MgmtSnapshot::<Suite>::from_body(SNAPSHOT_FORMAT, &bytes).expect("decode");
        assert_eq!(
            back.to_body(),
            bytes,
            "snapshot round-trip is not byte-stable"
        );
        // The bookkeeping structures come back exactly (they are restored verbatim).
        assert_eq!(back.acks, snap.acks);
        assert_eq!(back.destroyed, snap.destroyed);
        assert_eq!(back.dkg_agreements, snap.dkg_agreements);
        assert_eq!(back.epochs.len(), 3);
        assert_eq!(back.epochs[1].generations[2].generation, 2);
        assert_eq!(back.epochs[1].generations[2].members, members(&dealt(0xF1)));
        assert_eq!(back.epochs[2].generations[0].opens_day, 14);
    }

    /// A body written by a build this one does not know is REFUSED, not read on a best-effort
    /// basis — and the refusal names both versions.
    #[test]
    fn an_unknown_format_version_is_refused() {
        let body = full_snapshot().to_body();
        let err = MgmtSnapshot::<Suite>::from_body(SNAPSHOT_FORMAT + 1, &body)
            .map(|_| ())
            .unwrap_err();
        assert!(
            matches!(err, SnapshotError::UnsupportedVersion { found, supported }
                if found == SNAPSHOT_FORMAT + 1 && supported == SNAPSHOT_FORMAT),
            "got {err}"
        );
    }

    /// Truncated and over-long bodies both fail, and neither yields a snapshot.
    #[test]
    fn a_corrupt_body_fails_to_decode() {
        let body = full_snapshot().to_body();
        let truncated = body.slice(0..body.len() - 1);
        assert!(matches!(
            MgmtSnapshot::<Suite>::from_body(SNAPSHOT_FORMAT, &truncated),
            Err(SnapshotError::Codec(_))
        ));
        let mut padded = body.to_vec();
        padded.push(0);
        let err = MgmtSnapshot::<Suite>::from_body(SNAPSHOT_FORMAT, &Bytes::from(padded))
            .map(|_| ())
            .unwrap_err();
        assert!(err.to_string().contains("trailing bytes"), "got {err}");
    }

    /// A count above its bound is rejected BEFORE it allocates, and out-of-order epochs /
    /// generations are rejected outright — ascending order is what makes the retention prune on
    /// restore drop the OLDEST generation rather than the newest.
    #[test]
    fn bounds_and_ordering_are_enforced_on_decode() {
        // An epoch count one past MAX_SNAPSHOT_EPOCHS.
        let mut buf = Vec::new();
        UInt(MAX_SNAPSHOT_EPOCHS as u64 + 1).write(&mut buf);
        let err = MgmtSnapshot::<Suite>::from_body(SNAPSHOT_FORMAT, &Bytes::from(buf))
            .map(|_| ())
            .unwrap_err();
        assert!(err.to_string().contains("too many epochs"), "got {err}");

        // A descending epoch pair.
        let d = dealt(0xF1);
        let one = |epoch: u32| SnapshotEpoch::<Suite> {
            epoch,
            entry: None,
            generations: vec![SnapshotGeneration {
                generation: 0,
                opens_day: 0,
                expires_day: 27,
                sharing: d.sharing.clone(),
                att_sharing: d.att_sharing.clone(),
                members: members(&d),
            }],
        };
        let descending = MgmtSnapshot::<Suite> {
            epochs: vec![one(5), one(1)],
            acks: BTreeMap::new(),
            destroyed: BTreeSet::new(),
            dkg_agreements: BTreeMap::new(),
        };
        let err = MgmtSnapshot::<Suite>::from_body(SNAPSHOT_FORMAT, &descending.to_body())
            .map(|_| ())
            .unwrap_err();
        assert!(
            err.to_string().contains("epochs not ascending"),
            "got {err}"
        );

        // A descending generation pair within one epoch.
        let gen = |generation: u32| SnapshotGeneration::<Suite> {
            generation,
            opens_day: 0,
            expires_day: 27,
            sharing: d.sharing.clone(),
            att_sharing: d.att_sharing.clone(),
            members: members(&d),
        };
        let bad_gens = MgmtSnapshot::<Suite> {
            epochs: vec![SnapshotEpoch {
                epoch: 0,
                entry: None,
                generations: vec![gen(3), gen(1)],
            }],
            acks: BTreeMap::new(),
            destroyed: BTreeSet::new(),
            dkg_agreements: BTreeMap::new(),
        };
        let err = MgmtSnapshot::<Suite>::from_body(SNAPSHOT_FORMAT, &bad_gens.to_body())
            .map(|_| ())
            .unwrap_err();
        assert!(
            err.to_string().contains("generations not ascending"),
            "got {err}"
        );
    }

    /// The write path must refuse what the read path would reject, at the commit that would have
    /// written it — otherwise the asymmetry surfaces as a node that cannot decode its own state at
    /// the next restart, long after the cause. `dkg_agreements` is the collection that gets there
    /// on its own: insert-only, never pruned.
    #[test]
    fn a_snapshot_too_large_to_read_back_is_refused_before_it_is_written() {
        let ok = full_snapshot();
        assert!(ok.validate().is_ok(), "a realistic snapshot must validate");

        let mut over = MgmtSnapshot::<Suite> {
            epochs: Vec::new(),
            acks: BTreeMap::new(),
            destroyed: BTreeSet::new(),
            dkg_agreements: (0..=MAX_DKG_ROUNDS as u64)
                .map(|r| (r, Vec::new()))
                .collect(),
        };
        match over.validate() {
            Err(SnapshotError::TooLarge { what, len, max }) => {
                assert_eq!(what, "dkg rounds");
                assert_eq!(len, MAX_DKG_ROUNDS + 1);
                assert_eq!(max, MAX_DKG_ROUNDS);
            }
            other => panic!("a snapshot past the decode bound must be refused, got {other:?}"),
        }
        // And it is genuinely unreadable, which is what makes refusing it the right call rather
        // than mere caution: encode it anyway and the same build cannot decode it.
        let body = over.to_body();
        assert!(
            MgmtSnapshot::<Suite>::from_body(SNAPSHOT_FORMAT, &body).is_err(),
            "the bound this refuses to write is the bound the decoder enforces"
        );

        over.dkg_agreements.pop_last();
        assert!(
            over.validate().is_ok(),
            "back under the bound, it validates again"
        );
    }

    /// An epoch's canonical entry and predecessor signature ride the snapshot verbatim and
    /// survive a restore even when the generation they were built from has been pruned — a
    /// rebuilt entry from a newer generation would carry a different `members_hash`, breaking
    /// the signature the previous committee made.
    #[test]
    fn entries_and_signatures_survive_a_restore_past_the_prune() {
        use crate::management::{Command, ManagementState};
        use fp_canonical::Calendar;
        use fp_core::FpSuite as _;

        let k0 = dealt(0xE0);
        let k1 = dealt(0xE1);
        let calendar = Calendar::production(1_767_225_600);
        let mut state = ManagementState::<Suite>::with_keep_generations(1).with_calendar(calendar);
        let finalize =
            |epoch: u32, generation: u32, d: &DealtKey<Suite>| Command::<Suite>::Finalize {
                epoch,
                generation,
                opens_day: epoch as u64 * 7,
                expires_day: epoch as u64 * 7 + 27,
                sharing: d.sharing.clone(),
                att_sharing: d.att_sharing.clone(),
                members: members(d),
            };
        let _ = state.apply(finalize(0, 0, &k0)).unwrap();
        let _ = state.apply(finalize(1, 0, &k1)).unwrap();
        let entry1 = state.directory().entry(1).unwrap().entry.clone();
        let need = k0.att_sharing.required() as usize;
        let parts: Vec<_> = k0.att_shares[..need]
            .iter()
            .map(|s| PsoFpV1::sign_handle_partial(s, &entry1.digest()))
            .collect();
        let sig = PsoFpV1::compress(&PsoFpV1::combine_handle(&k0.att_sharing, &parts).unwrap());
        let _ = state
            .apply(Command::CertifyEpoch {
                epoch: 1,
                signature: sig.clone().try_into().unwrap(),
            })
            .unwrap();
        // Generation 1 of epoch 1 with the members rotated (a different `Y_i` per node id, as
        // a reshare produces) prunes generation 0 under keep = 1.
        let mut gen1 = finalize(1, 1, &k1);
        if let Command::Finalize { members: m, .. } = &mut gen1 {
            m.rotate_left(1);
        }
        let _ = state.apply(gen1).unwrap();
        assert_eq!(
            state.directory().list_generations(1),
            vec![1],
            "generation 0 is pruned"
        );

        let snap = state.snapshot();
        let body = snap.to_body();
        assert_eq!(body.len(), snap.encode_size());
        let back = MgmtSnapshot::<Suite>::from_body(SNAPSHOT_FORMAT, &body).expect("decode");
        assert_eq!(
            back.to_body(),
            body,
            "byte-stable with entries and a signature"
        );
        let restored = ManagementState::<Suite>::restore(back, 1, calendar).expect("restore");
        let rec = restored.directory().entry(1).expect("entry 1 restored");
        assert_eq!(
            rec.entry, entry1,
            "the ORIGINAL entry, not one rebuilt from generation 1"
        );
        assert_eq!(
            PsoFpV1::compress(&rec.sig_prev.expect("signature restored")),
            sig
        );
        assert!(PsoFpV1::verify_handle(
            k0.att_sharing.public(),
            &rec.entry.digest(),
            &rec.sig_prev.unwrap()
        ));
        assert_eq!(
            restored.directory().entry(0).unwrap().entry,
            state.directory().entry(0).unwrap().entry
        );
    }

    /// The snapshot of an EMPTY half is a valid snapshot — that is what makes "absent" mean
    /// "lost partition" rather than "nothing has happened yet".
    #[test]
    fn an_empty_snapshot_round_trips() {
        let empty = MgmtSnapshot::<Suite> {
            epochs: Vec::new(),
            acks: BTreeMap::new(),
            destroyed: BTreeSet::new(),
            dkg_agreements: BTreeMap::new(),
        };
        let body = empty.to_body();
        assert!(!body.is_empty(), "even an empty half encodes to real bytes");
        let back = MgmtSnapshot::<Suite>::from_body(SNAPSHOT_FORMAT, &body).expect("decode");
        assert!(back.epochs.is_empty() && back.acks.is_empty() && back.dkg_agreements.is_empty());
        assert_eq!(
            body.encode().len(),
            body.len() + UInt(body.len() as u64).encode_size()
        );
    }
}
