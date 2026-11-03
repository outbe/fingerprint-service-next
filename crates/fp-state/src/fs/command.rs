//! `FsCommand` — the unified, totally-ordered input to the one FS state machine.
//!
//! Folds the management plane's `Command` (DKG agreement + epoch lifecycle) and the dedup
//! mutations (Claim/Seal/Evict) into one enum carried inline in each block — the ONE
//! ordered-log wire codec (the parallel `DedupCommand` enum it superseded is deleted).
//!
//! Wire tags are a single flat space `0..=6`: the dedup variants keep `0/1/2` (their
//! encoding is unchanged from the pre-unification dedup codec, now pinned by this module's
//! **golden vectors** — the sole byte anchor) and the management variants are **renumbered**
//! `0/1/2 → 3/4/5`. This is a fresh codec (not a verbatim reuse of the mgmt codec) — safe
//! because the transient mgmt plane persists no log, so no old frame can mis-decode.
//! `Finalize` gains a `generation` field for the proactive-reshare model (same `PK_e`,
//! refreshed shares → new per-node `Y_i`). `Certify` (tag `6`) is appended after them — a new
//! tag rather than a change to `Seal`, since the certificate is agreed after the seal applies.
//! `CertifyEpoch` (tag `7`) is the same move for the epoch directory: the previous committee's
//! signature over an epoch's canonical entry, agreed after that epoch's `Finalize` applies.

use std::num::NonZeroU32;

use crate::dedup::{ClaimEntry, LoaderContext, MAX_CLAIMS_PER_BATCH};
use crate::management::QualifiedLogs;
use bytes::{Buf, BufMut};
use commonware_codec::{
    EncodeSize, Error as CodecError, FixedSize, RangeCfg, Read, ReadExt, Write,
};
use commonware_cryptography::bls12381::primitives::sharing::ModeVersion;
use fp_core::{FpSuite, IdentityPublic, Sharing};
// Decode bounds + the members codec live in [`crate::wire`] — the single source of truth
// shared with the byte-compatible mgmt `Command` codec and fp-p2p's directory frame.
use crate::wire::{members_size, read_members, write_members, MAX_PARTICIPANTS, MAX_QUALIFIED};

// Flat wire tags for the unified codec. Dedup `0/1/2` unchanged; mgmt renumbered `3/4/5`.
const TAG_CLAIM_BATCH: u8 = 0;
const TAG_SEAL: u8 = 1;
const TAG_EVICT: u8 = 2;
const TAG_FINALIZE: u8 = 3;
const TAG_DESTRUCTION_ACK: u8 = 4;
const TAG_AGREE_QUALIFIED: u8 = 5;
const TAG_CERTIFY: u8 = 6;
const TAG_CERTIFY_EPOCH: u8 = 7;

/// A single mutation the FS Simplex totally-orders — the union of the committee/key
/// lifecycle (from the mgmt `Command`) and the dedup mutations (Claim/Seal/Evict, applied
/// by `DedupState::{apply_claim_batch, apply_seal, apply_evict}`).
pub enum FsCommand<S: FpSuite> {
    // ── dedup (tags 0..=2, byte-pinned by the golden vectors below) ───────────────
    /// Claim a page of fingerprints under one batch cursor.
    ClaimBatch {
        /// The FS fingerprint-epoch bucket.
        fs_epoch: u32,
        /// The page's claims `(F, loader_context)`.
        claims: Vec<ClaimEntry>,
    },
    /// Propose an attempt at a batch: bind its declared contents to the cursor's
    /// consensus-finalized claim pool, then record the attempt as `Proposed`.
    ///
    /// Carries only what the FS can check. The pre-plan `cfold`/`total_c` are gone: they range
    /// over `C`, which the FS does not hold, so replicating them through consensus only to store
    /// them unchecked bought nothing. The batch's amount aggregate reaches L2 through the
    /// enclave's quote instead.
    Seal {
        /// The batch cursor being sealed.
        ctx: LoaderContext,
        /// The claim pool being sealed: the fs-epoch the sealed records' claims were made
        /// under. A cursor whose records settled in two epochs holds two pools and is sealed
        /// once per pool; the bindings run on this pool alone.
        fs_epoch: u32,
        /// The record count, bound to the cursor's finalized first-claim pool.
        count: u64,
        /// The batch's fold over its won records — the one declared aggregate the FS can
        /// **recompute**, since it holds every finalized `F`, and does, on every seal. See the
        /// wire contract on `SealBatchRequest.f_fold`.
        f_fold: [u8; 32],
        /// The 20-byte L2 address of the attester that asked for this seal, as the front door
        /// **established it**: the enclave's signature verified, and L2 holds that enclave as an
        /// active deployment of this attester.
        /// A seal that failed that check never becomes a command, so this address is an
        /// established fact by the time it is replicated — which is what lets the seal record
        /// carry it and `GetSealedBatch` certify from it.
        attester: [u8; 20],
        /// The BDP-supplied 32-byte per-attempt seal id the enclave signed over, carried into
        /// state for the same reason: it is an input to the handle message the committee signs.
        seal_id: [u8; 32],
    },
    /// Attach the committee's certificate to an already-sealed cursor's record.
    ///
    /// A **separate command** rather than a field on `Seal`, because the signature can only be
    /// gathered once the seal is finalized: the message binds the record's count, fold and day,
    /// which are the apply's output, not the request's input. The serving node runs the round
    /// and submits this; every replica then applies the same verified certificate, so a later
    /// `GetSealedBatch` on any node returns the identical bytes without signing anything.
    ///
    /// The apply is deterministic and self-contained (see `FsState::apply`): the attempt must be
    /// proposed, its record must not already carry a certificate (first write wins; a duplicate is
    /// a no-op), `group_key` must be the key replicated state knows for `fs_epoch`, and the
    /// signature must verify over the handle message rebuilt from the record.
    Certify {
        /// The sealed batch cursor being certified.
        ctx: LoaderContext,
        /// The pool the sealed record lives in (`Seal::fs_epoch`): which of the cursor's seals
        /// this certificate is for.
        pool_epoch: u32,
        /// The attempt being certified (`Seal::seal_id`): attempts at a batch coexist, and each
        /// has its own handle.
        seal_id: [u8; 32],
        /// The committee **signing** epoch — the epoch whose key made the signature, which is
        /// the one live at certification time (not necessarily the record's claim-pool epoch).
        fs_epoch: u32,
        /// That epoch's threshold public key: BLS12-381 G2, compressed.
        group_key: [u8; 96],
        /// The threshold BLS signature over the handle message: BLS12-381 G1, compressed.
        signature: [u8; 48],
    },
    /// Drop a whole fs-epoch bucket past its retention window.
    Evict {
        /// The fs-epoch bucket to drop.
        fs_epoch: u32,
    },
    // ── committee / key lifecycle (tags 3..=5, from the mgmt `Command`) ──────────
    /// Publish an epoch/generation's PUBLIC key material (`PK_e` + each `Y_e,i` + members +
    /// window). A reshare carries the SAME `PK_e` with a new `generation`'s `Y_i`; a
    /// different `PK_e` for a finalized epoch is a split-brain. Never a secret share.
    Finalize {
        /// Epoch number.
        epoch: u32,
        /// Reshare generation within the epoch (`0` = initial DKG); same `PK_e`, new `Y_i`.
        generation: u32,
        /// First valid day (`e_start`).
        opens_day: u64,
        /// Last valid day (`e_end + W`).
        expires_day: u64,
        /// The finalized public OPRF sharing (`PK_e` + each `Y_{e,i}`).
        sharing: Sharing<S::Variant>,
        /// The finalized public attestation sharing (`PK_att` + each `Y_att_{e,i}`).
        att_sharing: Sharing<S::Variant>,
        /// Committee members `(node_id, endpoint, ed25519 p2p public key)`. The p2p key is
        /// published so a storage-less light node can gateway to the committee.
        members: Vec<(u32, String, IdentityPublic<S>)>,
    },
    /// A committee node confirms it erased its share of `epoch` (key-erasure quorum).
    DestructionAck {
        /// The epoch whose share was erased.
        epoch: u32,
        /// The confirming node's participant index.
        node_id: u32,
    },
    /// Agree the canonical qualified-dealer-log set for a DKG/reshare `round`.
    AgreeQualifiedLogs {
        /// The DKG/reshare round.
        round: u64,
        /// `(dealer identity, log digest)`, sorted by dealer key.
        qualified: QualifiedLogs<S>,
    },
    /// Attach the epoch `e−1` committee's threshold signature over epoch `e`'s canonical
    /// directory entry (the mgmt `Command::CertifyEpoch`): verified on every replica under the
    /// directory's own `PK_att` of epoch `e−1`, first write wins.
    CertifyEpoch {
        /// The epoch whose entry is certified (`≥ 1`).
        epoch: u32,
        /// The signature over the entry digest: BLS12-381 G1, compressed.
        signature: [u8; 48],
    },
}

// Manual `Clone` so the marker `S` need not be `Clone` (every payload is).
impl<S: FpSuite> Clone for FsCommand<S> {
    fn clone(&self) -> Self {
        match self {
            FsCommand::ClaimBatch { fs_epoch, claims } => FsCommand::ClaimBatch {
                fs_epoch: *fs_epoch,
                claims: claims.clone(),
            },
            FsCommand::Seal {
                ctx,
                fs_epoch,
                count,
                f_fold,
                attester,
                seal_id,
            } => FsCommand::Seal {
                ctx: *ctx,
                fs_epoch: *fs_epoch,
                count: *count,
                f_fold: *f_fold,
                attester: *attester,
                seal_id: *seal_id,
            },
            FsCommand::Certify {
                ctx,
                pool_epoch,
                seal_id,
                fs_epoch,
                group_key,
                signature,
            } => FsCommand::Certify {
                ctx: *ctx,
                pool_epoch: *pool_epoch,
                seal_id: *seal_id,
                fs_epoch: *fs_epoch,
                group_key: *group_key,
                signature: *signature,
            },
            FsCommand::Evict { fs_epoch } => FsCommand::Evict {
                fs_epoch: *fs_epoch,
            },
            FsCommand::Finalize {
                epoch,
                generation,
                opens_day,
                expires_day,
                sharing,
                att_sharing,
                members,
            } => FsCommand::Finalize {
                epoch: *epoch,
                generation: *generation,
                opens_day: *opens_day,
                expires_day: *expires_day,
                sharing: sharing.clone(),
                att_sharing: att_sharing.clone(),
                members: members.clone(),
            },
            FsCommand::DestructionAck { epoch, node_id } => FsCommand::DestructionAck {
                epoch: *epoch,
                node_id: *node_id,
            },
            FsCommand::AgreeQualifiedLogs { round, qualified } => FsCommand::AgreeQualifiedLogs {
                round: *round,
                qualified: qualified.clone(),
            },
            FsCommand::CertifyEpoch { epoch, signature } => FsCommand::CertifyEpoch {
                epoch: *epoch,
                signature: *signature,
            },
        }
    }
}

impl<S: FpSuite> Write for FsCommand<S> {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            FsCommand::ClaimBatch { fs_epoch, claims } => {
                TAG_CLAIM_BATCH.write(buf);
                fs_epoch.write(buf);
                claims.write(buf);
            }
            FsCommand::Seal {
                ctx,
                fs_epoch,
                count,
                f_fold,
                attester,
                seal_id,
            } => {
                TAG_SEAL.write(buf);
                ctx.write(buf);
                fs_epoch.write(buf);
                count.write(buf);
                f_fold.write(buf);
                attester.write(buf);
                seal_id.write(buf);
            }
            FsCommand::Certify {
                ctx,
                pool_epoch,
                seal_id,
                fs_epoch,
                group_key,
                signature,
            } => {
                TAG_CERTIFY.write(buf);
                ctx.write(buf);
                pool_epoch.write(buf);
                seal_id.write(buf);
                fs_epoch.write(buf);
                group_key.write(buf);
                signature.write(buf);
            }
            FsCommand::Evict { fs_epoch } => {
                TAG_EVICT.write(buf);
                fs_epoch.write(buf);
            }
            FsCommand::Finalize {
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
            FsCommand::DestructionAck { epoch, node_id } => {
                TAG_DESTRUCTION_ACK.write(buf);
                epoch.write(buf);
                node_id.write(buf);
            }
            FsCommand::AgreeQualifiedLogs { round, qualified } => {
                TAG_AGREE_QUALIFIED.write(buf);
                round.write(buf);
                qualified.write(buf);
            }
            FsCommand::CertifyEpoch { epoch, signature } => {
                TAG_CERTIFY_EPOCH.write(buf);
                epoch.write(buf);
                signature.write(buf);
            }
        }
    }
}

impl<S: FpSuite> EncodeSize for FsCommand<S> {
    fn encode_size(&self) -> usize {
        1 + match self {
            FsCommand::ClaimBatch { claims, .. } => 4 + claims.encode_size(),
            FsCommand::Seal { .. } => LoaderContext::SIZE + 4 + 8 + 32 + 20 + 32,
            FsCommand::Certify { .. } => LoaderContext::SIZE + 4 + 32 + 4 + 96 + 48,
            FsCommand::Evict { .. } => 4,
            FsCommand::Finalize {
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
            FsCommand::DestructionAck { epoch, node_id } => {
                epoch.encode_size() + node_id.encode_size()
            }
            FsCommand::AgreeQualifiedLogs { round, qualified } => {
                round.encode_size() + qualified.encode_size()
            }
            FsCommand::CertifyEpoch { .. } => 4 + 48,
        }
    }
}

impl<S: FpSuite> Read for FsCommand<S> {
    type Cfg = ();
    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        match u8::read(buf)? {
            TAG_CLAIM_BATCH => {
                let fs_epoch = u32::read(buf)?;
                let range: RangeCfg<usize> = (0..=MAX_CLAIMS_PER_BATCH).into();
                let claims = Vec::<ClaimEntry>::read_cfg(buf, &(range, ()))?;
                Ok(FsCommand::ClaimBatch { fs_epoch, claims })
            }
            TAG_SEAL => {
                let ctx = LoaderContext::read(buf)?;
                let fs_epoch = u32::read(buf)?;
                let count = u64::read(buf)?;
                let f_fold = <[u8; 32]>::read(buf)?;
                let attester = <[u8; 20]>::read(buf)?;
                let seal_id = <[u8; 32]>::read(buf)?;
                Ok(FsCommand::Seal {
                    ctx,
                    fs_epoch,
                    count,
                    f_fold,
                    attester,
                    seal_id,
                })
            }
            TAG_CERTIFY => {
                let ctx = LoaderContext::read(buf)?;
                let pool_epoch = u32::read(buf)?;
                let seal_id = <[u8; 32]>::read(buf)?;
                let fs_epoch = u32::read(buf)?;
                let group_key = <[u8; 96]>::read(buf)?;
                let signature = <[u8; 48]>::read(buf)?;
                Ok(FsCommand::Certify {
                    ctx,
                    pool_epoch,
                    seal_id,
                    fs_epoch,
                    group_key,
                    signature,
                })
            }
            TAG_EVICT => {
                let fs_epoch = u32::read(buf)?;
                Ok(FsCommand::Evict { fs_epoch })
            }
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
                let members = read_members::<S>(buf, "FsCommand")?;
                Ok(FsCommand::Finalize {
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
                Ok(FsCommand::DestructionAck { epoch, node_id })
            }
            TAG_AGREE_QUALIFIED => {
                let round = u64::read(buf)?;
                let qual_cfg = (RangeCfg::from(0..=MAX_QUALIFIED), ((), ()));
                let qualified = Vec::<(IdentityPublic<S>, [u8; 32])>::read_cfg(buf, &qual_cfg)?;
                Ok(FsCommand::AgreeQualifiedLogs { round, qualified })
            }
            TAG_CERTIFY_EPOCH => {
                let epoch = u32::read(buf)?;
                let signature = <[u8; 48]>::read(buf)?;
                Ok(FsCommand::CertifyEpoch { epoch, signature })
            }
            _ => Err(CodecError::Invalid("FsCommand", "unknown variant tag")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::management::dkg::{DealtKey, LocalCommittee};
    use commonware_codec::{DecodeExt, Encode};
    use commonware_cryptography::Signer;
    use commonware_math::algebra::Random as _;
    use fp_core::{ed25519, PsoFpV1};
    use rand::{rngs::StdRng, SeedableRng};

    type Cmd = FsCommand<PsoFpV1>;

    /// A deterministic dummy ed25519 p2p key from a seed (the codec only carries it).
    fn pk(seed: u64) -> IdentityPublic<PsoFpV1> {
        ed25519::PrivateKey::random(StdRng::seed_from_u64(seed)).public_key()
    }

    /// `FsCommand` has no `PartialEq` (its `Sharing`/`QualifiedLogs` payloads aren't `Eq`),
    /// so round-trip is checked by re-encoding equality: encode → size-check → decode →
    /// re-encode → assert byte-stable.
    fn assert_roundtrip(cmd: &Cmd) {
        let bytes = cmd.encode();
        assert_eq!(bytes.len(), cmd.encode_size(), "encode_size mismatch");
        let back = Cmd::decode(bytes.clone()).expect("decode");
        assert_eq!(back.encode(), bytes, "round-trip not byte-stable");
    }

    fn ctx(n: u8) -> LoaderContext {
        LoaderContext::new([n; 32])
    }

    fn dealt() -> DealtKey<PsoFpV1> {
        let mut rng = StdRng::seed_from_u64(0xF5);
        LocalCommittee::<PsoFpV1>::generate(&mut rng, b"fp-state-fs", 5)
            .unwrap()
            .dealt_key()
    }

    fn members_of(d: &DealtKey<PsoFpV1>) -> Vec<(u32, String, IdentityPublic<PsoFpV1>)> {
        d.shares
            .iter()
            .map(|s| {
                (
                    s.index.get(),
                    format!("n{}:0", s.index.get()),
                    pk(s.index.get() as u64),
                )
            })
            .collect()
    }

    fn qualified_of(d: &DealtKey<PsoFpV1>) -> QualifiedLogs<PsoFpV1> {
        d.members.iter().map(|id| (id.clone(), [7u8; 32])).collect()
    }

    #[test]
    fn dedup_variants_round_trip() {
        assert_roundtrip(&Cmd::ClaimBatch {
            fs_epoch: 12345,
            claims: vec![
                ClaimEntry::new([1; 32], ctx(9)),
                ClaimEntry::new([2; 32], ctx(9)),
            ],
        });
        assert_roundtrip(&Cmd::ClaimBatch {
            fs_epoch: 0,
            claims: vec![],
        });
        assert_roundtrip(&Cmd::Seal {
            ctx: ctx(3),
            fs_epoch: 7,
            count: 42,
            f_fold: [9; 32],
            attester: [0xA7; 20],
            seal_id: [0x5D; 32],
        });
        assert_roundtrip(&Cmd::Evict { fs_epoch: 99 });
        assert_roundtrip(&Cmd::Certify {
            ctx: ctx(3),
            pool_epoch: 5,
            seal_id: [0x5D; 32],
            fs_epoch: 12,
            group_key: [0x6B; 96],
            signature: [0x51; 48],
        });
        assert_roundtrip(&Cmd::CertifyEpoch {
            epoch: 9,
            signature: [0x51; 48],
        });
    }

    #[test]
    fn destruction_ack_round_trips() {
        assert_roundtrip(&Cmd::DestructionAck {
            epoch: 7,
            node_id: 3,
        });
    }

    #[test]
    fn finalize_round_trips_with_generation() {
        let d = dealt();
        assert_roundtrip(&Cmd::Finalize {
            epoch: 3,
            generation: 2,
            opens_day: 10,
            expires_day: 40,
            sharing: d.sharing.clone(),
            att_sharing: d.att_sharing.clone(),
            members: members_of(&d),
        });
    }

    #[test]
    fn agree_qualified_logs_round_trips() {
        let d = dealt();
        assert_roundtrip(&Cmd::AgreeQualifiedLogs {
            round: 5,
            qualified: qualified_of(&d),
        });
    }

    #[test]
    fn tags_are_zero_through_seven() {
        let d = dealt();
        let cases: [(Cmd, u8); 8] = [
            (
                Cmd::ClaimBatch {
                    fs_epoch: 1,
                    claims: vec![],
                },
                0,
            ),
            (
                Cmd::Seal {
                    ctx: ctx(1),
                    fs_epoch: 7,
                    count: 1,
                    f_fold: [0; 32],
                    attester: [0; 20],
                    seal_id: [0; 32],
                },
                1,
            ),
            (Cmd::Evict { fs_epoch: 1 }, 2),
            (
                Cmd::Finalize {
                    epoch: 1,
                    generation: 0,
                    opens_day: 0,
                    expires_day: 1,
                    sharing: d.sharing.clone(),
                    att_sharing: d.att_sharing.clone(),
                    members: members_of(&d),
                },
                3,
            ),
            (
                Cmd::DestructionAck {
                    epoch: 1,
                    node_id: 1,
                },
                4,
            ),
            (
                Cmd::AgreeQualifiedLogs {
                    round: 1,
                    qualified: qualified_of(&d),
                },
                5,
            ),
            (
                Cmd::Certify {
                    ctx: ctx(1),
                    pool_epoch: 1,
                    seal_id: [0; 32],
                    fs_epoch: 1,
                    group_key: [0; 96],
                    signature: [0; 48],
                },
                6,
            ),
            (
                Cmd::CertifyEpoch {
                    epoch: 1,
                    signature: [0; 48],
                },
                7,
            ),
        ];
        for (cmd, tag) in &cases {
            assert_eq!(cmd.encode()[0], *tag, "wrong wire tag");
        }
    }

    #[test]
    fn unknown_tag_is_rejected() {
        // Tag 8 is past the last (CertifyEpoch = 7).
        assert!(Cmd::decode(bytes::Bytes::from_static(&[0x08, 0x00])).is_err());
    }

    /// **Golden vectors — the sole byte anchor of the ordered-log codec.** Captured from the
    /// pre-Phase-5 encoding (identical to the deleted `DedupCommand`'s bytes, whose
    /// byte-identity test these vectors replace and subsume) plus the fixed-width
    /// `DestructionAck`. If this test fails, the CODE changed the wire format — fix the code;
    /// re-pin these bytes only for a deliberate, fresh-genesis wire break (plan rule 4).
    ///
    /// Layout being pinned: `tag(1B) ‖ payload`, u32/u64 big-endian, `Vec` length as a
    /// commonware-codec varint, `ClaimEntry = F(32B) ‖ loader_context(32B)`.
    #[test]
    fn golden_vectors_pin_the_wire_bytes() {
        fn hex(b: &[u8]) -> String {
            b.iter().map(|x| format!("{x:02x}")).collect()
        }
        // The 96/48-byte key and signature are repeats, so the vector is built rather than
        // typed out; the fixed prefix (tag, ctx, epoch) is literal.
        let certify_vector = format!(
            "06\
             0303030303030303030303030303030303030303030303030303030303030303\
             00000005{}0000000c{}{}",
            "5d".repeat(32),
            "6b".repeat(96),
            "51".repeat(48)
        );
        let certify_epoch_vector = format!("0700000009{}", "51".repeat(48));
        let cases: [(Cmd, &str, &str); 7] = [
            (
                Cmd::ClaimBatch {
                    fs_epoch: 42,
                    claims: vec![
                        ClaimEntry::new([1; 32], ctx(9)),
                        ClaimEntry::new([2; 32], ctx(9)),
                    ],
                },
                "000000002a02\
                 0101010101010101010101010101010101010101010101010101010101010101\
                 0909090909090909090909090909090909090909090909090909090909090909\
                 0202020202020202020202020202020202020202020202020202020202020202\
                 0909090909090909090909090909090909090909090909090909090909090909",
                "ClaimBatch: tag 00, epoch 42 BE, varint len 2, two 64B entries",
            ),
            (
                Cmd::ClaimBatch {
                    fs_epoch: 0,
                    claims: vec![],
                },
                "000000000000",
                "empty ClaimBatch: tag 00, epoch 0, varint len 0",
            ),
            (
                Cmd::Seal {
                    ctx: ctx(3),
                    fs_epoch: 7,
                    count: 42,
                    f_fold: [9; 32],
                    attester: [0xA7; 20],
                    seal_id: [0x5D; 32],
                },
                "01\
                 0303030303030303030303030303030303030303030303030303030303030303\
                 00000007\
                 000000000000002a\
                 0909090909090909090909090909090909090909090909090909090909090909\
                 a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7\
                 5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d",
                "Seal: tag 01, ctx, fs_epoch 7 BE u32, count 42 BE u64, f_fold, attester(20), \
                 seal_id(32) — RE-PINNED (+4 bytes) for seal-per-pool (PL-408): the pool the \
                 seal binds travels with the command. Tag unchanged; fresh-genesis deployment, \
                 so no older frame can mis-decode",
            ),
            (
                Cmd::Evict { fs_epoch: 99 },
                "0200000063",
                "Evict: tag 02, epoch 99 BE u32",
            ),
            (
                Cmd::Certify {
                    ctx: ctx(3),
                    pool_epoch: 5,
                    seal_id: [0x5D; 32],
                    fs_epoch: 12,
                    group_key: [0x6B; 96],
                    signature: [0x51; 48],
                },
                &certify_vector,
                "Certify: tag 06, ctx, pool_epoch 5 BE u32, seal_id(32), fs_epoch 12 BE u32, \
                 group_key (96B G2), signature (48B G1) — RE-PINNED (+4 bytes) for seal-per-pool, \
                 and again (+32 bytes) for per-attempt certificates",
            ),
            (
                Cmd::DestructionAck {
                    epoch: 7,
                    node_id: 3,
                },
                "040000000700000003",
                "DestructionAck: tag 04, epoch 7, node_id 3 (both BE u32)",
            ),
            (
                Cmd::CertifyEpoch {
                    epoch: 9,
                    signature: [0x51; 48],
                },
                &certify_epoch_vector,
                "CertifyEpoch: tag 07, epoch 9 BE u32, signature (48B G1)",
            ),
        ];
        for (cmd, want, what) in &cases {
            let want: String = want.split_whitespace().collect();
            assert_eq!(hex(&cmd.encode()), want, "{what}");
        }
        // `Finalize`/`AgreeQualifiedLogs` carry crypto payloads whose bytes come from the
        // committee fixture, not from this codec — their tag bytes are pinned by
        // `tags_are_zero_through_seven` and their layout by the byte-stable round-trips above;
        // pin the fixed-width `Finalize` header here so a field reorder/width change is
        // caught without tying the vector to the crypto fixture.
        let d = dealt();
        let finalize = Cmd::Finalize {
            epoch: 3,
            generation: 2,
            opens_day: 10,
            expires_day: 40,
            sharing: d.sharing.clone(),
            att_sharing: d.att_sharing.clone(),
            members: members_of(&d),
        };
        assert_eq!(
            hex(&finalize.encode()[..25]),
            "03\
             00000003\
             00000002\
             000000000000000a\
             0000000000000028",
            "Finalize header: tag 03, epoch/generation BE u32, opens/expires BE u64"
        );
    }
}
