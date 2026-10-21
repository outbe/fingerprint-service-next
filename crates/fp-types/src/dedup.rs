//! The dedup **outcome vocabulary** — the types a dedup caller (the gRPC front, the
//! engine adapter) speaks, independent of the state machine that produces them.
//!
//! Moved here from `fp-state::dedup` (Phase 6 seam work) so `fp-grpc` can name
//! [`ClaimEntry`]/[`ClaimOutcome`]/[`ClaimStatus`]/[`LoaderContext`]/[`SealHandle`]/
//! [`SealRecord`] **without** depending on fp-state (and, transitively, on the
//! commonware storage/runtime subtree). fp-state re-exports everything here at the
//! old paths, so the state machine's callers and its golden vectors are unchanged.
//!
//! Codec discipline: only `commonware-codec` traits are used — fixed-layout,
//! big-endian, no storage types. The encodings are pinned by the `FsCommand`
//! golden vectors in fp-state (`fs::command`); the bytes moved here unchanged.

use commonware_codec::{DecodeExt, Error as CodecError, FixedSize, Read, ReadExt, Write};

/// Length, in bytes, of a `loader_context` and of a fingerprint `F`.
pub const CONTEXT_LEN: usize = 32;

/// A per-batch start cursor: a fixed 32-byte opaque dedup discriminator.
///
/// A fixed **32-byte opaque** value the BDP supplies on every `Claim`/`Seal`. The
/// FS treats it purely as an equality token (spec `FR-6`/`FR-7`): two claims of the
/// same `(fs_epoch, F)` under the *same* `loader_context` are the same claim
/// (idempotent `ok`); under a *different* one they collide (duplicate). The FS
/// **never interprets its bytes** — ownership derivation (`sraOf`) is entirely L2's
/// concern (there is no EVM / ownership logic in the FS). Its exact 32-byte layout
/// is a cross-repo wire contract (BDP ↔ FS ↔ TP ↔ L2) owned by the BDP; here it is
/// opaque, which is all dedup needs.
///
/// Ordering/equality/hash are over the raw bytes, so it is a deterministic
/// `BTreeMap` key (no host-endian or pointer identity leaks into state).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct LoaderContext(pub [u8; CONTEXT_LEN]);

impl LoaderContext {
    /// Wrap 32 raw cursor bytes.
    pub const fn new(bytes: [u8; CONTEXT_LEN]) -> Self {
        Self(bytes)
    }

    /// The raw 32 bytes.
    pub const fn as_bytes(&self) -> &[u8; CONTEXT_LEN] {
        &self.0
    }
}

impl From<[u8; CONTEXT_LEN]> for LoaderContext {
    fn from(bytes: [u8; CONTEXT_LEN]) -> Self {
        Self(bytes)
    }
}

// Fixed 32-byte codec (no length prefix), matching the repo's big-endian,
// fixed-layout wire convention. `FixedSize` gives `EncodeSize`/`Encode`/`Codec`
// for free (blanket impls in commonware-codec).
impl Write for LoaderContext {
    fn write(&self, buf: &mut impl bytes::BufMut) {
        self.0.write(buf);
    }
}

impl Read for LoaderContext {
    type Cfg = ();
    fn read_cfg(buf: &mut impl bytes::Buf, _: &()) -> Result<Self, CodecError> {
        Ok(Self(<[u8; CONTEXT_LEN]>::read(buf)?))
    }
}

impl FixedSize for LoaderContext {
    const SIZE: usize = CONTEXT_LEN;
}

/// Decode-time bound on the number of claims in one `ClaimBatch` block — a
/// denial-of-service guard against a malicious frame advertising a huge length
/// (`NFR-6`). Blocks are page-batched; a very large bound still fits real load
/// (pages are ~10^3 claims and a block carries many pages) while refusing absurd
/// frames. Tune with the block/`MAX_MSG` budget.
pub const MAX_CLAIMS_PER_BATCH: usize = 4_000_000;

/// One claimed fingerprint plus the batch cursor it was claimed under. Fixed
/// 64-byte layout (`F ‖ loader_context`).
///
/// The totally-ordered dedup mutations (Claim/Seal/Evict) are variants of the
/// unified `FsCommand` (fp-state's `fs::command` — the ONE wire codec, pinned by
/// its golden vectors); this is the payload unit the `ClaimBatch` variant carries.
/// Payloads are **not** suite-generic: `F` and `loader_context` are opaque 32-byte
/// values, so a single entry type serves every suite.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct ClaimEntry {
    /// The fingerprint `F` (canonical 32-byte big-endian `Fr`; see
    /// [`fp_core::fr_to_be32`]).
    pub f: [u8; CONTEXT_LEN],
    /// The batch start cursor this `F` is claimed under.
    pub ctx: LoaderContext,
}

impl ClaimEntry {
    /// A claim of `f` under `ctx`.
    pub const fn new(f: [u8; CONTEXT_LEN], ctx: LoaderContext) -> Self {
        Self { f, ctx }
    }
}

impl Write for ClaimEntry {
    fn write(&self, buf: &mut impl bytes::BufMut) {
        self.f.write(buf);
        self.ctx.write(buf);
    }
}

impl Read for ClaimEntry {
    type Cfg = ();
    fn read_cfg(buf: &mut impl bytes::Buf, _: &()) -> Result<Self, CodecError> {
        let f = <[u8; CONTEXT_LEN]>::read(buf)?;
        let ctx = LoaderContext::read(buf)?;
        Ok(Self { f, ctx })
    }
}

impl FixedSize for ClaimEntry {
    const SIZE: usize = CONTEXT_LEN + LoaderContext::SIZE;
}

/// A sealed-batch record (`FR-3`): what the FS established about a batch, plus the height it
/// finalized at. The sealed *handle* L2 reads is `(ctx, this record)`; the threshold attestation
/// is the FS block's finalization certificate (FS = the validators), not a separate signature.
///
/// **Every field here is a fact the FS verified itself** — the same principle as the plan's thin
/// handle, one layer down. `count` is bound to the cursor's finalized first-claim pool, and
/// `f_fold` is recomputed from the pool's own accumulator. The pre-plan `cfold`/`total_c` are
/// deliberately absent: they range over `C`, which the FS does not hold, so it could only ever
/// store them unchecked — and a record of unverifiable assertions is worse than no record, because
/// a reader cannot tell which of its fields mean anything. The batch's amount aggregate reaches L2
/// through the enclave's quote, not through here.
///
/// No `C`, `ρ`, or amount plaintext appears here (`SEC-2`/`T-9`) — the FS is amount-blind.
///
/// Fixed-layout, big-endian, codec-serializable (it is also a `freezer` value in
/// fp-state — the codec impl here is the one the store persists with):
///
/// ```text
/// f_fold(32) ‖ count(8) ‖ applied_height(8) ‖ fs_epoch(4) ‖ worldwide_day(8)
///            ‖ attester(20) ‖ seal_id(32)
///            ‖ certified(1) ‖ cert_fs_epoch(4) ‖ group_key(96) ‖ signature(48)
///            ‖ state(1)                                                           = 262 bytes
/// ```
///
/// **The last four fields are what the committee signs.** `fs_epoch`/`worldwide_day` were
/// appended when the seal certificate landed (sealing plan phase 3): the handle message binds
/// the epoch and the day, and both must come from FS-established state rather than from the
/// response, or the enclave would certify a day an untrusted host chose. Keeping them in the
/// record is also what makes a replayed `Seal` return the committee's ORIGINAL statement, so
/// the certificate is stable across retries.
///
/// `attester`/`seal_id` were appended with the seal-time attester check (phase 2), and they
/// belong here for exactly the reason the other fields do: once the front door has verified
/// the enclave's signature and found the enclave an active deployment of the attester, **who
/// sealed this batch under which attempt id is an established fact**, not a caller's
/// assertion. Recording
/// them makes `GetSealedBatch` self-sufficient — the read rebuilds the same handle message and
/// returns the same certificate `SealBatch` did, with no new request fields and nothing
/// re-signed that was never verified — and it makes equivocation detectable on the pair: the
/// same attempt id with other contents, or another attester for the pool, is a
/// `SealConflict`, while the identical tuple stays idempotent. A record is one **attempt** at
/// the batch: attempts coexist, each under its own `seal_id`.
///
/// **The certificate is part of the record**, written by its own `Certify` command once the
/// committee has signed the handle (see [`SealCertificate`]). It lives here rather than on the
/// serving node because a certificate is a *committee statement about finalized state*, and
/// replicated state is the only place every replica can serve the same one: the node that
/// gathered the signature is not necessarily the node a later `GetSealedBatch` reaches, and the
/// signing epoch's shares are erased long before the record's retention ends. Storing it also
/// makes the read path pure — it returns bytes, it never signs — and makes a retry's answer
/// byte-identical by construction rather than by re-deriving a deterministic signature.
///
/// It is fixed-width (an absent certificate is a zero flag byte plus zeroed space) so the record
/// stays [`FixedSize`], which is what the freezer stores it as.
///
/// This is a **replicated-state layout change** and it is deliberately unversioned, exactly as
/// the `cfold`/`total_c` removal before it was: the network deploys from fresh genesis, so
/// there is no store written by an older build to migrate. If one existed, its 48-byte records
/// would fail the freezer's checksum on read and halt the node loudly (`ApplyError::Storage`)
/// rather than decode into different meanings — the failure mode a format byte would buy is
/// already the one we get.
///
/// The trailing `state` byte (the two-step seal) is the same kind of change, made the
/// same way: appended after the certificate slot so no earlier offset moves.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SealRecord {
    /// The batch's fold over its won records, as the FS recomputed it — `Σ Poseidon2(F ‖ ctx)`
    /// over the cursor's finalized first-claims. Verified before the record is cut,
    /// so this is an established fact rather than a stored declaration.
    pub f_fold: [u8; 32],
    /// The batch's record count, bound to the cursor's finalized first-claim pool.
    pub count: u64,
    /// The finalized FS block height the seal was applied at.
    pub applied_height: u64,
    /// The fs-epoch the sealed claims were made under — the single live `(ctx, fs_epoch)` pool
    /// the sum binding established, not a value the request declared. It names the committee
    /// key epoch the handle is signed under.
    pub fs_epoch: u32,
    /// The network day the committee dates this batch to: the `YYYYMMDD` day of the
    /// applying block's consensus instant under the overlap rule
    /// (`fp_canonical::worldwide_day` — the later of the two days the instant belongs to).
    /// Not the genesis-relative day index that keys the buckets. Signed into the handle, so
    /// the enclave certifies a day the **committee** stated.
    pub worldwide_day: u64,
    /// The 20-byte L2 address of the attester that sealed this batch — **established** before
    /// the seal was submitted (the enclave's signature verified, and L2 holds that enclave as an
    /// active deployment of this attester), never merely copied off the wire. It is the first field of the handle
    /// message the committee signs.
    pub attester: [u8; 20],
    /// The BDP-supplied 32-byte per-batch seal id the enclave signed over. Opaque to the
    /// FS (it derives nothing from it) and, like `attester`, established by the front door's
    /// signature check before the command reached consensus.
    pub seal_id: [u8; 32],
    /// The committee's certificate over this record's handle, once one has been agreed
    /// (`FsCommand::Certify`). `None` until then — and "no certificate" is a normal state, not
    /// an error: the batch is sealed either way, and a later certification round can still
    /// fill it. **First write wins**: a record never trades one certificate for another.
    pub certificate: Option<SealCertificate>,
    /// Where the record is in the two-step seal (sealing protocol §11–§12). A `Seal` cuts a
    /// [`SealState::Proposed`] record, which is fully verified and certifiable but does **not**
    /// freeze the pool; only [`SealState::Confirmed`] does (`ClaimAfterConfirm`). Last in the
    /// layout, so every offset before it — the ones `fp-grpc` and the handle message read — is
    /// unchanged.
    pub state: SealState,
}

/// The two-step seal's record state.
///
/// The sealing protocol's `PROPOSED → CONFIRMED` (§8, §12). A seal is proposed, then
/// confirmed; "sealed" (`SealBatch`, `GetSealedBatch`, the `sealed` response field) means only
/// that a seal record exists, in either state.
///
/// A `Seal` request **proposes** an attempt: the bindings run, the attempt's record is cut and
/// certified, and the committee's handle goes back to the caller — but the pool stays open,
/// because nothing has used the handle yet, so a later attempt (a fresh `seal_id`) can claim
/// more and propose again beside it. The batch's extent is fixed only when L2 settles one
/// attempt (`SUCreated`), which is what moves that attempt to `Confirmed` and attaches the
/// `ClaimAfterConfirm` freeze. That transition (`ConfirmSeal`) is not wired yet, so every record a
/// live network holds today is `Proposed`.
///
/// One byte on disk: `0` = `Proposed`, `1` = `Confirmed`; any other value is a corrupt record.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SealState {
    /// Verified and certifiable; the pool still accepts new first-claims.
    Proposed,
    /// Chosen by settlement and confirmed (`ConfirmSeal`); the pool is frozen against new
    /// first-claims.
    Confirmed,
}

impl SealState {
    /// Whether this state freezes the pool against new first-claims (`ClaimAfterConfirm`).
    pub const fn freezes(self) -> bool {
        matches!(self, Self::Confirmed)
    }
}

/// The committee's threshold signature over a sealed batch's handle, as agreed through
/// consensus and stored on the [`SealRecord`].
///
/// The three fields are exactly what a verifier needs and what the seal response carries: the
/// signing epoch, the group key that epoch's committee holds, and the signature. The signed
/// bytes are not stored — they are rebuilt from `(record, fs_epoch)` by
/// [`fp_core::handle_message`], so the record cannot disagree with what was signed over it.
///
/// Fixed 148-byte layout, big-endian like everything else here:
///
/// ```text
/// fs_epoch(4) ‖ group_key(96) ‖ signature(48)
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SealCertificate {
    /// The committee **signing** epoch: the epoch whose key made `signature`, which is the
    /// epoch that was live when the batch was certified. It is not necessarily the record's
    /// `fs_epoch` (the epoch the batch's claims were pooled under) — the two differ when a
    /// batch is sealed after a rollover — and it is the epoch bound into the signed message.
    pub fs_epoch: u32,
    /// The committee's **attestation** public key `PK_att` for [`Self::fs_epoch`] (never the
    /// OPRF key `PK_e`): BLS12-381 G2, compressed, 96 bytes. Stored so a reader is not forced
    /// to consult the epoch directory (and so a certificate stays verifiable after that epoch
    /// is retired).
    pub group_key: [u8; 96],
    /// The threshold BLS signature over the handle message: BLS12-381 G1, compressed, 48
    /// bytes.
    pub signature: [u8; 48],
}

impl Write for SealCertificate {
    fn write(&self, buf: &mut impl bytes::BufMut) {
        self.fs_epoch.write(buf);
        self.group_key.write(buf);
        self.signature.write(buf);
    }
}

impl Read for SealCertificate {
    type Cfg = ();
    fn read_cfg(buf: &mut impl bytes::Buf, _: &()) -> Result<Self, CodecError> {
        let fs_epoch = u32::read(buf)?;
        let group_key = <[u8; 96]>::read(buf)?;
        let signature = <[u8; 48]>::read(buf)?;
        Ok(Self {
            fs_epoch,
            group_key,
            signature,
        })
    }
}

impl FixedSize for SealCertificate {
    const SIZE: usize = 4 + 96 + 48;
}

impl Write for SealRecord {
    fn write(&self, buf: &mut impl bytes::BufMut) {
        self.f_fold.write(buf);
        self.count.write(buf);
        self.applied_height.write(buf);
        self.fs_epoch.write(buf);
        self.worldwide_day.write(buf);
        self.attester.write(buf);
        self.seal_id.write(buf);
        // The `Option` as a flag byte plus a fixed slot, NOT a length-prefixed encoding: the
        // record must stay `FixedSize` (it is a freezer value), and 148 zero bytes per
        // uncertified seal is the price of that. Zeroed rather than arbitrary so the encoding
        // of a given record is unique.
        match &self.certificate {
            Some(c) => {
                1u8.write(buf);
                c.write(buf);
            }
            None => {
                0u8.write(buf);
                [0u8; SealCertificate::SIZE].write(buf);
            }
        }
        match self.state {
            SealState::Proposed => 0u8.write(buf),
            SealState::Confirmed => 1u8.write(buf),
        }
    }
}

impl Read for SealRecord {
    type Cfg = ();
    fn read_cfg(buf: &mut impl bytes::Buf, _: &()) -> Result<Self, CodecError> {
        let f_fold = <[u8; 32]>::read(buf)?;
        let count = u64::read(buf)?;
        let applied_height = u64::read(buf)?;
        let fs_epoch = u32::read(buf)?;
        let worldwide_day = u64::read(buf)?;
        let attester = <[u8; 20]>::read(buf)?;
        let seal_id = <[u8; 32]>::read(buf)?;
        // Total over the flag byte: any value but 0/1 is a corrupt record, and the slot is
        // consumed either way so the fixed width holds.
        let flag = u8::read(buf)?;
        let slot = <[u8; SealCertificate::SIZE]>::read(buf)?;
        let certificate = match flag {
            0 => None,
            1 => Some(SealCertificate::decode(slot.as_slice())?),
            _ => {
                return Err(CodecError::Invalid(
                    "SealRecord",
                    "certificate flag is not 0 or 1",
                ))
            }
        };
        let state = match u8::read(buf)? {
            0 => SealState::Proposed,
            1 => SealState::Confirmed,
            _ => {
                return Err(CodecError::Invalid(
                    "SealRecord",
                    "seal state is not 0 or 1",
                ))
            }
        };
        Ok(Self {
            f_fold,
            count,
            applied_height,
            fs_epoch,
            worldwide_day,
            attester,
            seal_id,
            certificate,
            state,
        })
    }
}

impl FixedSize for SealRecord {
    const SIZE: usize = 32 + 8 + 8 + 4 + 8 + 20 + 32 + 1 + SealCertificate::SIZE + 1;
}

/// The per-entry result of a claim.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ClaimStatus {
    /// First claim of this `(fs_epoch, F)` — recorded under the given cursor.
    Claimed,
    /// Re-claimed under the **same** cursor — idempotent, no state change (`FR-7`).
    Idempotent,
    /// Claimed under a **different** cursor — a cross-batch duplicate (`FR-7`); the
    /// winning cursor is reported so the page can reject the record and continue.
    Duplicate {
        /// The cursor that already holds this `F`.
        winning_ctx: LoaderContext,
    },
}

/// The outcome for one fingerprint in a `ClaimBatch`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ClaimOutcome {
    /// The fingerprint (32-byte big-endian `F`).
    pub f: [u8; 32],
    /// Its dedup status.
    pub status: ClaimStatus,
}

/// The handle returned for a sealed batch (`FR-3`). L2 (same validators) verifies
/// it by reading FS-finalized state; the threshold attestation is the FS block's
/// finalization certificate, not a separate signature.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SealHandle {
    /// The sealed batch cursor.
    pub ctx: LoaderContext,
    /// The recorded aggregates + finalize height.
    pub record: SealRecord,
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::{DecodeExt, Encode};

    #[test]
    fn loader_context_round_trip_and_size() {
        let ctx = LoaderContext::new([7u8; 32]);
        let bytes = ctx.encode();
        assert_eq!(bytes.len(), LoaderContext::SIZE);
        assert_eq!(LoaderContext::decode(bytes).unwrap(), ctx);
    }

    #[test]
    fn loader_context_ordering_is_byte_lexicographic() {
        let a = LoaderContext::new([0u8; 32]);
        let mut hi = [0u8; 32];
        hi[0] = 1;
        let b = LoaderContext::new(hi);
        assert!(a < b);
    }

    /// `ClaimEntry` keeps its exact 64-byte `F ‖ loader_context` layout — the unit the
    /// `FsCommand::ClaimBatch` golden vectors (fp-state's `fs::command`) are built from.
    #[test]
    fn claim_entry_is_64_bytes_and_round_trips() {
        let e = ClaimEntry::new([1; 32], LoaderContext::new([9; 32]));
        let bytes = e.encode();
        assert_eq!(bytes.len(), ClaimEntry::SIZE);
        assert_eq!(ClaimEntry::SIZE, 64);
        assert_eq!(&bytes[..32], &[1u8; 32], "F first");
        assert_eq!(&bytes[32..], &[9u8; 32], "loader_context second");
        assert_eq!(ClaimEntry::decode(bytes).unwrap(), e);
    }

    /// The record's exact 262-byte layout — it is replicated state AND the source of every
    /// value the committee signs, so a field reorder must fail here rather than surface as
    /// certificates the BDP silently refuses. An UNcertified record is pinned here; the
    /// certified layout is pinned by the test below.
    #[test]
    fn seal_record_round_trips_with_the_pinned_layout() {
        let r = SealRecord {
            f_fold: [1; 32],
            count: 9,
            applied_height: 100,
            fs_epoch: 2907,
            worldwide_day: 20_354,
            attester: [0xA7; 20],
            seal_id: [0x5D; 32],
            certificate: None,
            state: SealState::Proposed,
        };
        let bytes = r.encode();
        assert_eq!(bytes.len(), SealRecord::SIZE);
        assert_eq!(SealRecord::SIZE, 262);
        assert_eq!(&bytes[..32], &[1u8; 32], "f_fold first");
        assert_eq!(&bytes[32..40], &9u64.to_be_bytes(), "count");
        assert_eq!(&bytes[40..48], &100u64.to_be_bytes(), "applied_height");
        assert_eq!(&bytes[48..52], &2907u32.to_be_bytes(), "fs_epoch");
        assert_eq!(&bytes[52..60], &20_354u64.to_be_bytes(), "worldwide_day");
        assert_eq!(&bytes[60..80], &[0xA7; 20], "attester address");
        assert_eq!(&bytes[80..112], &[0x5D; 32], "seal_id");
        assert_eq!(bytes[112], 0, "no certificate ⇒ flag byte 0");
        assert_eq!(
            &bytes[113..261],
            &[0u8; SealCertificate::SIZE],
            "and a zeroed slot"
        );
        assert_eq!(bytes[261], 0, "a Seal proposes ⇒ state byte 0");
        assert_eq!(SealRecord::decode(bytes).unwrap(), r);
    }

    /// The certified record: the same 262 bytes with the flag set and the certificate in the
    /// slot, at the offsets `fp-grpc` and the freezer both depend on. The certificate rides
    /// *inside* the record because a committee statement about finalized state has to be
    /// readable from any replica, long after the signing epoch's shares are gone.
    #[test]
    fn a_certified_seal_record_pins_the_certificate_slot() {
        let certificate = SealCertificate {
            fs_epoch: 12,
            group_key: [0x6B; 96],
            signature: [0x51; 48],
        };
        let r = SealRecord {
            f_fold: [1; 32],
            count: 9,
            applied_height: 100,
            fs_epoch: 2907,
            worldwide_day: 20_354,
            attester: [0xA7; 20],
            seal_id: [0x5D; 32],
            certificate: Some(certificate),
            state: SealState::Proposed,
        };
        let bytes = r.encode();
        assert_eq!(
            bytes.len(),
            SealRecord::SIZE,
            "certified and uncertified records are the same width"
        );
        assert_eq!(bytes[112], 1, "a certificate ⇒ flag byte 1");
        assert_eq!(
            &bytes[113..117],
            &12u32.to_be_bytes(),
            "the certificate's signing epoch"
        );
        assert_eq!(&bytes[117..213], &[0x6B; 96], "group_key (compressed G2)");
        assert_eq!(&bytes[213..261], &[0x51; 48], "signature (compressed G1)");
        assert_eq!(SealCertificate::SIZE, 148);
        assert_eq!(SealRecord::decode(bytes).unwrap(), r);
    }

    /// The flag byte is the discriminant, and only `0`/`1` decode: anything else is a corrupt
    /// record and must be refused loudly rather than read as "no certificate".
    #[test]
    fn a_bad_certificate_flag_is_refused() {
        let r = SealRecord {
            f_fold: [1; 32],
            count: 9,
            applied_height: 100,
            fs_epoch: 2907,
            worldwide_day: 20_354,
            attester: [0xA7; 20],
            seal_id: [0x5D; 32],
            certificate: None,
            state: SealState::Proposed,
        };
        let mut bytes = r.encode().to_vec();
        bytes[112] = 2;
        assert!(SealRecord::decode(bytes::Bytes::from(bytes)).is_err());
    }

    /// The state byte is the record's last byte: `Confirmed` round-trips as `1`, and any value but
    /// `0`/`1` is a corrupt record refused loudly rather than read as `Proposed` — a misread
    /// state would silently lift or impose the `ClaimAfterConfirm` freeze.
    #[test]
    fn the_seal_state_byte_round_trips_and_refuses_garbage() {
        let r = SealRecord {
            f_fold: [1; 32],
            count: 9,
            applied_height: 100,
            fs_epoch: 2907,
            worldwide_day: 20_354,
            attester: [0xA7; 20],
            seal_id: [0x5D; 32],
            certificate: None,
            state: SealState::Confirmed,
        };
        let bytes = r.encode();
        assert_eq!(bytes[SealRecord::SIZE - 1], 1, "Confirmed ⇒ state byte 1");
        assert_eq!(SealRecord::decode(bytes.clone()).unwrap(), r);
        assert!(SealState::Confirmed.freezes());
        assert!(!SealState::Proposed.freezes());

        let mut bad = bytes.to_vec();
        bad[SealRecord::SIZE - 1] = 2;
        assert!(SealRecord::decode(bytes::Bytes::from(bad)).is_err());
    }
}
