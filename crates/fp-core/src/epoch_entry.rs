//! The **epoch directory entry** — the canonical bytes an external verifier checks a
//! fingerprint-service epoch by, and the digest the *previous* epoch's committee
//! threshold-signs to certify it.
//!
//! ```text
//! canonical = u8(version = 1) ‖ u32be(epoch) ‖ pk_att(256) ‖ u8(len(dst)) ‖ dst
//!           ‖ u32be(start_wwd) ‖ members_hash(32) ‖ prev_hash(32)
//! digest    = keccak256(canonical)
//! ```
//!
//! - `pk_att` — the epoch's attestation public key `PK_att` (the key seal certificates and
//!   the next entry's signature verify under; never the OPRF key `PK_e`) in the EIP-2537 G2
//!   layout ([`g2_to_eip2537`]): `x.c0 ‖ x.c1 ‖ y.c0 ‖ y.c1`, each 64 bytes = 16 zero bytes +
//!   the 48-byte big-endian field element. Never all-zero, and every limb's leading 16 bytes
//!   are zero.
//! - `dst` — the hash-to-curve tag the entry's signature (and the seal certificates made under
//!   `PK_att`) verify under, 1..=255 bytes: [`FpSuite::DST_SEAL`](crate::FpSuite::DST_SEAL).
//! - `start_wwd` — the `YYYYMMDD` worldwide day ([`fp_canonical::worldwide_day`]) the epoch
//!   opens on.
//! - `members_hash` — [`members_hash`]: keccak256 over the committee's per-member
//!   verification keys (OPRF `Y_{e,i}` then attestation `Y_att_{e,i}`, each compressed G2)
//!   in ascending node-id order, each member prefixed by its node id.
//! - `prev_hash` — the digest of epoch `e−1`'s entry; all zero for epoch 0.
//!
//! **This is a cross-repo wire contract**: the Outbe epoch-directory contract and its parity
//! test consume the same bytes (the vendored `tests/fixtures/fs_epoch_parity.json`), so the
//! layout is frozen — a change is a new `version`, never an edit.
//!
//! The entry for epoch `e ≥ 1` is signed by the epoch `e−1` committee with its attestation
//! shares: a threshold BLS signature under `PK_att(e−1)` over `digest`, hashed to G1 under
//! `dst` exactly like a seal handle
//! ([`FpSuite::sign_handle_partial`](crate::FpSuite::sign_handle_partial) over the 32
//! digest bytes). A verifier walking the chain from epoch 0 therefore needs only epoch 0's
//! attestation key as its trust anchor: each entry names its key, and each signature ties it
//! to the key before it. The signature travels in the EIP-2537 G1 layout
//! ([`g1_to_eip2537`]).

use blst::{
    blst_bendian_from_fp, blst_fp, blst_p1_affine, blst_p1_affine_compress, blst_p1_deserialize,
    blst_p1_uncompress, blst_p2_affine, blst_p2_uncompress, BLST_ERROR,
};
use sha3::{Digest, Keccak256};

/// The entry layout version this module writes.
pub const ENTRY_VERSION: u8 = 1;
/// An EIP-2537 G2 point (`PK_att`): four 64-byte limbs.
pub const PK_ATT_LEN: usize = 256;
/// An EIP-2537 G1 point (the signature): two 64-byte limbs.
pub const SIG_LEN: usize = 128;
/// A compressed BLS12-381 G2 point (commonware's `PK_e` wire form).
const G2_COMPRESSED_LEN: usize = 96;
/// A compressed BLS12-381 G1 point (commonware's signature wire form).
const G1_COMPRESSED_LEN: usize = 48;
/// The 16 zero bytes in front of each 48-byte field element in an EIP-2537 limb.
const PAD: usize = 16;

/// Why an [`EpochEntry`] could not be built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EntryError {
    /// `dst` must be 1..=255 bytes (it is length-prefixed by one byte and never empty).
    #[error("dst must be 1..=255 bytes, got {0}")]
    DstLength(usize),
    /// `pk_att` is the point at infinity or otherwise all zero.
    #[error("pk_att is all zero")]
    PkAttZero,
    /// A limb of `pk_att` does not start with 16 zero bytes.
    #[error("pk_att limb {0} is not zero-padded")]
    PkAttPadding(usize),
}

/// One epoch's canonical directory entry (see the module docs for the layout).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochEntry {
    /// The epoch number.
    pub epoch: u32,
    /// `PK_att` in the EIP-2537 G2 layout.
    pub pk_att: [u8; PK_ATT_LEN],
    /// The hash-to-curve tag, 1..=255 bytes.
    pub dst: Vec<u8>,
    /// The `YYYYMMDD` worldwide day the epoch opens on.
    pub start_wwd: u32,
    /// [`members_hash`] of the committee.
    pub members_hash: [u8; 32],
    /// The previous entry's [`digest`](Self::digest); zero for epoch 0.
    pub prev_hash: [u8; 32],
}

impl EpochEntry {
    /// Build an entry, enforcing the layout's rules on `dst` and `pk_att`.
    pub fn new(
        epoch: u32,
        pk_att: [u8; PK_ATT_LEN],
        dst: Vec<u8>,
        start_wwd: u32,
        members_hash: [u8; 32],
        prev_hash: [u8; 32],
    ) -> Result<Self, EntryError> {
        if dst.is_empty() || dst.len() > u8::MAX as usize {
            return Err(EntryError::DstLength(dst.len()));
        }
        if pk_att.iter().all(|b| *b == 0) {
            return Err(EntryError::PkAttZero);
        }
        if let Some(limb) = pk_att
            .chunks(64)
            .position(|limb| limb[..PAD].iter().any(|b| *b != 0))
        {
            return Err(EntryError::PkAttPadding(limb));
        }
        Ok(Self {
            epoch,
            pk_att,
            dst,
            start_wwd,
            members_hash,
            prev_hash,
        })
    }

    /// The exact canonical bytes (the module-doc layout).
    pub fn canonical(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 4 + PK_ATT_LEN + 1 + self.dst.len() + 4 + 32 + 32);
        out.push(ENTRY_VERSION);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.pk_att);
        out.push(self.dst.len() as u8);
        out.extend_from_slice(&self.dst);
        out.extend_from_slice(&self.start_wwd.to_be_bytes());
        out.extend_from_slice(&self.members_hash);
        out.extend_from_slice(&self.prev_hash);
        out
    }

    /// `keccak256(canonical)` — what the previous committee signs and what the next entry's
    /// `prev_hash` carries.
    pub fn digest(&self) -> [u8; 32] {
        Keccak256::digest(self.canonical()).into()
    }
}

/// The committee digest of an entry: `keccak256` over the members in **ascending node-id
/// order**, each contributing `u64be(node_id) ‖ keys` where `keys` is the member's OPRF
/// verification key `Y_{e,i}` followed by its attestation verification key `Y_att_{e,i}`, each
/// as commonware encodes it (compressed G2, 96 bytes — 192 bytes per member). The order is
/// enforced here, so callers may pass members in any order; the key bytes are opaque here.
pub fn members_hash<'a>(members: impl IntoIterator<Item = (u32, &'a [u8])>) -> [u8; 32] {
    let mut members: Vec<(u32, &[u8])> = members.into_iter().collect();
    members.sort_by_key(|(id, _)| *id);
    let mut h = Keccak256::new();
    for (id, key) in members {
        h.update((id as u64).to_be_bytes());
        h.update(key);
    }
    h.finalize().into()
}

/// One EIP-2537 limb: 16 zero bytes then the 48-byte big-endian field element.
fn limb(out: &mut [u8], fp: &blst_fp) {
    // SAFETY: `fp` is a field element blst produced; the destination is exactly 48 bytes.
    unsafe { blst_bendian_from_fp(out[PAD..].as_mut_ptr(), fp) };
}

/// A compressed G2 point (the `PK_e` wire form, 96 bytes) in the EIP-2537 G2 layout:
/// `x.c0 ‖ x.c1 ‖ y.c0 ‖ y.c1`, each `0^16 ‖ be48`. `None` if the bytes do not decode to a
/// point on the curve (decompression is blst's; no subgroup check is made here — the input is
/// a key consensus already validated).
pub fn g2_to_eip2537(compressed: &[u8; G2_COMPRESSED_LEN]) -> Option<[u8; PK_ATT_LEN]> {
    let mut affine = blst_p2_affine::default();
    // SAFETY: the input is exactly 96 bytes and `affine` is a valid out-pointer; blst
    // validates the encoding and reports failure through the return code.
    if unsafe { blst_p2_uncompress(&mut affine, compressed.as_ptr()) } != BLST_ERROR::BLST_SUCCESS {
        return None;
    }
    let mut out = [0u8; PK_ATT_LEN];
    limb(&mut out[0..64], &affine.x.fp[0]);
    limb(&mut out[64..128], &affine.x.fp[1]);
    limb(&mut out[128..192], &affine.y.fp[0]);
    limb(&mut out[192..256], &affine.y.fp[1]);
    Some(out)
}

/// A compressed G1 point (the signature wire form, 48 bytes) in the EIP-2537 G1 layout:
/// `x ‖ y`, each `0^16 ‖ be48`. `None` if the bytes do not decode to a point on the curve.
pub fn g1_to_eip2537(compressed: &[u8; G1_COMPRESSED_LEN]) -> Option<[u8; SIG_LEN]> {
    let mut affine = blst_p1_affine::default();
    // SAFETY: as in `g2_to_eip2537`, for the 48-byte G1 encoding.
    if unsafe { blst_p1_uncompress(&mut affine, compressed.as_ptr()) } != BLST_ERROR::BLST_SUCCESS {
        return None;
    }
    let mut out = [0u8; SIG_LEN];
    limb(&mut out[0..64], &affine.x);
    limb(&mut out[64..128], &affine.y);
    Some(out)
}

/// The inverse of [`g1_to_eip2537`]: the compressed 48-byte form of an EIP-2537 G1 point, or
/// `None` if a limb is not zero-padded or the coordinates are not on the curve. Decode the
/// result with the commonware `G1` codec to get the subgroup check too.
pub fn g1_from_eip2537(bytes: &[u8; SIG_LEN]) -> Option<[u8; G1_COMPRESSED_LEN]> {
    if bytes[..PAD]
        .iter()
        .chain(&bytes[64..64 + PAD])
        .any(|b| *b != 0)
    {
        return None;
    }
    // blst's uncompressed serialization is `x ‖ y`, 48 bytes each, big-endian; a canonical
    // 381-bit `x` leaves the three flag bits clear, so the raw limbs are that serialization.
    let mut raw = [0u8; 2 * G1_COMPRESSED_LEN];
    raw[..48].copy_from_slice(&bytes[PAD..64]);
    raw[48..].copy_from_slice(&bytes[64 + PAD..]);
    let mut affine = blst_p1_affine::default();
    // SAFETY: `raw` is exactly the 96 bytes blst reads; failure is reported by return code.
    if unsafe { blst_p1_deserialize(&mut affine, raw.as_ptr()) } != BLST_ERROR::BLST_SUCCESS {
        return None;
    }
    let mut out = [0u8; G1_COMPRESSED_LEN];
    // SAFETY: `affine` is the point blst just deserialized; the destination is 48 bytes.
    unsafe { blst_p1_affine_compress(out.as_mut_ptr(), &affine) };
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::Encode as _;
    use commonware_cryptography::bls12381::primitives::group::{G1, G2};
    use commonware_math::algebra::CryptoGroup as _;

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s).expect("hex")
    }

    /// The BLS12-381 generators in the EIP-2537 layout — the published constants, so the
    /// limb order (`c0` before `c1`) and the 16-byte padding are pinned against an external
    /// reference rather than against this code's own output.
    #[test]
    fn generators_convert_to_the_eip2537_layout() {
        let g1: [u8; 48] = G1::generator().encode().as_ref().try_into().unwrap();
        let mut want = vec![0u8; 16];
        want.extend(h("17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb"));
        want.extend([0u8; 16]);
        want.extend(h("08b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1"));
        assert_eq!(g1_to_eip2537(&g1).unwrap().to_vec(), want, "G1 generator");

        let g2: [u8; 96] = G2::generator().encode().as_ref().try_into().unwrap();
        let mut want = Vec::new();
        for limb in [
            "024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8",
            "13e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e",
            "0ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b82801",
            "0606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be",
        ] {
            want.extend([0u8; 16]);
            want.extend(h(limb));
        }
        assert_eq!(
            g2_to_eip2537(&g2).unwrap().to_vec(),
            want,
            "G2 generator (x.c0, x.c1, y.c0, y.c1)"
        );
    }

    /// The G1 conversion round-trips, and a mis-padded or off-curve input is refused.
    #[test]
    fn g1_conversion_round_trips_and_rejects_junk() {
        let p = G1::generator()
            * &commonware_cryptography::bls12381::primitives::group::Scalar::from_u64(7);
        let compressed: [u8; 48] = p.encode().as_ref().try_into().unwrap();
        let wide = g1_to_eip2537(&compressed).unwrap();
        assert_eq!(g1_from_eip2537(&wide), Some(compressed));

        let mut padded = wide;
        padded[3] = 1;
        assert_eq!(
            g1_from_eip2537(&padded),
            None,
            "a non-zero pad byte is refused"
        );
        let mut off_curve = wide;
        off_curve[127] ^= 1;
        assert_eq!(
            g1_from_eip2537(&off_curve),
            None,
            "an off-curve y is refused"
        );
        assert_eq!(g1_to_eip2537(&[0xFF; 48]), None, "junk does not decompress");
        assert_eq!(g2_to_eip2537(&[0xFF; 96]), None, "junk does not decompress");
    }

    /// `members_hash` is order-independent in its input and binds both the id and the key.
    #[test]
    fn members_hash_sorts_and_binds_ids() {
        let a = [0xAA; 96];
        let b = [0xBB; 96];
        let ab = members_hash([(1, &a[..]), (2, &b[..])]);
        assert_eq!(
            ab,
            members_hash([(2, &b[..]), (1, &a[..])]),
            "input order is irrelevant"
        );
        assert_ne!(
            ab,
            members_hash([(2, &a[..]), (1, &b[..])]),
            "ids are bound to keys"
        );
        assert_ne!(
            ab,
            members_hash([(1, &a[..]), (3, &b[..])]),
            "the id itself is bound"
        );
        // The exact preimage: u64be(id) ‖ key, concatenated ascending.
        let mut pre = Vec::new();
        pre.extend(1u64.to_be_bytes());
        pre.extend(a);
        pre.extend(2u64.to_be_bytes());
        pre.extend(b);
        assert_eq!(ab, <[u8; 32]>::from(Keccak256::digest(&pre)));
    }

    /// The entry rules: `dst` bounds and the `pk_att` shape.
    #[test]
    fn entry_rules_are_enforced() {
        let mut pk = [0u8; 256];
        pk[63] = 1;
        assert!(EpochEntry::new(0, pk, vec![1], 1, [0; 32], [0; 32]).is_ok());
        assert_eq!(
            EpochEntry::new(0, pk, vec![], 1, [0; 32], [0; 32]),
            Err(EntryError::DstLength(0))
        );
        assert_eq!(
            EpochEntry::new(0, pk, vec![1; 256], 1, [0; 32], [0; 32]),
            Err(EntryError::DstLength(256))
        );
        assert_eq!(
            EpochEntry::new(0, [0; 256], vec![1], 1, [0; 32], [0; 32]),
            Err(EntryError::PkAttZero)
        );
        let mut bad = pk;
        bad[64] = 1;
        assert_eq!(
            EpochEntry::new(0, bad, vec![1], 1, [0; 32], [0; 32]),
            Err(EntryError::PkAttPadding(1))
        );
    }
}
