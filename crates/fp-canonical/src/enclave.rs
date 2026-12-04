//! The **enclave identity** — who signs the requests on the v2 surface, and the exact bytes
//! it signs.
//!
//! A claim page (`ComputeBatchFingerprint`) and a seal (`SealBatch`) are each signed by the
//! **BDP enclave's Ed25519 key**: the key its SEV-SNP report binds, and the key L2's
//! `EnclaveRegistry` records a deployment under. The FS verifies the signature under the
//! request's `enclave_pk` and then asks the registry whether that key is an active deployment
//! of the attester the request declares — the registry is what makes the key worth trusting,
//! this module only proves that the key signed these bytes.
//!
//! The organisation's secp256k1 **attester** key signs nothing the FS sees. It registers the
//! enclave on L2, and the attester **address** stays the identity the FS records (handle,
//! seal record, the pool's binding), now learnt from the deployment record rather than
//! recovered from a signature. An enclave key, unlike the attester key, cannot be used outside
//! the attested code, so holding the organisation's wallet no longer lets anyone claim or
//! seal arbitrary data.
//!
//! ## The signing domain (cross-repo, frozen)
//!
//! Both messages live in the BDP's enclave signing domain, the one every other statement of
//! that key uses (`bank-data-provider`, `bdp-seal-codec/src/domain.rs`):
//!
//! ```text
//! message = "bdp-enclave-v1" ‖ tag(1) ‖ body
//!
//! TAG_CLAIM_PAGE   0x1A  body = attester(20) ‖ loader_context(32) ‖ u32le(n)
//!                               ‖ for each item, in request order:
//!                                   lp(item_id) ‖ lp(bank_identifier_hash) ‖ u32le(currency)
//!                                   ‖ u64le(units) ‖ u64le(atto) ‖ u64le(settlement_date)
//!                                   ‖ u8(direction)
//! TAG_SEAL_REQUEST 0x17  body = attester(20) ‖ loader_context(32) ‖ seal_id(32)
//!                               ‖ u64le(count) ‖ f_fold(32) ‖ u32le(fs_epoch)
//! TAG_EVALUATE_PAGE 0x18 body = u64le(l2_chain_id) ‖ attester(20) ‖ u32le(fs_epoch)
//!                               ‖ u32le(n) ‖ n × blinded(48)
//! TAG_FINGERPRINT_CLAIM 0x19 body = u64le(l2_chain_id) ‖ attester(20) ‖ loader_context(32)
//!                               ‖ u32le(fs_epoch) ‖ u32le(n)
//!                               ‖ n × ( lp(item_id) ‖ fingerprint(32) )
//!
//! lp(x) = u32le(len(x)) ‖ x
//! ```
//!
//! `0x16` was the claim page of spec v1, which carried the plaintext `{scheme}:{value}` bank
//! identifier. It is retired, never reused: a v1 page signature cannot verify as a v2 page.
//!
//! Sharing the domain is deliberate: the enclave signs other statements with the same key
//! (`0x11` sync change … `0x15` attester binding), and one tag space is what guarantees none
//! of them can be replayed as a claim or a seal. A message this module builds can never
//! collide with another tag's, because the tag byte sits at a fixed offset.
//!
//! Little-endian integers, like the handle message (`fp-core`'s `seal`): this is the producer's
//! format, not the repo-internal big-endian codec convention. `attester` is inside both bodies
//! because Ed25519, unlike recoverable ECDSA, does not name its signer's organisation — the
//! signature must say which attester the enclave is speaking for, or a request could be
//! re-labelled with another attester the same key happens to be registered under.
//!
//! ## Why a claim page signs raw values
//!
//! The page body carries each item's fields **exactly as sent** — the bank-identifier hash's
//! bytes before they are checked, the currency and direction as their proto enum numbers,
//! absent sub-messages as their proto3 defaults. The FS rebuilds it from the decoded request
//! before it canonicalises anything, so a malformed hash is still covered by the signature
//! and refused as a field, never as a signature. Signing `fp_canonical::canonical(tx)`
//! instead would make every producer re-implement this service's encoding, and any later
//! change to it would refuse every page.
//!
//! ## Verification
//!
//! [`verify_enclave_sig`] is RFC 8032 Ed25519 under `ed25519-dalek`'s **strict** rules — the
//! library the producer signs with. Strict verification refuses a non-canonical `s`, a
//! small-order public key and a non-canonical `R`, so one statement has one valid signature
//! and a degenerate key cannot be registered to verify everything; an honest signer's
//! signature is always strict.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

/// The enclave signing domain, shared with every other statement the BDP enclave key makes.
pub const ENCLAVE_DOMAIN: &[u8] = b"bdp-enclave-v1";

/// Tag of a claim-page signature (`ComputeBatchFingerprintRequest.page_sig`). `0x16`, the
/// spec-v1 page with a plaintext bank identifier, is retired.
pub const TAG_CLAIM_PAGE: u8 = 0x1A;

/// Tag of a seal-request signature (`SealBatchRequest.enclave_sig`).
pub const TAG_SEAL_REQUEST: u8 = 0x17;

/// The domain tag of an evaluate page (`EvaluateBlinded`): blinded points to evaluate.
pub const TAG_EVALUATE_PAGE: u8 = 0x18;

/// The domain tag of a fingerprint claim (`ClaimBatch`): fingerprints the enclave computed.
pub const TAG_FINGERPRINT_CLAIM: u8 = 0x19;

/// The compressed length of a blinded or evaluated point (G1).
pub const BLINDED_POINT_LEN: usize = 48;

/// Length of an enclave public key (`enclave_pk`): a compressed Ed25519 point.
pub const ENCLAVE_PK_LEN: usize = 32;

/// Length of an enclave signature (`page_sig` / `enclave_sig`): Ed25519 `R ‖ s`.
pub const ENCLAVE_SIG_LEN: usize = 64;

/// Length of an attester address (an Ethereum address), the identity both bodies name.
pub const ATTESTER_ADDRESS_LEN: usize = 20;

/// Why an enclave signature did not verify. Every variant is an authentication failure of the
/// request, never a server fault — the caller maps the whole enum to one refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EnclaveSigError {
    /// `enclave_pk` does not decompress to a curve point, so nothing can verify under it.
    #[error("enclave_pk is not a valid Ed25519 public key")]
    MalformedKey,
    /// The signature does not verify under `enclave_pk` over these bytes (including every
    /// strict-mode refusal: non-canonical scalar or point, small-order key).
    #[error("the signature does not verify under enclave_pk")]
    BadSignature,
}

/// One claim-page item, as the request carries it — the inputs of [`claim_page_message`].
///
/// Borrowed straight from the decoded request; nothing here is normalised or validated, which
/// is the point (see the module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageItem<'a> {
    /// The item's caller-chosen id.
    pub item_id: &'a str,
    /// The bank-identifier hash, verbatim (unchecked: any length, any value).
    pub bank_identifier_hash: &'a [u8],
    /// The `Currency` enum number.
    pub currency: u32,
    /// `Money.units`.
    pub units: u64,
    /// `Money.atto`.
    pub atto: u64,
    /// The settlement instant, UTC Unix seconds.
    pub settlement_date: u64,
    /// The `Direction` enum number.
    pub direction: u8,
}

/// Frame `body` as `"bdp-enclave-v1" ‖ tag ‖ body` — the exact bytes handed to the signer.
fn tagged(tag: u8, body_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(ENCLAVE_DOMAIN.len() + 1 + body_len);
    out.extend_from_slice(ENCLAVE_DOMAIN);
    out.push(tag);
    out
}

/// `u32le(len(bytes)) ‖ bytes`.
///
/// # Panics
///
/// If `bytes` is longer than `u32::MAX` — unreachable, since no gRPC frame that large is
/// accepted.
fn put_lp(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("a request field shorter than 4 GiB");
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
}

/// The bytes the enclave signs for a claim page (tag [`TAG_CLAIM_PAGE`]; layout in the module
/// docs).
///
/// # Panics
///
/// If the page holds more than `u32::MAX` items, or a string field is longer than
/// `u32::MAX` bytes — unreachable for any request a gRPC frame can carry.
pub fn claim_page_message<'a>(
    attester: &[u8; ATTESTER_ADDRESS_LEN],
    loader_context: &[u8; 32],
    items: impl ExactSizeIterator<Item = PageItem<'a>>,
) -> Vec<u8> {
    let count = u32::try_from(items.len()).expect("fewer than 2^32 items on a page");
    let mut out = tagged(TAG_CLAIM_PAGE, 20 + 32 + 4 + items.len() * 64);
    out.extend_from_slice(attester);
    out.extend_from_slice(loader_context);
    out.extend_from_slice(&count.to_le_bytes());
    for item in items {
        put_lp(&mut out, item.item_id.as_bytes());
        put_lp(&mut out, item.bank_identifier_hash);
        out.extend_from_slice(&item.currency.to_le_bytes());
        out.extend_from_slice(&item.units.to_le_bytes());
        out.extend_from_slice(&item.atto.to_le_bytes());
        out.extend_from_slice(&item.settlement_date.to_le_bytes());
        out.push(item.direction);
    }
    out
}

/// The bytes the enclave signs for an evaluate page (tag [`TAG_EVALUATE_PAGE`]; layout in the
/// module docs). The points are covered so a page altered in flight does not verify.
///
/// # Panics
///
/// If the page holds more than `u32::MAX` points — unreachable for any request a gRPC frame
/// can carry.
pub fn evaluate_page_message<'a>(
    l2_chain_id: u64,
    attester: &[u8; ATTESTER_ADDRESS_LEN],
    fs_epoch: u32,
    blinded: impl ExactSizeIterator<Item = &'a [u8; BLINDED_POINT_LEN]>,
) -> Vec<u8> {
    let count = u32::try_from(blinded.len()).expect("fewer than 2^32 points on a page");
    let mut out = tagged(
        TAG_EVALUATE_PAGE,
        8 + 20 + 4 + 4 + blinded.len() * BLINDED_POINT_LEN,
    );
    out.extend_from_slice(&l2_chain_id.to_le_bytes());
    out.extend_from_slice(attester);
    out.extend_from_slice(&fs_epoch.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    for point in blinded {
        out.extend_from_slice(point);
    }
    out
}

/// The bytes the enclave signs for a fingerprint claim (tag [`TAG_FINGERPRINT_CLAIM`]; layout
/// in the module docs): the cursor, the pool epoch and each `(item_id, fingerprint)` in
/// request order.
///
/// # Panics
///
/// If the claim holds more than `u32::MAX` items, or an `item_id` is longer than `u32::MAX`
/// bytes — unreachable for any request a gRPC frame can carry.
pub fn fingerprint_claim_message<'a>(
    l2_chain_id: u64,
    attester: &[u8; ATTESTER_ADDRESS_LEN],
    loader_context: &[u8; 32],
    fs_epoch: u32,
    items: impl ExactSizeIterator<Item = (&'a str, &'a [u8; 32])>,
) -> Vec<u8> {
    let count = u32::try_from(items.len()).expect("fewer than 2^32 items in a claim");
    let mut out = tagged(
        TAG_FINGERPRINT_CLAIM,
        8 + 20 + 32 + 4 + 4 + items.len() * 64,
    );
    out.extend_from_slice(&l2_chain_id.to_le_bytes());
    out.extend_from_slice(attester);
    out.extend_from_slice(loader_context);
    out.extend_from_slice(&fs_epoch.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    for (item_id, fingerprint) in items {
        put_lp(&mut out, item_id.as_bytes());
        out.extend_from_slice(fingerprint);
    }
    out
}

/// The bytes the enclave signs for a seal (tag [`TAG_SEAL_REQUEST`]; layout in the module
/// docs).
///
/// Every value that decides what the seal IS — who, the cursor, the attempt, the count, the
/// fold and the pool epoch — is inside, so a request altered in flight does not verify.
/// `fs_epoch` names the claim pool: a cursor whose records settled in two epochs holds two
/// pools and is sealed once per pool.
pub fn seal_request_message(
    attester: &[u8; ATTESTER_ADDRESS_LEN],
    loader_context: &[u8; 32],
    seal_id: &[u8; 32],
    count: u64,
    f_fold: &[u8; 32],
    fs_epoch: u32,
) -> Vec<u8> {
    let mut out = tagged(TAG_SEAL_REQUEST, 20 + 32 + 32 + 8 + 32 + 4);
    out.extend_from_slice(attester);
    out.extend_from_slice(loader_context);
    out.extend_from_slice(seal_id);
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(f_fold);
    out.extend_from_slice(&fs_epoch.to_le_bytes());
    out
}

/// Verify an enclave signature over `message` under `enclave_pk` (strict RFC 8032; see the
/// module docs).
///
/// Proves only that the holder of `enclave_pk` signed these bytes. Whether that key may claim
/// or seal — an active deployment of the declared attester — is the registry's question, and
/// the caller must ask it.
pub fn verify_enclave_sig(
    enclave_pk: &[u8; ENCLAVE_PK_LEN],
    message: &[u8],
    signature: &[u8; ENCLAVE_SIG_LEN],
) -> Result<(), EnclaveSigError> {
    let key = VerifyingKey::from_bytes(enclave_pk).map_err(|_| EnclaveSigError::MalformedKey)?;
    key.verify_strict(message, &Signature::from_bytes(signature))
        .map_err(|_| EnclaveSigError::BadSignature)
}

/// The producer's side of the same rule: sign `message` as the enclave whose Ed25519 seed is
/// `seed`.
///
/// The FS never signs as an enclave — that is the BDP's key and the BDP's act. This exists so
/// tests and operator tooling can produce a signature the front door accepts **without
/// re-deriving the rule**, which is how the two halves of a wire contract drift apart.
pub fn sign_as_enclave(seed: &[u8; 32], message: &[u8]) -> [u8; ENCLAVE_SIG_LEN] {
    SigningKey::from_bytes(seed).sign(message).to_bytes()
}

/// The public key of the enclave whose Ed25519 seed is `seed` — the value its L2 deployment is
/// keyed by. Tooling/test companion to [`sign_as_enclave`].
pub fn enclave_public_key(seed: &[u8; 32]) -> [u8; ENCLAVE_PK_LEN] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The cross-repo inputs: the attester and cursor every pin in both repos uses.
    const ATTESTER: [u8; 20] = [0xA7; 20];
    const CTX: [u8; 32] = [0xC7; 32];

    /// The two-item page of the cross-repo vector.
    fn pinned_items() -> [PageItem<'static>; 2] {
        [
            PageItem {
                item_id: "item-1",
                bank_identifier_hash: &[0x1B; 32],
                currency: 826,
                units: 12,
                atto: 500_000_000_000_000_000,
                settlement_date: 1_760_000_000,
                direction: 1,
            },
            PageItem {
                item_id: "item-2",
                bank_identifier_hash: &[0x2B; 32],
                currency: 840,
                units: 7,
                atto: 0,
                settlement_date: 1_760_086_400,
                direction: 2,
            },
        ]
    }

    fn pinned_page() -> Vec<u8> {
        claim_page_message(&ATTESTER, &CTX, pinned_items().into_iter())
    }

    fn pinned_seal() -> Vec<u8> {
        seal_request_message(&ATTESTER, &CTX, &[0x51; 32], 42, &[0xF0; 32], 9)
    }

    /// The evaluate-page layout, field by field.
    #[test]
    fn evaluate_page_message_layout_is_pinned() {
        let points = [[0xB1; 48], [0xB2; 48]];
        let msg = evaluate_page_message(0x0102, &ATTESTER, 9, points.iter());
        assert_eq!(msg.len(), 14 + 1 + 8 + 20 + 4 + 4 + 96);
        assert_eq!(&msg[..14], b"bdp-enclave-v1");
        assert_eq!(msg[14], 0x18, "tag");
        assert_eq!(&msg[15..23], &0x0102u64.to_le_bytes(), "u64le l2_chain_id");
        assert_eq!(&msg[23..43], &ATTESTER, "attester");
        assert_eq!(&msg[43..47], &9u32.to_le_bytes(), "u32le fs_epoch");
        assert_eq!(&msg[47..51], &2u32.to_le_bytes(), "u32le point count");
        assert_eq!(&msg[51..99], &[0xB1; 48]);
        assert_eq!(&msg[99..147], &[0xB2; 48]);
    }

    /// The fingerprint-claim layout, field by field.
    #[test]
    fn fingerprint_claim_message_layout_is_pinned() {
        let items = [("item-1", [0xF1; 32]), ("it2", [0xF2; 32])];
        let msg = fingerprint_claim_message(
            0x0102,
            &ATTESTER,
            &CTX,
            9,
            items.iter().map(|(id, f)| (*id, f)),
        );
        assert_eq!(
            msg.len(),
            14 + 1 + 8 + 20 + 32 + 4 + 4 + (4 + 6 + 32) + (4 + 3 + 32)
        );
        assert_eq!(msg[14], 0x19, "tag");
        assert_eq!(&msg[15..23], &0x0102u64.to_le_bytes(), "u64le l2_chain_id");
        assert_eq!(&msg[23..43], &ATTESTER, "attester");
        assert_eq!(&msg[43..75], &CTX, "loader_context");
        assert_eq!(&msg[75..79], &9u32.to_le_bytes(), "u32le fs_epoch");
        assert_eq!(&msg[79..83], &2u32.to_le_bytes(), "u32le item count");
        assert_eq!(&msg[83..87], &6u32.to_le_bytes(), "lp(item_id)");
        assert_eq!(&msg[87..93], b"item-1");
        assert_eq!(&msg[93..125], &[0xF1; 32]);
        assert_eq!(&msg[125..129], &3u32.to_le_bytes());
        assert_eq!(&msg[129..132], b"it2");
        assert_eq!(&msg[132..164], &[0xF2; 32]);
    }

    /// The blunt cross-repo pin of the claim-page bytes. The BDP pins the identical hex for
    /// the identical inputs; if the two disagree, every page the BDP signs is refused.
    #[test]
    fn claim_page_message_equals_the_cross_repo_vector() {
        let msg = pinned_page();
        assert_eq!(msg.len(), 221);
        assert_eq!(
            hex::encode(&msg),
            "6264702d656e636c6176652d76311a\
             a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7\
             c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7\
             02000000\
             060000006974656d2d31200000001b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b\
             1b1b1b1b1b1b1b1b1b1b1b1b1b1b3a0300000c000000000000000000b2d3595b\
             f0060078e7680000000001060000006974656d2d32200000002b2b2b2b2b2b2b\
             2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b48030000070000\
             0000000000000000000000000080c9e8680000000002"
                .replace(['\n', ' '], "")
        );
    }

    /// The claim-page layout, field by field, at the offsets the BDP asserts.
    #[test]
    fn claim_page_message_layout_is_pinned() {
        let msg = pinned_page();
        assert_eq!(&msg[..14], b"bdp-enclave-v1");
        assert_eq!(msg[14], 0x1A, "tag");
        assert_eq!(&msg[15..35], &ATTESTER, "attester");
        assert_eq!(&msg[35..67], &CTX, "loader_context");
        assert_eq!(&msg[67..71], &2u32.to_le_bytes(), "u32le item count");
        assert_eq!(&msg[71..75], &6u32.to_le_bytes(), "lp(item_id)");
        assert_eq!(&msg[75..81], b"item-1");
    }

    /// The blunt cross-repo pin of the seal-request bytes.
    #[test]
    fn seal_request_message_equals_the_cross_repo_vector() {
        let msg = pinned_seal();
        assert_eq!(msg.len(), 143);
        assert_eq!(
            hex::encode(&msg),
            "6264702d656e636c6176652d763117\
             a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7\
             c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7\
             5151515151515151515151515151515151515151515151515151515151515151\
             2a00000000000000\
             f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0\
             09000000"
                .replace(['\n', ' '], "")
        );
    }

    /// The seal-request layout, field by field.
    #[test]
    fn seal_request_message_layout_is_pinned() {
        let msg = pinned_seal();
        assert_eq!(&msg[..14], b"bdp-enclave-v1");
        assert_eq!(msg[14], 0x17, "tag");
        assert_eq!(&msg[15..35], &ATTESTER, "attester");
        assert_eq!(&msg[35..67], &CTX, "loader_context");
        assert_eq!(&msg[67..99], &[0x51; 32], "seal_id");
        assert_eq!(&msg[99..107], &42u64.to_le_bytes(), "u64le count");
        assert_eq!(&msg[107..139], &[0xF0; 32], "f_fold");
        assert_eq!(&msg[139..], &9u32.to_le_bytes(), "u32le fs_epoch");
    }

    /// Every field of the seal request is load-bearing: a signature cannot be re-pointed at
    /// another attester, cursor, attempt, count, fold or pool.
    #[test]
    fn every_seal_request_field_is_bound() {
        let base = pinned_seal();
        let variants = [
            (
                "attester",
                seal_request_message(&[0xB0; 20], &CTX, &[0x51; 32], 42, &[0xF0; 32], 9),
            ),
            (
                "ctx",
                seal_request_message(&ATTESTER, &[0xC8; 32], &[0x51; 32], 42, &[0xF0; 32], 9),
            ),
            (
                "seal_id",
                seal_request_message(&ATTESTER, &CTX, &[0x52; 32], 42, &[0xF0; 32], 9),
            ),
            (
                "count",
                seal_request_message(&ATTESTER, &CTX, &[0x51; 32], 43, &[0xF0; 32], 9),
            ),
            (
                "f_fold",
                seal_request_message(&ATTESTER, &CTX, &[0x51; 32], 42, &[0xF1; 32], 9),
            ),
            (
                "fs_epoch",
                seal_request_message(&ATTESTER, &CTX, &[0x51; 32], 42, &[0xF0; 32], 10),
            ),
        ];
        for (field, other) in variants {
            assert_ne!(base, other, "{field}");
        }
    }

    /// Every item field of a page is load-bearing, and so are the items' order and number:
    /// a page signature cannot be replayed over other transactions.
    #[test]
    fn every_claim_page_field_is_bound() {
        let base = pinned_page();
        type Edit = fn(&mut PageItem<'static>);
        let edits: [(&str, Edit); 7] = [
            ("item_id", |i| i.item_id = "item-9"),
            ("bank_identifier_hash", |i| {
                i.bank_identifier_hash = &[0x1C; 32]
            }),
            ("currency", |i| i.currency = 978),
            ("units", |i| i.units += 1),
            ("atto", |i| i.atto += 1),
            ("settlement_date", |i| i.settlement_date += 1),
            ("direction", |i| i.direction = 2),
        ];
        for (field, edit) in edits {
            let mut items = pinned_items();
            edit(&mut items[0]);
            assert_ne!(
                base,
                claim_page_message(&ATTESTER, &CTX, items.into_iter()),
                "{field}"
            );
        }
        let [a, b] = pinned_items();
        assert_ne!(
            base,
            claim_page_message(&ATTESTER, &CTX, [b, a].into_iter()),
            "order"
        );
        assert_ne!(
            base,
            claim_page_message(&ATTESTER, &CTX, [a].into_iter()),
            "item count"
        );
        assert_ne!(
            base,
            claim_page_message(&[0xB0; 20], &CTX, pinned_items().into_iter()),
            "attester"
        );
        assert_ne!(
            base,
            claim_page_message(&ATTESTER, &[0xC8; 32], pinned_items().into_iter()),
            "loader_context"
        );
    }

    /// The length prefixes are what keep the strings unambiguous: moving a byte from the id to
    /// the bank-identifier hash must change the message.
    #[test]
    fn page_strings_are_length_prefixed() {
        let mut shifted_hash = [0x1B; 33];
        shifted_hash[0] = b'1';
        let mut shifted = pinned_items();
        shifted[0].item_id = "item-";
        shifted[0].bank_identifier_hash = &shifted_hash;
        assert_ne!(
            pinned_page(),
            claim_page_message(&ATTESTER, &CTX, shifted.into_iter())
        );
    }

    /// The two messages are separated by their tags even where their bodies could line up.
    #[test]
    fn the_two_messages_are_tag_separated() {
        assert_ne!(pinned_page()[14], pinned_seal()[14]);
    }

    #[test]
    fn a_signature_verifies_under_its_key_only() {
        let msg = pinned_seal();
        let sig = sign_as_enclave(&[0x42; 32], &msg);
        let pk = enclave_public_key(&[0x42; 32]);
        assert_eq!(verify_enclave_sig(&pk, &msg, &sig), Ok(()));
        assert_eq!(
            verify_enclave_sig(&enclave_public_key(&[0x43; 32]), &msg, &sig),
            Err(EnclaveSigError::BadSignature),
            "another key"
        );
        assert_eq!(
            verify_enclave_sig(&pk, &pinned_page(), &sig),
            Err(EnclaveSigError::BadSignature),
            "other bytes"
        );
    }

    /// A 32-byte string that is not a curve point is named as such, not as a bad signature.
    #[test]
    fn a_malformed_key_is_refused() {
        // y = 2 has no matching x on edwards25519, so this does not decompress.
        let mut not_a_point = [0u8; 32];
        not_a_point[0] = 2;
        assert_eq!(
            verify_enclave_sig(&not_a_point, b"x", &[0u8; 64]),
            Err(EnclaveSigError::MalformedKey)
        );
    }

    /// The identity point is small-order: under non-strict rules some signatures verify for
    /// every message. Strict verification refuses it outright.
    #[test]
    fn a_small_order_key_is_refused() {
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let mut sig = [0u8; 64];
        sig[0] = 1; // R = identity, s = 0
        assert!(verify_enclave_sig(&identity, b"anything", &sig).is_err());
    }
}
