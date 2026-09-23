//! The **seal-handle message** — the exact bytes the committee threshold-signs for a
//! sealed batch (`bdp-fs-handle-v3`).
//!
//! A pure byte layout with no crypto in it, so it lives as a module fn beside the
//! formulas that consume it ([`FpSuite::handle_point`](crate::FpSuite::handle_point) and
//! friends), the same way `fp-canonical`'s `canonical(tx)` is the OPRF's preimage layout.
//! Keeping it next to [`FpSuite::DST_SEAL`](crate::FpSuite::DST_SEAL) means one place
//! states the whole handle contract: what is hashed, and under which tag.
//!
//! **This is a cross-repo wire contract.** The consumer is the BDP enclave
//! (`bank-data-provider`, `bdp-sync-prover`'s `seal::handle_message` / `verify_handle`;
//! `docs/rfc/0015-batch-seal.md`), which recomputes these bytes from the values it sent
//! and verifies
//!
//! ```text
//! e(handle_sig, G2) == e(H2C(handle_message, dst), group_key)
//! ```
//!
//! so a single byte of drift here refuses every seal certificate on that side. The layout
//! is pinned by [`tests::handle_message_layout_is_pinned`] and the hash-to-curve output by
//! `FpSuite`'s `handle_point_matches_the_arkworks_vector` — do not change either without
//! changing the BDP in the same breath (and then it is a `v4` domain, not an edit).
//!
//! ```text
//! handle_message = "bdp-fs-handle-v3" ‖ attester(20) ‖ ctx(32) ‖ u32le(len(seal_id)) ‖ seal_id
//!                ‖ u64le(count) ‖ f_fold(32) ‖ u32le(fs_epoch) ‖ u64le(worldwide_day)
//! ```
//!
//! **What the certificate says.** The `v2` message named the batch (`attester`, `ctx`,
//! `seal_id`) and dated it (`fs_epoch`, `worldwide_day`) but said nothing about its
//! *contents*, so a certificate certified only that SOMETHING was sealed under that cursor.
//! `v3` binds the finalized record's `count` and `f_fold` as well: the committee's statement
//! is now the batch's cursor, attempt, count, fold, epoch and day. `applied_height` stays
//! out — it is consensus-internal bookkeeping (which block the seal applied at), not a fact
//! about the batch, and binding it would tie the certificate to this network's numbering.
//!
//! Note the **little-endian** integers: this message is the BDP's format, not the
//! repo-internal big-endian commonware codec convention, and it is written the way the
//! consumer reads it.
//!
//! The module also holds the OTHER seal-side byte layout, [`seal_request_message`] — what the
//! **attester** signs when it asks for a seal. The two are different statements and must not
//! be confused: the handle is what the *committee* says about a finalized batch, the request
//! message is what the *proposer* says it is asking for, and only the second is an input to
//! the front door's `PERMISSION_DENIED`.

/// Domain tag of the seal-handle message — the `v3` handle (RFC-0015): the committee's own
/// epoch and day are signed (so the enclave certifies a day the **committee** stated rather
/// than one an untrusted host put in the response), and so are the finalized record's count
/// and fold (so the certificate commits to the batch's contents).
pub const HANDLE_DOMAIN: &[u8] = b"bdp-fs-handle-v3";

/// Build the seal-handle message the committee signs (see the module docs for the layout
/// and why it is byte-frozen).
///
/// Every argument is a value the FS **established** and recorded, never one it relayed:
/// `attester` is the 20-byte L2 address the front door recovered from the seal request's
/// signature, `ctx` the batch cursor, `seal_id` the BDP-supplied per-batch id that signature
/// covered (32 bytes as the front door requires, but length-prefixed here because the
/// consumer's format is generic), `count` and `f_fold` the finalized record's contents
/// binding, and `worldwide_day` the `YYYYMMDD` network day the record is dated to
/// (`fp_canonical::worldwide_day` of the applying block's instant). `fs_epoch` is the one value
/// that is not the record's: it is the **committee signing epoch** — the epoch whose key
/// makes this signature, which is the epoch live at certification time.
///
/// # Panics
///
/// If `seal_id` is longer than `u32::MAX` bytes — unreachable, since every caller bounds it
/// (the gRPC front door requires exactly 32 bytes) and no gRPC frame that large is accepted.
pub fn handle_message(
    attester: &[u8; 20],
    ctx: &[u8; 32],
    seal_id: &[u8],
    count: u64,
    f_fold: &[u8; 32],
    fs_epoch: u32,
    worldwide_day: u64,
) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(HANDLE_DOMAIN.len() + 20 + 32 + 4 + seal_id.len() + 8 + 32 + 4 + 8);
    out.extend_from_slice(HANDLE_DOMAIN);
    out.extend_from_slice(attester);
    out.extend_from_slice(ctx);
    out.extend_from_slice(
        &u32::try_from(seal_id.len())
            .expect("seal_id length fits u32")
            .to_le_bytes(),
    );
    out.extend_from_slice(seal_id);
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(f_fold);
    out.extend_from_slice(&fs_epoch.to_le_bytes());
    out.extend_from_slice(&worldwide_day.to_le_bytes());
    out
}

/// Domain tag of the **seal-request** message — the bytes an attester signs to ask for a seal.
///
/// A distinct tag from [`HANDLE_DOMAIN`] so the two seal-side messages can never be confused
/// for one another: a committee handle signature and an attester's request authorisation are
/// different statements by different parties, and neither may be replayed as the other.
pub const SEAL_REQUEST_DOMAIN: &[u8] = b"pso-fp-seal-request-v2";

/// Build the canonical bytes an attester signs on a `SealBatch` request.
///
/// ```text
/// seal_request_message = "pso-fp-seal-request-v2" ‖ loader_context(32) ‖ seal_id(32)
///                        ‖ u64le(count) ‖ f_fold(32) ‖ u32le(fs_epoch)
/// ```
///
/// `fs_epoch` (v2) names the claim pool the seal is for: a cursor whose records settled in
/// two epochs holds two pools and is sealed once per pool, so the attester binds which one.
///
/// **This is a cross-repo wire contract** (the producer is the BDP): the FS recomputes these
/// bytes from the request's own fields, Keccak-256-hashes them, recovers the signer's Ethereum
/// address ([`fp_core::attester::recover_attester`](crate::attester::recover_attester)) and
/// refuses the seal unless that address is a trusted, request-declared attester. A byte of
/// drift here refuses every seal, by design: an attester must sign exactly the batch it is
/// sealing, so all five values that decide what the seal *is* — the cursor, the attempt, the
/// count, the fold and the pool epoch — are inside the signature. Tampering with any one of them on the wire
/// recovers a different address and the request is rejected.
///
/// Little-endian `count`, like the handle message and for the same reason: this is the
/// consumer's format, not the repo-internal big-endian codec convention.
///
/// `seal_id` is fixed 32 bytes here (unlike the handle, which length-prefixes it) because the
/// front door requires exactly 32 before anything is verified — there is no ambiguity to
/// resolve when every field has a fixed width.
pub fn seal_request_message(
    loader_context: &[u8; 32],
    seal_id: &[u8; 32],
    count: u64,
    f_fold: &[u8; 32],
    fs_epoch: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(SEAL_REQUEST_DOMAIN.len() + 32 + 32 + 8 + 32 + 4);
    out.extend_from_slice(SEAL_REQUEST_DOMAIN);
    out.extend_from_slice(loader_context);
    out.extend_from_slice(seal_id);
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(f_fold);
    out.extend_from_slice(&fs_epoch.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The 20-byte attester and 32-byte cursor of the cross-repo pin (the same fixed values
    /// the BDP's own `test_seal_id_and_handle_message_are_pinned` uses).
    const ATTESTER: [u8; 20] = [0xA7; 20];
    const CTX: [u8; 32] = [0xC7; 32];
    /// The pinned contents binding: the record's count and its fold.
    const COUNT: u64 = 42;
    const F_FOLD: [u8; 32] = [0xF0; 32];

    /// The BDP's `seal_id([0xC7; 32], 5)` = `SHA-256("bdp-seal-id-v1" ‖ ctx ‖ u64le(5))`,
    /// recorded here as a captured value so this crate needs no seal-id derivation of its
    /// own: the id is the BDP's to produce, and the FS only carries it.
    const SEAL_ID_HEX: &str = "10c3e8b104695f5a9ec6401c657e31d8f7bccd06bdd6e0878a1f5f34fe05369b";

    fn seal_id() -> [u8; 32] {
        hex::decode(SEAL_ID_HEX)
            .expect("hex")
            .try_into()
            .expect("32 bytes")
    }

    fn pinned() -> Vec<u8> {
        handle_message(&ATTESTER, &CTX, &seal_id(), COUNT, &F_FOLD, 9, 20_331)
    }

    /// Byte-for-byte pin of the layout, field by field, at the SAME offsets the BDP's
    /// `handle_message` test asserts (`bdp-sync-prover`, `seal.rs`). If this test and that
    /// one disagree, the two repos disagree and every seal certificate is refused.
    #[test]
    fn handle_message_layout_is_pinned() {
        let msg = pinned();
        assert_eq!(msg.len(), 16 + 20 + 32 + 4 + 32 + 8 + 32 + 4 + 8);
        assert_eq!(&msg[..16], b"bdp-fs-handle-v3");
        assert_eq!(&msg[16..36], &ATTESTER);
        assert_eq!(&msg[36..68], &CTX);
        assert_eq!(
            &msg[68..72],
            &32u32.to_le_bytes(),
            "u32le seal_id length prefix"
        );
        assert_eq!(&msg[72..104], &seal_id());
        assert_eq!(&msg[104..112], &COUNT.to_le_bytes(), "u64le count");
        assert_eq!(&msg[112..144], &F_FOLD, "f_fold");
        assert_eq!(&msg[144..148], &9u32.to_le_bytes(), "u32le fs_epoch");
        assert_eq!(&msg[148..], &20_331u64.to_le_bytes(), "u64le worldwide_day");
    }

    /// The whole message as one hex string for the pinned inputs. This is the blunt
    /// cross-repo pin: a field reordering that kept every individual assertion above passing
    /// would still fail here. The BDP pins the identical bytes for the identical tuple.
    #[test]
    fn handle_message_equals_the_cross_repo_vector() {
        assert_eq!(
            hex::encode(pinned()),
            "6264702d66732d68616e646c652d7633\
             a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7\
             c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7\
             20000000\
             10c3e8b104695f5a9ec6401c657e31d8f7bccd06bdd6e0878a1f5f34fe05369b\
             2a00000000000000\
             f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0\
             09000000\
             6b4f000000000000"
                .replace(['\n', ' '], "")
        );
    }

    /// Every field is load-bearing: changing any one of the seven changes the message, so a
    /// handle cannot be replayed under another epoch, day, cursor, attester, attempt — or,
    /// since `v3`, under different contents.
    #[test]
    fn every_field_is_bound() {
        let base = pinned();
        let id = seal_id();
        assert_ne!(
            base,
            handle_message(&[0xB0; 20], &CTX, &id, COUNT, &F_FOLD, 9, 20_331),
            "attester"
        );
        assert_ne!(
            base,
            handle_message(&ATTESTER, &[0xC8; 32], &id, COUNT, &F_FOLD, 9, 20_331),
            "ctx"
        );
        assert_ne!(
            base,
            handle_message(&ATTESTER, &CTX, &[0u8; 32], COUNT, &F_FOLD, 9, 20_331),
            "seal_id"
        );
        assert_ne!(
            base,
            handle_message(&ATTESTER, &CTX, &id, COUNT + 1, &F_FOLD, 9, 20_331),
            "count"
        );
        assert_ne!(
            base,
            handle_message(&ATTESTER, &CTX, &id, COUNT, &[0xF1; 32], 9, 20_331),
            "f_fold"
        );
        assert_ne!(
            base,
            handle_message(&ATTESTER, &CTX, &id, COUNT, &F_FOLD, 10, 20_331),
            "fs_epoch"
        );
        assert_ne!(
            base,
            handle_message(&ATTESTER, &CTX, &id, COUNT, &F_FOLD, 9, 20_332),
            "worldwide_day"
        );
    }

    /// **Byte-pin of the seal-REQUEST layout**, field by field. This is what the attester's
    /// `attester_sig` covers, so a change here refuses every seal the BDP proposes (and, worse,
    /// would silently accept one signed over different values if the change were a widening).
    #[test]
    fn seal_request_message_layout_is_pinned() {
        let msg = seal_request_message(&CTX, &seal_id(), 42, &[0xF0; 32], 7);
        assert_eq!(msg.len(), 22 + 32 + 32 + 8 + 32 + 4);
        assert_eq!(&msg[..22], b"pso-fp-seal-request-v2");
        assert_eq!(&msg[22..54], &CTX, "loader_context");
        assert_eq!(&msg[54..86], &seal_id(), "seal_id");
        assert_eq!(&msg[86..94], &42u64.to_le_bytes(), "u64le count");
        assert_eq!(&msg[94..126], &[0xF0; 32], "f_fold");
        assert_eq!(&msg[126..], &7u32.to_le_bytes(), "u32le fs_epoch");
        assert_eq!(
            hex::encode(&msg),
            "70736f2d66702d7365616c2d726571756573742d7632\
             c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7\
             10c3e8b104695f5a9ec6401c657e31d8f7bccd06bdd6e0878a1f5f34fe05369b\
             2a00000000000000\
             f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0\
             07000000"
                .replace(['\n', ' '], "")
        );
    }

    /// Every field of the request message is load-bearing: a seal cannot be re-pointed at
    /// another cursor, attempt, count or fold under one signature.
    #[test]
    fn every_seal_request_field_is_bound() {
        let base = seal_request_message(&CTX, &seal_id(), 42, &[0xF0; 32], 7);
        assert_ne!(
            base,
            seal_request_message(&[0xC8; 32], &seal_id(), 42, &[0xF0; 32], 7),
            "ctx"
        );
        assert_ne!(
            base,
            seal_request_message(&CTX, &[0u8; 32], 42, &[0xF0; 32], 7),
            "seal_id"
        );
        assert_ne!(
            base,
            seal_request_message(&CTX, &seal_id(), 43, &[0xF0; 32], 7),
            "count"
        );
        assert_ne!(
            base,
            seal_request_message(&CTX, &seal_id(), 42, &[0xF1; 32], 7),
            "f_fold"
        );
        assert_ne!(
            base,
            seal_request_message(&CTX, &seal_id(), 42, &[0xF0; 32], 8),
            "fs_epoch"
        );
    }

    /// The two seal-side messages are separated by their domain tags, so neither can be
    /// replayed as the other even where their remaining fields would line up.
    #[test]
    fn the_request_message_is_domain_separated_from_the_handle() {
        let request = seal_request_message(&CTX, &seal_id(), 42, &[0xF0; 32], 7);
        let handle = handle_message(&ATTESTER, &CTX, &seal_id(), COUNT, &F_FOLD, 9, 20_331);
        assert_ne!(&request[..16], &handle[..16]);
        assert_ne!(request, handle);
    }

    /// The length prefix is what makes a variable-length `seal_id` unambiguous: without it a
    /// shorter id would let the count bytes slide into the id's place.
    #[test]
    fn seal_id_is_length_prefixed() {
        let short = handle_message(&ATTESTER, &CTX, &[0xAA; 4], COUNT, &F_FOLD, 9, 20_331);
        assert_eq!(&short[68..72], &4u32.to_le_bytes());
        assert_eq!(&short[72..76], &[0xAA; 4]);
        assert_eq!(short.len(), 16 + 20 + 32 + 4 + 4 + 8 + 32 + 4 + 8);
    }
}
