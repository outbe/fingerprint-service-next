//! The **seal-handle message** — the exact bytes the committee threshold-signs for a
//! sealed batch (`bdp-fs-handle-v2`).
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
//! changing the BDP in the same breath (and then it is a `v3` domain, not an edit).
//!
//! ```text
//! handle_message = "bdp-fs-handle-v2" ‖ attester(20) ‖ ctx(32)
//!                  ‖ u32le(len(seal_id)) ‖ seal_id
//!                  ‖ u32le(fs_epoch) ‖ u64le(worldwide_day)
//! ```
//!
//! Note the **little-endian** integers: this message is the BDP's format, not the
//! repo-internal big-endian commonware codec convention, and it is written the way the
//! consumer reads it.

/// Domain tag of the seal-handle message — the `v2` handle (RFC-0015): no ephemeral key,
/// and the committee's own epoch and day are signed, so the enclave certifies a day the
/// **committee** stated rather than one an untrusted host put in the response.
pub const HANDLE_DOMAIN: &[u8] = b"bdp-fs-handle-v2";

/// Build the seal-handle message the committee signs (see the module docs for the layout
/// and why it is byte-frozen).
///
/// `attester` is the 20-byte L2 attester address from the seal request, `ctx` its
/// `loader_context`, `seal_id` the BDP-supplied per-attempt id (32 bytes as the front door
/// requires, but length-prefixed here because the consumer's format is generic),
/// `fs_epoch` the committee signing epoch and `worldwide_day` the settlement day the
/// committee dated the batch to.
///
/// # Panics
///
/// If `seal_id` is longer than `u32::MAX` bytes — unreachable, since every caller bounds it
/// (the gRPC front door requires exactly 32 bytes) and no gRPC frame that large is accepted.
pub fn handle_message(
    attester: &[u8; 20],
    ctx: &[u8; 32],
    seal_id: &[u8],
    fs_epoch: u32,
    worldwide_day: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(HANDLE_DOMAIN.len() + 20 + 32 + 4 + seal_id.len() + 4 + 8);
    out.extend_from_slice(HANDLE_DOMAIN);
    out.extend_from_slice(attester);
    out.extend_from_slice(ctx);
    out.extend_from_slice(&u32::try_from(seal_id.len()).expect("seal_id length fits u32").to_le_bytes());
    out.extend_from_slice(seal_id);
    out.extend_from_slice(&fs_epoch.to_le_bytes());
    out.extend_from_slice(&worldwide_day.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The 20-byte attester and 32-byte cursor of the cross-repo pin (the same fixed values
    /// the BDP's own `test_seal_id_and_handle_message_are_pinned` uses).
    const ATTESTER: [u8; 20] = [0xA7; 20];
    const CTX: [u8; 32] = [0xC7; 32];

    /// The BDP's `seal_id([0xC7; 32], 5)` = `SHA-256("bdp-seal-id-v1" ‖ ctx ‖ u64le(5))`,
    /// recorded here as a captured value so this crate needs no seal-id derivation of its
    /// own: the id is the BDP's to produce, and the FS only carries it.
    const SEAL_ID_HEX: &str = "10c3e8b104695f5a9ec6401c657e31d8f7bccd06bdd6e0878a1f5f34fe05369b";

    fn seal_id() -> [u8; 32] {
        hex::decode(SEAL_ID_HEX).expect("hex").try_into().expect("32 bytes")
    }

    /// Byte-for-byte pin of the layout, field by field, at the SAME offsets the BDP's
    /// `handle_message` test asserts (`bdp-sync-prover`, `seal.rs`). If this test and that
    /// one disagree, the two repos disagree and every seal certificate is refused.
    #[test]
    fn handle_message_layout_is_pinned() {
        let msg = handle_message(&ATTESTER, &CTX, &seal_id(), 9, 20_331);
        assert_eq!(msg.len(), 16 + 20 + 32 + 4 + 32 + 4 + 8);
        assert_eq!(&msg[..16], b"bdp-fs-handle-v2");
        assert_eq!(&msg[16..36], &ATTESTER);
        assert_eq!(&msg[36..68], &CTX);
        assert_eq!(&msg[68..72], &32u32.to_le_bytes(), "u32le seal_id length prefix");
        assert_eq!(&msg[72..104], &seal_id());
        assert_eq!(&msg[104..108], &9u32.to_le_bytes(), "u32le fs_epoch");
        assert_eq!(&msg[108..], &20_331u64.to_le_bytes(), "u64le worldwide_day");
    }

    /// The whole message as one hex string, exactly as the BDP produced it for the same
    /// inputs (captured from a throwaway arkworks-side run in the BDP repo). This is the
    /// blunt cross-repo pin: a field reordering that kept every individual assertion above
    /// passing would still fail here.
    #[test]
    fn handle_message_equals_the_cross_repo_vector() {
        let msg = handle_message(&ATTESTER, &CTX, &seal_id(), 9, 20_331);
        assert_eq!(
            hex::encode(&msg),
            "6264702d66732d68616e646c652d7632\
             a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7\
             c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7\
             20000000\
             10c3e8b104695f5a9ec6401c657e31d8f7bccd06bdd6e0878a1f5f34fe05369b\
             09000000\
             6b4f000000000000"
                .replace(['\n', ' '], "")
        );
    }

    /// Every field is load-bearing: changing any one of the five changes the message (so a
    /// handle cannot be replayed under another epoch, day, cursor, attester or attempt).
    #[test]
    fn every_field_is_bound() {
        let base = handle_message(&ATTESTER, &CTX, &seal_id(), 9, 20_331);
        assert_ne!(base, handle_message(&[0xB0; 20], &CTX, &seal_id(), 9, 20_331), "attester");
        assert_ne!(base, handle_message(&ATTESTER, &[0xC8; 32], &seal_id(), 9, 20_331), "ctx");
        assert_ne!(base, handle_message(&ATTESTER, &CTX, &[0u8; 32], 9, 20_331), "seal_id");
        assert_ne!(base, handle_message(&ATTESTER, &CTX, &seal_id(), 10, 20_331), "fs_epoch");
        assert_ne!(base, handle_message(&ATTESTER, &CTX, &seal_id(), 9, 20_332), "worldwide_day");
    }

    /// The length prefix is what makes a variable-length `seal_id` unambiguous: without it a
    /// shorter id would let the epoch bytes slide into the id's place.
    #[test]
    fn seal_id_is_length_prefixed() {
        let short = handle_message(&ATTESTER, &CTX, &[0xAA; 4], 9, 20_331);
        assert_eq!(&short[68..72], &4u32.to_le_bytes());
        assert_eq!(&short[72..76], &[0xAA; 4]);
        assert_eq!(short.len(), 16 + 20 + 32 + 4 + 4 + 4 + 8);
    }
}
