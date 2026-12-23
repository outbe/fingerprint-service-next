//! The **seal-handle message** — the exact bytes the committee threshold-signs for a
//! sealed batch (`bdp-fs-handle-v4`).
//!
//! A pure byte layout with no crypto in it, so it lives as a module fn beside the
//! formulas that consume it ([`FpSuite::handle_point`](crate::FpSuite::handle_point) and
//! friends), the same way `fp-canonical`'s `canonical(tx)` is the OPRF's preimage layout.
//! Keeping it next to [`FpSuite::DST_SEAL`](crate::FpSuite::DST_SEAL) means one place
//! states the whole handle contract: what is hashed, and under which tag.
//!
//! **This is a cross-repo wire contract.** The consumers are the BDP enclave
//! (`bank-data-provider`, `bdp-sync-prover`'s `seal::handle_message` / `verify_handle`;
//! `docs/rfc/0015-batch-seal.md`, revised by `docs/rfc/0019-settlement-day.md`), Outbe's
//! spending-unit contract and the attester library, each of which recomputes these bytes and
//! verifies
//!
//! ```text
//! e(handle_sig, G2) == e(H2C(handle_message, dst), PK_att(pool_epoch))
//! ```
//!
//! so a single byte of drift here refuses every seal certificate on that side. The layout
//! is pinned by [`tests::handle_message_layout_is_pinned`] and the hash-to-curve output by
//! `FpSuite`'s `handle_point_matches_the_arkworks_vector` — do not change either without
//! changing every consumer in the same breath (and then it is a `v5` domain, not an edit).
//!
//! ```text
//! handle_message = "bdp-fs-handle-v4" ‖ attester(20) ‖ ctx(32) ‖ u32le(len(seal_id)) ‖ seal_id
//!                ‖ u64le(count) ‖ f_fold(32) ‖ u32le(pool_epoch)
//! ```
//!
//! **What the certificate says.** `v3` bound the batch's cursor, attempt, count and fold, plus
//! the epoch live at certification and the day the seal applied on. `v4` (RFC-0019) keeps the
//! batch facts and drops everything derived from when the committee processed the request:
//! there is no day, and the epoch is the **pool epoch** — the epoch the batch's claims were
//! pooled under, whose attestation key makes the signature. The certificate is therefore a
//! statement of transaction facts only: who sealed which cursor's pool under which attempt,
//! with what count and fold. The day a batch settles under is named by its submitter and
//! signed by the enclave, not by the committee. `applied_height` stays out for the reason it
//! always has — it is consensus-internal bookkeeping, and binding it would tie the
//! certificate to this network's block numbering.
//!
//! Note the **little-endian** integers: this message is the BDP's format, not the
//! repo-internal big-endian commonware codec convention, and it is written the way the
//! consumer reads it.
//!
//! What the **enclave** signs when it asks for a seal is a different statement by a different
//! party — [`crate::enclave::seal_request_message`] — and the two cannot be confused: the
//! handle is what the *committee* says about a finalized batch, the request message is what
//! the *proposer* says it is asking for, and they live in different signing domains.

/// Domain tag of the seal-handle message — the `v4` handle (RFC-0019): the finalized record's
/// cursor, attempt, count and fold under the pool epoch, and no day.
pub const HANDLE_DOMAIN: &[u8] = b"bdp-fs-handle-v4";

/// Build the seal-handle message the committee signs (see the module docs for the layout
/// and why it is byte-frozen).
///
/// Every argument is a value the FS **established** and recorded, never one it relayed:
/// `attester` is the 20-byte Outbe address whose active deployment the front door verified the
/// sealing enclave to be, `ctx` the batch cursor, `seal_id` the BDP-supplied per-attempt id the
/// enclave's signature covered (32 bytes as the front door requires, but length-prefixed here
/// because the consumer's format is generic), `count` and `f_fold` the finalized record's contents
/// binding, and `pool_epoch` the epoch the sealed claims were pooled under. The pool epoch is
/// also the epoch whose attestation key signs (`PK_att(pool_epoch)`), so the message always
/// names the key that verifies it.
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
    pool_epoch: u32,
) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(HANDLE_DOMAIN.len() + 20 + 32 + 4 + seal_id.len() + 8 + 32 + 4);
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
    out.extend_from_slice(&pool_epoch.to_le_bytes());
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
    /// The pinned pool epoch.
    const POOL_EPOCH: u32 = 9;

    /// The opaque 32-byte seal id of the cross-repo pin, recorded here as a captured value so
    /// this crate needs no seal-id derivation of its own: the id is the BDP's to produce, and
    /// the FS only carries it. (It is the BDP's retired `v1` id of `(ctx, 5)`; any 32 bytes
    /// would do, and keeping it keeps the pin's other fields comparable across versions.)
    const SEAL_ID_HEX: &str = "10c3e8b104695f5a9ec6401c657e31d8f7bccd06bdd6e0878a1f5f34fe05369b";

    /// The BDP's current id for the same batch: `SHA-256("bdp-seal-id-v3" ‖ ctx ‖ u64le(5) ‖
    /// u32le(9) ‖ u64le(42) ‖ f_fold)`. A second vector over it, so a consumer can check its
    /// derivation and the handle in one pass.
    const SEAL_ID_V3_HEX: &str = "50423b68be5d0a5118c7b88239858b0f99cadf2491af8791270e9e3049a96ac5";

    fn seal_id() -> [u8; 32] {
        hex::decode(SEAL_ID_HEX)
            .expect("hex")
            .try_into()
            .expect("32 bytes")
    }

    fn pinned() -> Vec<u8> {
        handle_message(&ATTESTER, &CTX, &seal_id(), COUNT, &F_FOLD, POOL_EPOCH)
    }

    /// Byte-for-byte pin of the layout, field by field, at the SAME offsets the BDP's
    /// `handle_message` test asserts (`bdp-sync-prover`, `seal.rs`). If this test and that
    /// one disagree, the two repos disagree and every seal certificate is refused.
    #[test]
    fn handle_message_layout_is_pinned() {
        let msg = pinned();
        assert_eq!(msg.len(), 16 + 20 + 32 + 4 + 32 + 8 + 32 + 4);
        assert_eq!(&msg[..16], b"bdp-fs-handle-v4");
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
        assert_eq!(
            &msg[144..],
            &POOL_EPOCH.to_le_bytes(),
            "u32le pool_epoch, last"
        );
    }

    /// The whole message as one hex string for the pinned inputs. This is the blunt
    /// cross-repo pin: a field reordering that kept every individual assertion above passing
    /// would still fail here. Every consumer pins the identical bytes for the identical tuple.
    #[test]
    fn handle_message_equals_the_cross_repo_vector() {
        assert_eq!(
            hex::encode(pinned()),
            "6264702d66732d68616e646c652d7634\
             a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7\
             c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7\
             20000000\
             10c3e8b104695f5a9ec6401c657e31d8f7bccd06bdd6e0878a1f5f34fe05369b\
             2a00000000000000\
             f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0\
             09000000"
                .replace(['\n', ' '], "")
        );
    }

    /// The same tuple under the BDP's `v3` seal id — the id a real seal of that batch carries.
    #[test]
    fn handle_message_over_the_v3_seal_id_equals_the_cross_repo_vector() {
        let id: [u8; 32] = hex::decode(SEAL_ID_V3_HEX)
            .expect("hex")
            .try_into()
            .expect("32 bytes");
        assert_eq!(
            hex::encode(handle_message(
                &ATTESTER, &CTX, &id, COUNT, &F_FOLD, POOL_EPOCH
            )),
            "6264702d66732d68616e646c652d7634\
             a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7\
             c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7\
             20000000\
             50423b68be5d0a5118c7b88239858b0f99cadf2491af8791270e9e3049a96ac5\
             2a00000000000000\
             f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0\
             09000000"
                .replace(['\n', ' '], "")
        );
    }

    /// Every field is load-bearing: changing any one of the six changes the message, so a
    /// handle cannot be replayed under another pool, cursor, attester, attempt or contents.
    #[test]
    fn every_field_is_bound() {
        let base = pinned();
        let id = seal_id();
        assert_ne!(
            base,
            handle_message(&[0xB0; 20], &CTX, &id, COUNT, &F_FOLD, POOL_EPOCH),
            "attester"
        );
        assert_ne!(
            base,
            handle_message(&ATTESTER, &[0xC8; 32], &id, COUNT, &F_FOLD, POOL_EPOCH),
            "ctx"
        );
        assert_ne!(
            base,
            handle_message(&ATTESTER, &CTX, &[0u8; 32], COUNT, &F_FOLD, POOL_EPOCH),
            "seal_id"
        );
        assert_ne!(
            base,
            handle_message(&ATTESTER, &CTX, &id, COUNT + 1, &F_FOLD, POOL_EPOCH),
            "count"
        );
        assert_ne!(
            base,
            handle_message(&ATTESTER, &CTX, &id, COUNT, &[0xF1; 32], POOL_EPOCH),
            "f_fold"
        );
        assert_ne!(
            base,
            handle_message(&ATTESTER, &CTX, &id, COUNT, &F_FOLD, POOL_EPOCH + 1),
            "pool_epoch"
        );
    }

    /// The length prefix is what makes a variable-length `seal_id` unambiguous: without it a
    /// shorter id would let the count bytes slide into the id's place.
    #[test]
    fn seal_id_is_length_prefixed() {
        let short = handle_message(&ATTESTER, &CTX, &[0xAA; 4], COUNT, &F_FOLD, POOL_EPOCH);
        assert_eq!(&short[68..72], &4u32.to_le_bytes());
        assert_eq!(&short[72..76], &[0xAA; 4]);
        assert_eq!(short.len(), 16 + 20 + 32 + 4 + 4 + 8 + 32 + 4);
    }
}
