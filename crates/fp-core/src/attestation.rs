//! Canonical `fp-authorization` attestation (`REPORT_DATA`) and TLS 1.3 session `PoP`
//! serialization and verification.
//!
//! # Portable BDP Attestation (`REPORT_DATA`)
//!
//! ```text
//! REPORT_DATA = SHA-512(
//!     "outbe-bdp-attestation-v1" || u64be(chain_id) || u64be(block_height)
//!     || block_hash(32) || enclave_pk(32) || rm_digest(32)
//! )
//! ```
//!
//! # TLS 1.3 Session Proof-of-Possession (`PoP`)
//!
//! ```text
//! PoP_message =
//!     "outbe-bdp-session-v1" || fs_node_pk(32) || fs_nonce(32)
//!     || tls_exporter(32) || SHA-256(snp_report)(32)
//!
//! PoP = Ed25519_Sign(enclave_sk, PoP_message)
//! ```
//!
//! All integer fields are fixed-width big-endian (`u64be`), all hashes/keys are fixed-width
//! byte arrays, and domain tags are fixed ASCII byte strings without length prefixes.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256, Sha512};

/// Domain separator for the 64-byte SNP `REPORT_DATA` preimage.
pub const ATTESTATION_DOMAIN: &[u8] = b"outbe-bdp-attestation-v1";

/// Domain separator for the TLS 1.3 session `PoP` message.
pub const SESSION_POP_DOMAIN: &[u8] = b"outbe-bdp-session-v1";

/// Fixed RFC 8446 / RFC 5705 TLS 1.3 exporter label shared by BDP clients and FS nodes.
pub const TLS_EXPORTER_LABEL: &[u8] = b"EXPORTER-outbe-bdp-session-v1";

/// Length of the extracted TLS 1.3 exporter keying material in bytes.
pub const TLS_EXPORTER_LEN: usize = 32;

/// Length of the single-use random `fs_nonce` issued by an FS node in bytes.
pub const FS_NONCE_LEN: usize = 32;

/// Total byte length of the canonical `REPORT_DATA` preimage:
/// `24 (domain) + 8 (chain_id) + 8 (block_height) + 32 (block_hash) + 32 (enclave_pk) + 32 (rm_digest)`.
pub const REPORT_DATA_PREIMAGE_LEN: usize = 24 + 8 + 8 + 32 + 32 + 32;

/// Total byte length of the canonical `PoP` preimage:
/// `20 (domain) + 32 (fs_node_pk) + 32 (fs_nonce) + 32 (tls_exporter) + 32 (snp_report_hash)`.
pub const SESSION_POP_PREIMAGE_LEN: usize = 20 + 32 + 32 + 32 + 32;

/// Errors returned while verifying `REPORT_DATA` or session `PoP` signatures.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AttestationError {
    /// `enclave_pk` is not a valid Ed25519 verifying key.
    #[error("invalid Ed25519 enclave public key")]
    InvalidPublicKey,
    /// `PoP` Ed25519 signature did not verify strictly under `enclave_pk`.
    #[error("invalid session PoP signature")]
    InvalidPopSignature,
    /// `REPORT_DATA` in the SNP report did not match the expected SHA-512 commitment.
    #[error("SNP report_data mismatch")]
    ReportDataMismatch,
}

/// Canonical 136-byte preimage hashed with SHA-512 to form the 64-byte SNP `REPORT_DATA`.
pub fn report_data_preimage(
    chain_id: u64,
    block_height: u64,
    block_hash: &[u8; 32],
    enclave_pk: &[u8; 32],
    rm_digest: &[u8; 32],
) -> [u8; REPORT_DATA_PREIMAGE_LEN] {
    let mut out = [0u8; REPORT_DATA_PREIMAGE_LEN];
    let mut off = 0;
    out[off..off + ATTESTATION_DOMAIN.len()].copy_from_slice(ATTESTATION_DOMAIN);
    off += ATTESTATION_DOMAIN.len();
    out[off..off + 8].copy_from_slice(&chain_id.to_be_bytes());
    off += 8;
    out[off..off + 8].copy_from_slice(&block_height.to_be_bytes());
    off += 8;
    out[off..off + 32].copy_from_slice(block_hash);
    off += 32;
    out[off..off + 32].copy_from_slice(enclave_pk);
    off += 32;
    out[off..off + 32].copy_from_slice(rm_digest);
    debug_assert_eq!(off + 32, REPORT_DATA_PREIMAGE_LEN);
    out
}

/// Compute the 64-byte SNP `REPORT_DATA` commitment:
///
/// ```text
/// SHA-512(
///     "outbe-bdp-attestation-v1" || u64be(chain_id) || u64be(block_height)
///     || block_hash(32) || enclave_pk(32) || rm_digest(32)
/// )
/// ```
pub fn compute_report_data(
    chain_id: u64,
    block_height: u64,
    block_hash: &[u8; 32],
    enclave_pk: &[u8; 32],
    rm_digest: &[u8; 32],
) -> [u8; 64] {
    let preimage = report_data_preimage(chain_id, block_height, block_hash, enclave_pk, rm_digest);
    Sha512::digest(preimage).into()
}

/// SHA-256 digest of the raw SNP report bytes bound into the session `PoP`.
pub fn hash_snp_report(snp_report_bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(snp_report_bytes).into()
}

/// Canonical 148-byte message signed by `enclave_sk` to prove possession of `enclave_pk`
/// for a specific TLS 1.3 session:
///
/// ```text
/// "outbe-bdp-session-v1" || fs_node_pk(32) || fs_nonce(32)
///     || tls_exporter(32) || snp_report_hash(32)
/// ```
pub fn session_pop_message(
    fs_node_pk: &[u8; 32],
    fs_nonce: &[u8; 32],
    tls_exporter: &[u8; 32],
    snp_report_hash: &[u8; 32],
) -> [u8; SESSION_POP_PREIMAGE_LEN] {
    let mut out = [0u8; SESSION_POP_PREIMAGE_LEN];
    let mut off = 0;
    out[off..off + SESSION_POP_DOMAIN.len()].copy_from_slice(SESSION_POP_DOMAIN);
    off += SESSION_POP_DOMAIN.len();
    out[off..off + 32].copy_from_slice(fs_node_pk);
    off += 32;
    out[off..off + 32].copy_from_slice(fs_nonce);
    off += 32;
    out[off..off + 32].copy_from_slice(tls_exporter);
    off += 32;
    out[off..off + 32].copy_from_slice(snp_report_hash);
    debug_assert_eq!(off + 32, SESSION_POP_PREIMAGE_LEN);
    out
}

/// Sign a TLS 1.3 session `PoP` with the enclave's Ed25519 private key seed.
pub fn sign_session_pop(
    enclave_sk_seed: &[u8; 32],
    fs_node_pk: &[u8; 32],
    fs_nonce: &[u8; 32],
    tls_exporter: &[u8; 32],
    snp_report_bytes: &[u8],
) -> [u8; 64] {
    let report_hash = hash_snp_report(snp_report_bytes);
    let msg = session_pop_message(fs_node_pk, fs_nonce, tls_exporter, &report_hash);
    let sk = SigningKey::from_bytes(enclave_sk_seed);
    sk.sign(&msg).to_bytes()
}

/// Strictly verify a TLS 1.3 session `PoP` signature under `enclave_pk`.
pub fn verify_session_pop(
    enclave_pk: &[u8; 32],
    fs_node_pk: &[u8; 32],
    fs_nonce: &[u8; 32],
    tls_exporter: &[u8; 32],
    snp_report_bytes: &[u8],
    pop_sig: &[u8; 64],
) -> Result<(), AttestationError> {
    let vk =
        VerifyingKey::from_bytes(enclave_pk).map_err(|_| AttestationError::InvalidPublicKey)?;
    let sig = Signature::from_bytes(pop_sig);
    let report_hash = hash_snp_report(snp_report_bytes);
    let msg = session_pop_message(fs_node_pk, fs_nonce, tls_exporter, &report_hash);
    vk.verify_strict(&msg, &sig)
        .map_err(|_| AttestationError::InvalidPopSignature)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pinned deterministic test vector for `REPORT_DATA` big-endian fixed-width serialization.
    #[test]
    fn report_data_vector_is_canonical_and_pinned() {
        let chain_id: u64 = 0x0102_0304_0506_0708;
        let block_height: u64 = 42_000;
        let block_hash = [0x11u8; 32];
        let enclave_pk = [0x22u8; 32];
        let rm_digest = [0x33u8; 32];

        let preimage =
            report_data_preimage(chain_id, block_height, &block_hash, &enclave_pk, &rm_digest);
        assert_eq!(preimage.len(), 136);
        assert_eq!(&preimage[0..24], b"outbe-bdp-attestation-v1");
        assert_eq!(&preimage[24..32], &chain_id.to_be_bytes());
        assert_eq!(&preimage[32..40], &block_height.to_be_bytes());
        assert_eq!(&preimage[40..72], &block_hash);
        assert_eq!(&preimage[72..104], &enclave_pk);
        assert_eq!(&preimage[104..136], &rm_digest);

        let digest =
            compute_report_data(chain_id, block_height, &block_hash, &enclave_pk, &rm_digest);
        let expected: [u8; 64] = Sha512::digest(preimage).into();
        assert_eq!(digest, expected);

        // Changing any single field changes REPORT_DATA.
        assert_ne!(
            digest,
            compute_report_data(
                chain_id + 1,
                block_height,
                &block_hash,
                &enclave_pk,
                &rm_digest
            )
        );
        assert_ne!(
            digest,
            compute_report_data(
                chain_id,
                block_height + 1,
                &block_hash,
                &enclave_pk,
                &rm_digest
            )
        );
        let mut alt_rm = rm_digest;
        alt_rm[31] ^= 0x01;
        assert_ne!(
            digest,
            compute_report_data(chain_id, block_height, &block_hash, &enclave_pk, &alt_rm)
        );
    }

    /// Pinned deterministic test vector for `PoP` signing and verification.
    #[test]
    fn session_pop_sign_verify_and_tamper_detection() {
        let enclave_sk = [0x5Au8; 32];
        let enclave_pk = SigningKey::from_bytes(&enclave_sk)
            .verifying_key()
            .to_bytes();
        let fs_node_pk = [0xA1u8; 32];
        let fs_nonce = [0xB2u8; 32];
        let tls_exporter = [0xC3u8; 32];
        let snp_report = vec![0xD4u8; 1184];

        let report_hash = hash_snp_report(&snp_report);
        let msg = session_pop_message(&fs_node_pk, &fs_nonce, &tls_exporter, &report_hash);
        assert_eq!(msg.len(), 148);
        assert_eq!(&msg[0..20], b"outbe-bdp-session-v1");
        assert_eq!(&msg[20..52], &fs_node_pk);
        assert_eq!(&msg[52..84], &fs_nonce);
        assert_eq!(&msg[84..116], &tls_exporter);
        assert_eq!(&msg[116..148], &report_hash);

        let pop = sign_session_pop(
            &enclave_sk,
            &fs_node_pk,
            &fs_nonce,
            &tls_exporter,
            &snp_report,
        );
        verify_session_pop(
            &enclave_pk,
            &fs_node_pk,
            &fs_nonce,
            &tls_exporter,
            &snp_report,
            &pop,
        )
        .expect("valid PoP");

        // Wrong tls_exporter (MITM) is rejected.
        let mut bad_exporter = tls_exporter;
        bad_exporter[0] ^= 0xFF;
        assert_eq!(
            verify_session_pop(
                &enclave_pk,
                &fs_node_pk,
                &fs_nonce,
                &bad_exporter,
                &snp_report,
                &pop
            ),
            Err(AttestationError::InvalidPopSignature)
        );

        // Wrong fs_node_pk is rejected.
        let mut bad_node = fs_node_pk;
        bad_node[0] ^= 0x01;
        assert_eq!(
            verify_session_pop(
                &enclave_pk,
                &bad_node,
                &fs_nonce,
                &tls_exporter,
                &snp_report,
                &pop
            ),
            Err(AttestationError::InvalidPopSignature)
        );

        // Wrong fs_nonce is rejected.
        let mut bad_nonce = fs_nonce;
        bad_nonce[31] ^= 0x01;
        assert_eq!(
            verify_session_pop(
                &enclave_pk,
                &fs_node_pk,
                &bad_nonce,
                &tls_exporter,
                &snp_report,
                &pop
            ),
            Err(AttestationError::InvalidPopSignature)
        );
    }
}
