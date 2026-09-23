//! The **attester identity** — who an SRA infrastructure is, on the wire.
//!
//! An attester is *one per SRA infrastructure*: the organisation's **secp256k1 wallet key**,
//! named by its **Ethereum address**
//!
//! ```text
//! address = keccak256(uncompressed public key WITHOUT the 0x04 prefix, 64 bytes)[12..32]
//! ```
//!
//! which is exactly what L2's `AttesterRegistry` lists. The same key signs the BDP's seal
//! requests, so the FS never holds a public key for anyone: it **recovers** the signer from
//! the signature and asks whether that address is a trusted attester. A registry is a set of
//! addresses, and nothing more. (The Ed25519 consensus key L2 also lists per attester is that
//! attester's L2 *node* identity — it is not used here and never authenticates a request.)
//!
//! The signature is a 65-byte recoverable ECDSA over the **legacy Keccak-256** of the message:
//!
//! ```text
//! attester_sig = r(32) ‖ s(32) ‖ v(1),  v ∈ {27, 28}   (0/1 also accepted)
//! prehash      = keccak256(canonical bytes)             — NO EIP-191 prefix
//! low-s only:  s > n/2 is refused (signature malleability)
//! ```
//!
//! There is deliberately **no EIP-191 (`\x19Ethereum Signed Message:\n`) prefix**: these are
//! machine-to-machine protocol bytes with their own domain tag
//! ([`crate::seal::seal_request_message`]), not a message a wallet UI ever shows a human.
//!
//! Stateless and suite-independent, so it lives in `fp-core` as module fns beside the other
//! pure byte/curve helpers (`fp_core::seal`, `fp_canonical::canonical`) rather than as a
//! `Suite` formula: no key material, no state, nothing to parameterise.

use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use sha3::{Digest, Keccak256};

/// Length of a recoverable ECDSA attester signature: `r(32) ‖ s(32) ‖ v(1)`.
pub const ATTESTER_SIG_LEN: usize = 65;

/// Length of an attester address (an Ethereum address).
pub const ATTESTER_ADDRESS_LEN: usize = 20;

/// Why an `attester_sig` yielded no address. Every variant is an authentication failure of
/// the request, never a server fault — the caller maps the whole enum to one refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AttesterSigError {
    /// `v` is not a recovery id: accepted values are `27`/`28` (Ethereum's convention) and
    /// the raw `0`/`1`.
    #[error("recovery byte v={0} is not 27, 28, 0 or 1")]
    BadRecoveryByte(u8),
    /// `r`/`s` are not both in `1..n` — a zero or out-of-range scalar, i.e. not a signature.
    #[error("malformed signature scalars (r or s zero or out of range)")]
    MalformedScalars,
    /// `s > n/2`. A high-`s` signature is the same signature with the other malleable half,
    /// so accepting it would make one authorisation carry two distinct byte strings.
    #[error("high-s signature (only the low-s half is accepted)")]
    HighS,
    /// The `(prehash, r, s, v)` tuple recovers no curve point — no signer exists for it.
    #[error("no signer could be recovered from the signature")]
    Unrecoverable,
}

/// The Ethereum address of a secp256k1 public key: `keccak256(uncompressed pubkey without the
/// `0x04` prefix)[12..32]`.
fn address_of(key: &VerifyingKey) -> [u8; ATTESTER_ADDRESS_LEN] {
    let point = key.to_sec1_point(false);
    // SEC1 uncompressed is `0x04 ‖ X(32) ‖ Y(32)`; the address hashes the 64 coordinate bytes.
    let digest = Keccak256::digest(&point.as_bytes()[1..]);
    let mut address = [0u8; ATTESTER_ADDRESS_LEN];
    address.copy_from_slice(&digest[12..32]);
    address
}

/// Recover the attester address that signed `message`.
///
/// The whole check the FS performs on an `attester_sig`, minus the registry lookup: hash the
/// canonical bytes with Keccak-256 (no EIP-191 prefix), refuse a high-`s` or malformed
/// signature, and recover the signer's Ethereum address. The caller then requires that address
/// to be a **trusted attester** and to equal the address the request declared — a recovery
/// alone proves only that *somebody* signed these bytes.
///
/// `v` is accepted as `27`/`28` or as the raw `0`/`1`; anything else is refused rather than
/// masked, since a producer emitting `v ∈ {2, 3}` (the x-reduced ids) is out of contract.
pub fn recover_attester(
    message: &[u8],
    sig: &[u8; ATTESTER_SIG_LEN],
) -> Result<[u8; ATTESTER_ADDRESS_LEN], AttesterSigError> {
    let recovery = match sig[64] {
        v @ (27 | 28) => v - 27,
        v @ (0 | 1) => v,
        v => return Err(AttesterSigError::BadRecoveryByte(v)),
    };
    let recovery_id =
        RecoveryId::try_from(recovery).map_err(|_| AttesterSigError::BadRecoveryByte(sig[64]))?;
    let signature =
        Signature::from_slice(&sig[..64]).map_err(|_| AttesterSigError::MalformedScalars)?;
    // Low-s, checked before recovery: `normalize_s` returns the canonical half, so a signature
    // that is not already its own normalisation carried the high half. (Recovery itself does
    // not care, which is exactly why the check has to be explicit here.)
    if signature.normalize_s() != signature {
        return Err(AttesterSigError::HighS);
    }
    let prehash = Keccak256::digest(message);
    let key = VerifyingKey::recover_from_prehash(&prehash, &signature, recovery_id)
        .map_err(|_| AttesterSigError::Unrecoverable)?;
    Ok(address_of(&key))
}

/// The producer's side of the same rule: sign `message` as the attester holding `secret_key`,
/// returning `r ‖ s ‖ v` with `v ∈ {27, 28}` and a low-`s` scalar.
///
/// The FS never signs as an attester — that is the BDP's key and the BDP's act. This exists so
/// tests and operator tooling can produce a signature the front door accepts **without
/// re-deriving the rule**, which is how the two halves of a wire contract drift apart.
///
/// # Panics
///
/// If `secret_key` is not a valid secp256k1 scalar (zero, or ≥ the group order).
pub fn sign_as_attester(secret_key: &[u8; 32], message: &[u8]) -> [u8; ATTESTER_SIG_LEN] {
    let signing =
        k256::ecdsa::SigningKey::from_bytes(secret_key.into()).expect("a valid secp256k1 scalar");
    let prehash = Keccak256::digest(message);
    // RFC 6979 deterministic nonce; k256 normalises `s` to the low half for secp256k1.
    let (signature, recovery_id) = signing.sign_prehash_recoverable(&prehash);
    let mut out = [0u8; ATTESTER_SIG_LEN];
    out[..64].copy_from_slice(&signature.to_bytes());
    out[64] = 27 + recovery_id.to_byte();
    out
}

/// The Ethereum address of the attester holding `secret_key` — the value its registry entry
/// carries. Tooling/test companion to [`sign_as_attester`]; the FS itself only ever recovers.
///
/// # Panics
///
/// If `secret_key` is not a valid secp256k1 scalar (zero, or ≥ the group order).
pub fn attester_address(secret_key: &[u8; 32]) -> [u8; ATTESTER_ADDRESS_LEN] {
    let signing =
        k256::ecdsa::SigningKey::from_bytes(secret_key.into()).expect("a valid secp256k1 scalar");
    address_of(signing.verifying_key())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The canonical smallest secret key, `0x00…01`, and the address every Ethereum tool
    /// derives for it — the pin that the address rule here is Ethereum's and not a variant of
    /// it (a SHA3-256 instead of Keccak-256, or hashing the `0x04` prefix, moves this value).
    const SK_ONE: [u8; 32] = {
        let mut k = [0u8; 32];
        k[31] = 1;
        k
    };
    const ADDRESS_ONE: &str = "7e5f4552091a69125d5dfcb7b8c2659029395bdf";

    /// A second key, so "a different signer recovers a different address" is a real comparison.
    const SK_TWO: [u8; 32] = {
        let mut k = [0u8; 32];
        k[31] = 2;
        k
    };
    const ADDRESS_TWO: &str = "2b5ad5c4795c026514f8317c7a215e218dccd6cf";

    #[test]
    fn the_address_of_secret_key_one_is_the_known_ethereum_address() {
        assert_eq!(hex::encode(attester_address(&SK_ONE)), ADDRESS_ONE);
        assert_eq!(hex::encode(attester_address(&SK_TWO)), ADDRESS_TWO);
    }

    #[test]
    fn a_signature_recovers_its_signer() {
        let msg = b"pso-fp-seal-request-v1 :: whatever bytes";
        let sig = sign_as_attester(&SK_ONE, msg);
        assert_eq!(sig.len(), 65);
        assert!(matches!(sig[64], 27 | 28), "v is Ethereum's 27/28");
        assert_eq!(
            hex::encode(recover_attester(msg, &sig).expect("recovers")),
            ADDRESS_ONE
        );
    }

    #[test]
    fn another_key_recovers_another_address() {
        let msg = b"the same message, a different signer";
        let one = recover_attester(msg, &sign_as_attester(&SK_ONE, msg)).expect("recovers");
        let two = recover_attester(msg, &sign_as_attester(&SK_TWO, msg)).expect("recovers");
        assert_eq!(hex::encode(one), ADDRESS_ONE);
        assert_eq!(hex::encode(two), ADDRESS_TWO);
        assert_ne!(one, two);
    }

    /// A signature over other bytes recovers *something* — some address — but not the signer's.
    /// This is why recovery alone authenticates nothing and the caller must compare.
    #[test]
    fn a_signature_over_other_bytes_does_not_recover_the_signer() {
        let sig = sign_as_attester(&SK_ONE, b"message A");
        match recover_attester(b"message B", &sig) {
            Ok(other) => assert_ne!(
                hex::encode(other),
                ADDRESS_ONE,
                "must not recover the real signer"
            ),
            Err(AttesterSigError::Unrecoverable) => {}
            Err(e) => panic!("unexpected error {e}"),
        }
    }

    /// The raw `0`/`1` recovery byte is accepted too (some producers emit it), and it means
    /// the same thing as `27`/`28`.
    #[test]
    fn the_raw_recovery_byte_is_accepted() {
        let msg = b"raw v";
        let mut sig = sign_as_attester(&SK_ONE, msg);
        sig[64] -= 27;
        assert_eq!(
            hex::encode(recover_attester(msg, &sig).expect("recovers")),
            ADDRESS_ONE
        );
    }

    /// Any other `v` is named, not guessed at: `2`/`3` (the x-reduced ids) and `29` are out of
    /// contract, and silently masking them would accept signatures no producer meant to make.
    #[test]
    fn a_bad_recovery_byte_is_refused() {
        let msg = b"bad v";
        let sig = sign_as_attester(&SK_ONE, msg);
        for v in [2u8, 3, 26, 29, 255] {
            let mut bad = sig;
            bad[64] = v;
            assert_eq!(
                recover_attester(msg, &bad),
                Err(AttesterSigError::BadRecoveryByte(v)),
                "v={v}"
            );
        }
    }

    /// The malleable twin — `s' = n - s` with `v` flipped — recovers the SAME signer and is
    /// refused anyway: one authorisation must have one byte string.
    #[test]
    fn a_high_s_signature_is_refused() {
        use k256::elliptic_curve::PrimeField;

        let msg = b"malleable";
        let sig = sign_as_attester(&SK_ONE, msg);
        // The other malleable half: `s' = n - s`, with `v` flipped so it recovers the same key.
        let parsed = Signature::from_slice(&sig[..64]).expect("the produced signature parses");
        let mut flipped = sig;
        flipped[32..64].copy_from_slice(&(-*parsed.s()).to_repr());
        flipped[64] = if sig[64] == 27 { 28 } else { 27 };
        // Sanity: the twin really is the other half of the same signature.
        assert_ne!(&flipped[32..64], &sig[32..64]);
        assert_eq!(
            recover_attester(msg, &flipped),
            Err(AttesterSigError::HighS)
        );
        // ...while the low-s original still recovers, so the refusal is about `s`, not the flip.
        assert_eq!(
            hex::encode(recover_attester(msg, &sig).expect("recovers")),
            ADDRESS_ONE
        );
    }

    /// An all-zero (or otherwise out-of-range) scalar pair is not a signature.
    #[test]
    fn malformed_scalars_are_refused() {
        let mut sig = [0u8; ATTESTER_SIG_LEN];
        sig[64] = 27;
        assert_eq!(
            recover_attester(b"x", &sig),
            Err(AttesterSigError::MalformedScalars)
        );
    }
}
