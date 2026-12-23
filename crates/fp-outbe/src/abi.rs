//! The three `BdpEnclaveRegistry` views this crate calls, as Solidity ABI bytes — by hand.
//!
//! Deliberately not an ABI library: three calls, each with at most one `bytes32` argument,
//! and two of the three answers are a single word. The one structured answer,
//! `getDeployment(bytes32) returns (Deployment memory)`, is read for two fields of its static
//! head and nothing else. A codec stack would be a large dependency surface carrying exactly
//! that.
//!
//! The interface, from the contract (`IBdpEnclaveRegistry`):
//!
//! ```text
//! function getDeployment(bytes32 enclavePk) external view returns (Deployment memory);  0x8fc7bdc6
//! function isActive(bytes32 enclavePk) external view returns (bool);                    0x5c36901c
//! function enclaveCount() external view returns (uint256);                              0x332bff42
//!
//! struct Deployment {
//!     address attester;          // head word 0   ← read
//!     bytes32 rmDigest;          //           1
//!     bytes32 providerId;        //           2
//!     bytes32 baseUrlHash;       //           3
//!     uint64 registeredAt;       //           4
//!     uint64 retiringUntil;      //           5
//!     DeploymentStatus status;   //           6   ← read  (0 None, 1 Active, 2 Retiring)
//!     uint64 tcb;                //           7
//!     uint8 product;             //           8
//!     bytes32[] measurements;    //           9   (offset into the tail)
//!     bytes32[] chipIds;         //          10   (offset into the tail)
//! }
//! ```
//!
//! The struct holds dynamic arrays, so it is returned as a dynamic tuple: word 0 of the
//! return data is the offset of the tuple, and the head words above follow from there.

use crate::OutbeError;

/// `getDeployment(bytes32)`.
pub(crate) const GET_DEPLOYMENT: [u8; 4] = [0x8f, 0xc7, 0xbd, 0xc6];
/// `isActive(bytes32)`.
pub(crate) const IS_ACTIVE: [u8; 4] = [0x5c, 0x36, 0x90, 0x1c];
/// `enclaveCount()`.
pub(crate) const ENCLAVE_COUNT: [u8; 4] = [0x33, 0x2b, 0xff, 0x42];

/// The number of static head words in `Deployment`.
const DEPLOYMENT_HEAD_WORDS: usize = 11;

/// `DeploymentStatus.None`: no record under the key.
pub(crate) const STATUS_NONE: u8 = 0;

/// The two `Deployment` fields this crate reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DeploymentHead {
    /// The attester the deployment is registered to (zero when there is no record).
    pub(crate) attester: [u8; 20],
    /// The raw `DeploymentStatus` (`0` None, `1` Active, `2` Retiring).
    pub(crate) status: u8,
}

/// Calldata for a view taking one `bytes32`.
pub(crate) fn call_bytes32(selector: [u8; 4], argument: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(36);
    out.extend_from_slice(&selector);
    out.extend_from_slice(argument);
    out
}

/// Calldata for a view taking no argument.
pub(crate) fn call_no_args(selector: [u8; 4]) -> Vec<u8> {
    selector.to_vec()
}

/// The 32-byte word at `index` of `data`.
fn word<'a>(
    data: &'a [u8],
    index: usize,
    method: &'static str,
) -> Result<&'a [u8; 32], OutbeError> {
    data.get(index * 32..index * 32 + 32)
        .map(|w| w.try_into().expect("a 32-byte slice"))
        .ok_or_else(|| OutbeError::Decode {
            method,
            reason: format!(
                "return data is {} bytes, too short for word {index} — is the configured \
                 address the BdpEnclaveRegistry contract?",
                data.len()
            ),
        })
}

/// A word holding an integer that must fit in `u64` (an offset, a count, an enum, a bool).
fn small_uint(w: &[u8; 32], method: &'static str, what: &str) -> Result<u64, OutbeError> {
    if w[..24].iter().any(|b| *b != 0) {
        return Err(OutbeError::Decode {
            method,
            reason: format!("{what} does not fit 64 bits"),
        });
    }
    Ok(u64::from_be_bytes(w[24..].try_into().expect("8 bytes")))
}

/// Decode `getDeployment`'s return data to the attester and the status.
///
/// Every word read is range-checked as its Solidity type, so return data from a different
/// contract — or none — is refused rather than read as some attester.
pub(crate) fn decode_deployment(data: &[u8]) -> Result<DeploymentHead, OutbeError> {
    const METHOD: &str = "BdpEnclaveRegistry.getDeployment";
    let offset = small_uint(word(data, 0, METHOD)?, METHOD, "the tuple offset")?;
    if offset % 32 != 0 {
        return Err(OutbeError::Decode {
            method: METHOD,
            reason: format!("the tuple offset {offset} is not word-aligned"),
        });
    }
    let base = usize::try_from(offset / 32).map_err(|_| OutbeError::Decode {
        method: METHOD,
        reason: "the tuple offset is out of range".into(),
    })?;
    // The whole static head must be present, not just the two words read.
    word(data, base + DEPLOYMENT_HEAD_WORDS - 1, METHOD)?;

    let attester_word = word(data, base, METHOD)?;
    if attester_word[..12].iter().any(|b| *b != 0) {
        return Err(OutbeError::Decode {
            method: METHOD,
            reason: "the attester word is not an address".into(),
        });
    }
    let mut attester = [0u8; 20];
    attester.copy_from_slice(&attester_word[12..]);

    let status = small_uint(word(data, base + 6, METHOD)?, METHOD, "the status")?;
    let status = u8::try_from(status)
        .ok()
        .filter(|s| *s <= 2)
        .ok_or_else(|| OutbeError::Decode {
            method: METHOD,
            reason: format!("status {status} is not a DeploymentStatus"),
        })?;
    Ok(DeploymentHead { attester, status })
}

/// Decode a `bool` return.
pub(crate) fn decode_bool(data: &[u8], method: &'static str) -> Result<bool, OutbeError> {
    match small_uint(word(data, 0, method)?, method, "the bool")? {
        0 => Ok(false),
        1 => Ok(true),
        other => Err(OutbeError::Decode {
            method,
            reason: format!("{other} is not a bool"),
        }),
    }
}

/// Decode a `uint256` return that must fit in `u64`.
pub(crate) fn decode_u64(data: &[u8], method: &'static str) -> Result<u64, OutbeError> {
    small_uint(word(data, 0, method)?, method, "the integer")
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha3::{Digest, Keccak256};

    /// The selectors are the first four bytes of the Keccak-256 of the signatures, computed
    /// here rather than trusted — a wrong selector would revert every call.
    #[test]
    fn the_selectors_are_the_signatures_keccak() {
        for (signature, selector) in [
            ("getDeployment(bytes32)", GET_DEPLOYMENT),
            ("isActive(bytes32)", IS_ACTIVE),
            ("enclaveCount()", ENCLAVE_COUNT),
        ] {
            assert_eq!(
                &Keccak256::digest(signature.as_bytes())[..4],
                &selector,
                "{signature}"
            );
        }
    }

    /// A `Deployment` encoded by a reference ABI encoder (Foundry's `cast abi-encode`), with
    /// non-empty arrays so the tail is real: attester `A7×20`, status `2` (Retiring).
    const ENCODED_DEPLOYMENT: &str = "\
        0000000000000000000000000000000000000000000000000000000000000020\
        000000000000000000000000a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7\
        1111111111111111111111111111111111111111111111111111111111111111\
        2222222222222222222222222222222222222222222222222222222222222222\
        3333333333333333333333333333333333333333333333333333333333333333\
        0000000000000000000000000000000000000000000000000000000000000064\
        0000000000000000000000000000000000000000000000000000000000000000\
        0000000000000000000000000000000000000000000000000000000000000002\
        0000000000000000000000000000000000000000000000000000000000000007\
        0000000000000000000000000000000000000000000000000000000000000002\
        0000000000000000000000000000000000000000000000000000000000000160\
        00000000000000000000000000000000000000000000000000000000000001a0\
        0000000000000000000000000000000000000000000000000000000000000001\
        4444444444444444444444444444444444444444444444444444444444444444\
        0000000000000000000000000000000000000000000000000000000000000002\
        5555555555555555555555555555555555555555555555555555555555555555\
        6666666666666666666666666666666666666666666666666666666666666666";

    #[test]
    fn a_reference_encoded_deployment_decodes() {
        let data = hex::decode(ENCODED_DEPLOYMENT).expect("hex");
        assert_eq!(
            decode_deployment(&data).expect("decodes"),
            DeploymentHead {
                attester: [0xA7; 20],
                status: 2
            }
        );
    }

    /// Return data that is not the contract's — empty (an address with no code answers
    /// `0x`), truncated, or with an attester word that is not an address — is refused.
    #[test]
    fn foreign_return_data_is_refused() {
        let good = hex::decode(ENCODED_DEPLOYMENT).expect("hex");
        assert!(decode_deployment(&[]).is_err(), "no code at the address");
        assert!(
            decode_deployment(&good[..32 * 6]).is_err(),
            "truncated head"
        );
        let mut not_an_address = good.clone();
        not_an_address[32] = 1;
        assert!(decode_deployment(&not_an_address).is_err(), "attester word");
        let mut bad_status = good;
        bad_status[32 * 7 + 31] = 3;
        assert!(decode_deployment(&bad_status).is_err(), "status 3");
    }

    #[test]
    fn single_word_returns_decode() {
        let mut one = [0u8; 32];
        one[31] = 1;
        assert!(decode_bool(&one, "m").expect("bool"));
        assert!(!decode_bool(&[0u8; 32], "m").expect("bool"));
        one[31] = 2;
        assert!(decode_bool(&one, "m").is_err(), "2 is not a bool");
        one[31] = 3;
        assert_eq!(decode_u64(&one, "m").expect("u64"), 3);
        assert!(decode_bool(&[], "m").is_err(), "empty");
    }

    #[test]
    fn calldata_is_selector_then_argument() {
        let data = call_bytes32(IS_ACTIVE, &[0xEE; 32]);
        assert_eq!(&data[..4], &IS_ACTIVE);
        assert_eq!(&data[4..], &[0xEE; 32]);
        assert_eq!(call_no_args(ENCLAVE_COUNT), ENCLAVE_COUNT.to_vec());
    }
}
