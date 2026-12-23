//! Hand-encoded Solidity ABI for the three Outbe Chain Fingerprint Service contracts
//! (aligned with `outbe-chain-reforge` commit `92c8199`):
//!
//! 1. `IEnclaveRegistry` (`0x000000000000000000000000000000000000EE17`):
//!    - `isMeasurementAllowed(uint8,bytes) returns (bool)`
//!    - `isBinaryAllowed(uint8,bytes,bytes32) returns (bool)`
//!    - `getBinaryStatus(uint8,bytes,bytes32) returns (uint8)`
//!    - `measurementCount() returns (uint256)`
//! 2. `IFsCommitteeRegistry` (`0x000000000000000000000000000000000000EE18`):
//!    - `isFsCommitteeMember(bytes32) returns (bool)`
//!    - `fsCommitteeMembers() returns (bytes32[])`
//!    - `fsCommitteeRevision() returns (uint64)`
//! 3. `IFsSnapshot` (`0x000000000000000000000000000000000000EE19`):
//!    - `lastCheckpoint() returns (uint64,bytes32,uint64)`
//!    - `getCheckpointRoot(uint64) returns (bytes32,uint64)`
//!    - `isValidRoot(uint64,bytes32) returns (bool)`

use sha3::{Digest, Keccak256};

use crate::releases::{BinaryStatus, TeePlatform};
use crate::OutbeError;

/// Compute a 4-byte Solidity function selector from its canonical signature.
pub(crate) fn selector(sig: &str) -> [u8; 4] {
    let hash = Keccak256::digest(sig.as_bytes());
    [hash[0], hash[1], hash[2], hash[3]]
}

pub(crate) fn sel_is_measurement_allowed() -> [u8; 4] {
    selector("isMeasurementAllowed(uint8,bytes)")
}

pub(crate) fn sel_is_binary_allowed() -> [u8; 4] {
    selector("isBinaryAllowed(uint8,bytes,bytes32)")
}

pub(crate) fn sel_get_binary_status() -> [u8; 4] {
    selector("getBinaryStatus(uint8,bytes,bytes32)")
}

pub(crate) fn sel_measurement_count() -> [u8; 4] {
    selector("measurementCount()")
}

pub(crate) fn sel_is_fs_committee_member() -> [u8; 4] {
    selector("isFsCommitteeMember(bytes32)")
}

pub(crate) fn sel_fs_committee_members() -> [u8; 4] {
    selector("fsCommitteeMembers()")
}

pub(crate) fn sel_fs_committee_revision() -> [u8; 4] {
    selector("fsCommitteeRevision()")
}

pub(crate) fn sel_last_checkpoint() -> [u8; 4] {
    selector("lastCheckpoint()")
}

pub(crate) fn sel_is_valid_root() -> [u8; 4] {
    selector("isValidRoot(uint64,bytes32)")
}

/// Encode `isMeasurementAllowed(uint8 platform, bytes measurement)`.
pub(crate) fn encode_platform_measurement(
    sel: [u8; 4],
    platform: TeePlatform,
    measurement: &[u8],
) -> Vec<u8> {
    let padded_len = measurement.len().div_ceil(32) * 32;
    let mut out = Vec::with_capacity(4 + 32 * 3 + padded_len);
    out.extend_from_slice(&sel);
    // Word 0: uint8 platform
    let mut w0 = [0u8; 32];
    w0[31] = platform as u8;
    out.extend_from_slice(&w0);
    // Word 1: offset to bytes = 0x40 (64)
    let mut w1 = [0u8; 32];
    w1[31] = 0x40;
    out.extend_from_slice(&w1);
    // Tail: bytes length + right-padded data
    let mut len_w = [0u8; 32];
    len_w[24..].copy_from_slice(&(measurement.len() as u64).to_be_bytes());
    out.extend_from_slice(&len_w);
    out.extend_from_slice(measurement);
    out.resize(out.len() + (padded_len - measurement.len()), 0);
    out
}

/// Encode `isBinaryAllowed(uint8 platform, bytes measurement, bytes32 binaryHash)`
/// or `getBinaryStatus(uint8 platform, bytes measurement, bytes32 binaryHash)`.
pub(crate) fn encode_platform_measurement_binary(
    sel: [u8; 4],
    platform: TeePlatform,
    measurement: &[u8],
    binary_hash: &[u8; 32],
) -> Vec<u8> {
    let padded_len = measurement.len().div_ceil(32) * 32;
    let mut out = Vec::with_capacity(4 + 32 * 4 + padded_len);
    out.extend_from_slice(&sel);
    // Word 0: uint8 platform
    let mut w0 = [0u8; 32];
    w0[31] = platform as u8;
    out.extend_from_slice(&w0);
    // Word 1: offset to bytes = 0x60 (96)
    let mut w1 = [0u8; 32];
    w1[31] = 0x60;
    out.extend_from_slice(&w1);
    // Word 2: bytes32 binaryHash
    out.extend_from_slice(binary_hash);
    // Tail: bytes length + right-padded data
    let mut len_w = [0u8; 32];
    len_w[24..].copy_from_slice(&(measurement.len() as u64).to_be_bytes());
    out.extend_from_slice(&len_w);
    out.extend_from_slice(measurement);
    out.resize(out.len() + (padded_len - measurement.len()), 0);
    out
}

/// Decode `getBinaryStatus(...) returns (BinaryStatus)`.
pub(crate) fn decode_binary_status(data: &[u8]) -> Result<BinaryStatus, OutbeError> {
    const METHOD: &str = "EnclaveRegistry.getBinaryStatus";
    let v = crate::abi::decode_u64(data, METHOD)?;
    let byte = u8::try_from(v).ok().and_then(BinaryStatus::from_u8);
    byte.ok_or_else(|| OutbeError::Decode {
        method: METHOD,
        reason: format!("invalid BinaryStatus enum value {v}"),
    })
}

/// Decode `getActiveMembers() returns (bytes32[])`.
pub(crate) fn decode_bytes32_array(
    data: &[u8],
    method: &'static str,
) -> Result<Vec<[u8; 32]>, OutbeError> {
    if data.len() < 64 {
        return Err(OutbeError::Decode {
            method,
            reason: format!("return data too short ({} bytes) for bytes32[]", data.len()),
        });
    }
    let offset = crate::abi::decode_u64(&data[..32], method)?;
    if !offset.is_multiple_of(32) {
        return Err(OutbeError::Decode {
            method,
            reason: format!("bytes32[] offset {offset} not word-aligned"),
        });
    }
    let start = usize::try_from(offset).map_err(|_| OutbeError::Decode {
        method,
        reason: "offset overflow".into(),
    })?;
    if data.len() < start + 32 {
        return Err(OutbeError::Decode {
            method,
            reason: "missing array length word".into(),
        });
    }
    let count = crate::abi::decode_u64(&data[start..start + 32], method)?;
    let count_usize = usize::try_from(count).map_err(|_| OutbeError::Decode {
        method,
        reason: "array length overflow".into(),
    })?;
    let body_start = start + 32;
    let needed = body_start
        .checked_add(count_usize.saturating_mul(32))
        .ok_or_else(|| OutbeError::Decode {
            method,
            reason: "array byte length overflow".into(),
        })?;
    if data.len() < needed {
        return Err(OutbeError::Decode {
            method,
            reason: format!(
                "return data truncated: need {needed} bytes for {count_usize} elements, got {}",
                data.len()
            ),
        });
    }
    let mut out = Vec::with_capacity(count_usize);
    for i in 0..count_usize {
        let mut item = [0u8; 32];
        item.copy_from_slice(&data[body_start + i * 32..body_start + (i + 1) * 32]);
        out.push(item);
    }
    Ok(out)
}

/// Encode `isValidRoot(uint64 cpSeq, bytes32 windowMtRoot)`.
pub(crate) fn encode_u64_bytes32(sel: [u8; 4], seq: u64, root: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 64);
    out.extend_from_slice(&sel);
    let mut w0 = [0u8; 32];
    w0[24..32].copy_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&w0);
    out.extend_from_slice(root);
    out
}

/// Decode `lastCheckpoint() returns (uint64 cpSeq, bytes32 cpHash, uint64 timestamp)`.
pub(crate) fn decode_last_checkpoint(data: &[u8]) -> Result<(u64, [u8; 32], u64), OutbeError> {
    const METHOD: &str = "FsSnapshot.lastCheckpoint";
    if data.len() < 96 {
        return Err(OutbeError::Decode {
            method: METHOD,
            reason: format!(
                "return data is {} bytes, expected at least 96 bytes for (uint64, bytes32, uint64)",
                data.len()
            ),
        });
    }
    let cp_seq = crate::abi::decode_u64(&data[..32], METHOD)?;
    let mut cp_hash = [0u8; 32];
    cp_hash.copy_from_slice(&data[32..64]);
    let timestamp = crate::abi::decode_u64(&data[64..96], METHOD)?;
    Ok((cp_seq, cp_hash, timestamp))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_is_binary_allowed_matches_solidity_abi() {
        let measurement = [0xAAu8; 48];
        let binary_hash = [0xBBu8; 32];
        let calldata = encode_platform_measurement_binary(
            sel_is_binary_allowed(),
            TeePlatform::Snp,
            &measurement,
            &binary_hash,
        );
        // 4 selector + 3 head words (96) + 1 length word (32) + 2 padded data words (64) = 196
        assert_eq!(calldata.len(), 196);
        assert_eq!(&calldata[..4], &sel_is_binary_allowed());
        assert_eq!(calldata[4 + 31], 1); // Platform::Snp
        assert_eq!(calldata[4 + 32 + 31], 0x60); // offset = 96
        assert_eq!(&calldata[4 + 64..4 + 96], &binary_hash);
        assert_eq!(calldata[4 + 96 + 31], 48); // length = 48
        assert_eq!(&calldata[4 + 128..4 + 176], &measurement);
        assert_eq!(&calldata[4 + 176..196], &[0u8; 16]); // right-padded zeros
    }

    #[test]
    fn decode_bytes32_array_and_latest_checkpoint() {
        let mut arr = Vec::new();
        let mut offset = [0u8; 32];
        offset[31] = 0x20;
        let mut len = [0u8; 32];
        len[31] = 2;
        arr.extend_from_slice(&offset);
        arr.extend_from_slice(&len);
        arr.extend_from_slice(&[0x11u8; 32]);
        arr.extend_from_slice(&[0x22u8; 32]);

        let decoded = decode_bytes32_array(&arr, "test").expect("decode array");
        assert_eq!(decoded, vec![[0x11u8; 32], [0x22u8; 32]]);

        let mut cp = [0u8; 96];
        cp[24..32].copy_from_slice(&77u64.to_be_bytes());
        cp[32..64].copy_from_slice(&[0x99u8; 32]);
        cp[88..96].copy_from_slice(&1_700_000_000u64.to_be_bytes());
        let (seq, hash, ts) = decode_last_checkpoint(&cp).expect("decode cp");
        assert_eq!(seq, 77);
        assert_eq!(hash, [0x99u8; 32]);
        assert_eq!(ts, 1_700_000_000);
    }
}
