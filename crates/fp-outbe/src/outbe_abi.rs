//! Hand-encoded Solidity ABI for the three Outbe Chain Fingerprint Service contracts
//! (aligned with `outbe-chain-reforge` commit `41a9c564`):
//!
//! 1. `IBdpEnclaveRegistry` (`0x000000000000000000000000000000000000EE17`):
//!    - `measurementAllowed(uint8,bytes) returns (bool allowed)`
//!    - `binaryHashAllowed(uint8,bytes,bytes32) returns (bool allowed)`
//!    - `binaryHashStatus(uint8,bytes,bytes32) returns (uint8 status)`
//!    - `measurementCount() returns (uint32 count)`
//! 2. `IFsCommitteeRegistry` (`0x000000000000000000000000000000000000EE18`):
//!    - `fsCommitteeMember(bytes32) returns (bool member)`
//!    - `fsCommitteeMembers() returns (bytes32[] members)`
//!    - `fsCommitteeRevision() returns (uint64 revision)`
//! 3. `IFsSnapshot` (`0x000000000000000000000000000000000000EE19`):
//!    - `lastFsCheckpoint() returns (uint64 sequence, bytes32 checkpointHash, uint64 timestamp)`
//!    - `fsCheckpointRoot(uint64) returns (bytes32 windowRoot, uint64 timestamp)`
//!    - `fsCheckpointRootValid(uint64,bytes32) returns (bool valid)`
//!    - `fsCheckpointLeafIncluded(uint64,(bytes32,uint64,bytes32[])) returns (bool included)`
//!    - `submitFsCheckpoints((uint64,bytes32,bytes32,uint64)[],(bytes32,bytes)[])`

use sha3::{Digest, Keccak256};

use crate::releases::{BinaryHashStatus, TeePlatform};
use crate::OutbeError;

/// Compute a 4-byte Solidity function selector from its canonical signature.
pub(crate) fn selector(sig: &str) -> [u8; 4] {
    let hash = Keccak256::digest(sig.as_bytes());
    [hash[0], hash[1], hash[2], hash[3]]
}

pub(crate) fn sel_measurement_allowed() -> [u8; 4] {
    selector("measurementAllowed(uint8,bytes)")
}

pub(crate) fn sel_binary_hash_allowed() -> [u8; 4] {
    selector("binaryHashAllowed(uint8,bytes,bytes32)")
}

pub(crate) fn sel_binary_hash_status() -> [u8; 4] {
    selector("binaryHashStatus(uint8,bytes,bytes32)")
}

pub(crate) fn sel_measurement_count() -> [u8; 4] {
    selector("measurementCount()")
}

pub(crate) fn sel_fs_committee_member() -> [u8; 4] {
    selector("fsCommitteeMember(bytes32)")
}

pub(crate) fn sel_fs_committee_members() -> [u8; 4] {
    selector("fsCommitteeMembers()")
}

pub(crate) fn sel_fs_committee_revision() -> [u8; 4] {
    selector("fsCommitteeRevision()")
}

pub(crate) fn sel_last_fs_checkpoint() -> [u8; 4] {
    selector("lastFsCheckpoint()")
}

pub(crate) fn sel_fs_checkpoint_root_valid() -> [u8; 4] {
    selector("fsCheckpointRootValid(uint64,bytes32)")
}

/// Encode `measurementAllowed(uint8 platform, bytes measurement)`.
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

/// Encode `binaryHashAllowed(uint8 platform, bytes measurement, bytes32 binaryHash)`
/// or `binaryHashStatus(uint8 platform, bytes measurement, bytes32 binaryHash)`.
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

/// Decode `binaryHashStatus(...) returns (BinaryHashStatus)`.
pub(crate) fn decode_binary_hash_status(data: &[u8]) -> Result<BinaryHashStatus, OutbeError> {
    const METHOD: &str = "BdpEnclaveRegistry.binaryHashStatus";
    let v = crate::abi::decode_u64(data, METHOD)?;
    let byte = u8::try_from(v).ok().and_then(BinaryHashStatus::from_u8);
    byte.ok_or_else(|| OutbeError::Decode {
        method: METHOD,
        reason: format!("invalid BinaryHashStatus enum value {v}"),
    })
}

/// Decode `fsCommitteeMembers() returns (bytes32[] members)`.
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

/// Encode `fsCheckpointRootValid(uint64 sequence, bytes32 windowRoot)`.
pub(crate) fn encode_u64_bytes32(sel: [u8; 4], seq: u64, root: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 64);
    out.extend_from_slice(&sel);
    let mut w0 = [0u8; 32];
    w0[24..32].copy_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&w0);
    out.extend_from_slice(root);
    out
}

/// Decode `lastFsCheckpoint() returns (uint64 sequence, bytes32 checkpointHash, uint64 timestamp)`.
pub(crate) fn decode_last_fs_checkpoint(data: &[u8]) -> Result<(u64, [u8; 32], u64), OutbeError> {
    const METHOD: &str = "FsSnapshot.lastFsCheckpoint";
    if data.len() < 96 {
        return Err(OutbeError::Decode {
            method: METHOD,
            reason: format!(
                "return data is {} bytes, expected at least 96 bytes for (uint64, bytes32, uint64)",
                data.len()
            ),
        });
    }
    let sequence = crate::abi::decode_u64(&data[..32], METHOD)?;
    let mut checkpoint_hash = [0u8; 32];
    checkpoint_hash.copy_from_slice(&data[32..64]);
    let timestamp = crate::abi::decode_u64(&data[64..96], METHOD)?;
    Ok((sequence, checkpoint_hash, timestamp))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_binary_hash_allowed_matches_solidity_abi() {
        let measurement = [0xAAu8; 48];
        let binary_hash = [0xBBu8; 32];
        let calldata = encode_platform_measurement_binary(
            sel_binary_hash_allowed(),
            TeePlatform::Snp,
            &measurement,
            &binary_hash,
        );
        // 4 selector + 3 head words (96) + 1 length word (32) + 2 padded data words (64) = 196
        assert_eq!(calldata.len(), 196);
        assert_eq!(&calldata[..4], &sel_binary_hash_allowed());
        assert_eq!(calldata[4 + 31], 1); // Platform::Snp
        assert_eq!(calldata[4 + 32 + 31], 0x60); // offset = 96
        assert_eq!(&calldata[4 + 64..4 + 96], &binary_hash);
        assert_eq!(calldata[4 + 96 + 31], 48); // length = 48
        assert_eq!(&calldata[4 + 128..4 + 176], &measurement);
        assert_eq!(&calldata[4 + 176..196], &[0u8; 16]); // right-padded zeros
    }

    #[test]
    fn decode_bytes32_array_and_last_fs_checkpoint() {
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
        let (seq, hash, ts) = decode_last_fs_checkpoint(&cp).expect("decode cp");
        assert_eq!(seq, 77);
        assert_eq!(hash, [0x99u8; 32]);
        assert_eq!(ts, 1_700_000_000);
    }
}
