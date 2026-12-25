//! `FsSnapshot` windowed Merkle tree, 62-hour / 10-minute checkpoint history, dedup index,
//! inclusion proof generation, and Outbe anti-rollback self-verification.
//!
//! # Retention & Cadence
//! - Snapshot window duration: **10 minutes** (`600` seconds).
//! - Retention horizon: **62 hours** (`372` ten-minute windows = `223_200` seconds).
//! - Windows older than 62 hours are automatically evicted along with their dedup-index
//!   entries (`HM[F] => ID`).
//!
//! # Canonical Hashes
//! - Leaf hash:
//!   ```text
//!   SHA-256(
//!       "outbe-fs-snapshot-leaf-v1" || u64be(cp_seq) || u32be(leaf_index)
//!       || salt(32) || context_id(32) || u64be(accepted_count) || mask_hash(32)
//!   )
//!   ```
//!   where `mask_hash = SHA-256(u32be(bit_len) || packed_mask_bytes)`.
//! - Internal Merkle node:
//!   `SHA-256("outbe-fs-snapshot-node-v1" || left(32) || right(32))`.
//! - Empty window root:
//!   `SHA-256("outbe-fs-snapshot-empty-v1")`.
//! - Checkpoint hash:
//!   ```text
//!   cp_hash = SHA-256(
//!       "outbe-fs-checkpoint-v1" || u64be(cp_seq) || prev_cp_hash(32)
//!       || window_mt_root(32) || u64be(timestamp)
//!   )
//!   ```

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use sha3::Keccak256;
use tracing::error;

/// Duration of one snapshot window in seconds (10 minutes).
pub const SNAPSHOT_WINDOW_SECS: u64 = 600;

/// Retention horizon in hours (62 hours).
pub const SNAPSHOT_RETENTION_HOURS: u64 = 62;

/// Number of 10-minute windows retained in memory (`62 * 6 = 372`).
pub const SNAPSHOT_RETENTION_WINDOWS: usize = 372;

/// Total retention horizon in seconds (`62 * 3600 = 223_200`).
pub const SNAPSHOT_RETENTION_SECS: u64 = SNAPSHOT_RETENTION_HOURS * 3600;

const LEAF_DOMAIN: &[u8] = b"outbe-fs-snapshot-leaf-v1";
const EMPTY_DOMAIN: &[u8] = b"outbe-fs-snapshot-empty-v1";
const SNAPSHOT_SIG_DOMAIN: &[u8] = b"outbe.fs.snapshot.v1";

/// Maximum Merkle proof depth accepted by `IFsSnapshot.fsCheckpointLeafIncluded`.
pub const MAX_MERKLE_PROOF_SIBLINGS: usize = 64;

/// Identifier of an accepted context/leaf inside the windowed dedup index `HM[F] => ID`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DedupEntryId {
    /// Checkpoint sequence number (`cp_seq`) of the 10-minute window containing this entry.
    pub cp_seq: u64,
    /// Zero-based leaf index (`u32`) inside that 10-minute window's Merkle tree `MT_k`.
    pub leaf_index: u32,
}

/// Compact bitmask recording which items in a context/batch were accepted (`1`) vs duplicate (`0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedMask {
    /// Number of items in the batch.
    pub bit_len: u32,
    /// Packed bits (LSB-first within each byte).
    pub bytes: Vec<u8>,
}

impl AcceptedMask {
    /// Build a compact bitmask from a slice of booleans (`true` = accepted).
    pub fn from_bools(bits: &[bool]) -> Self {
        let bit_len = u32::try_from(bits.len()).expect("batch size fits u32");
        let mut bytes = vec![0u8; bits.len().div_ceil(8)];
        for (i, &accepted) in bits.iter().enumerate() {
            if accepted {
                bytes[i / 8] |= 1u8 << (i % 8);
            }
        }
        Self { bit_len, bytes }
    }

    /// Read bit `index`, returning `None` if out of bounds.
    pub fn get(&self, index: u32) -> Option<bool> {
        if index >= self.bit_len {
            return None;
        }
        let idx = index as usize;
        Some((self.bytes[idx / 8] & (1u8 << (idx % 8))) != 0)
    }

    /// Number of set (`accepted`) bits.
    pub fn accepted_count(&self) -> u64 {
        self.bytes.iter().map(|b| b.count_ones() as u64).sum()
    }

    /// Canonical SHA-256 digest of `(u32be(bit_len) || bytes)`.
    pub fn digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(self.bit_len.to_be_bytes());
        h.update(&self.bytes);
        h.finalize().into()
    }
}

/// One accepted context/batch leaf recorded inside a 10-minute window `MT_k`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotLeaf {
    /// Window checkpoint sequence number.
    pub cp_seq: u64,
    /// Leaf index within the window (`u32` headroom).
    pub leaf_index: u32,
    /// 32-byte per-leaf salt.
    pub salt: [u8; 32],
    /// 32-byte batch / loader context identifier.
    pub context_id: [u8; 32],
    /// Compact bitmask of accepted items.
    pub accepted_mask: AcceptedMask,
    /// Canonical domain-separated leaf hash.
    pub leaf_hash: [u8; 32],
}

impl SnapshotLeaf {
    /// Compute the canonical leaf hash with domain separator and salt.
    pub fn compute_hash(
        cp_seq: u64,
        leaf_index: u32,
        salt: &[u8; 32],
        context_id: &[u8; 32],
        accepted_mask: &AcceptedMask,
    ) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(LEAF_DOMAIN);
        h.update(cp_seq.to_be_bytes());
        h.update(leaf_index.to_be_bytes());
        h.update(salt);
        h.update(context_id);
        h.update(accepted_mask.accepted_count().to_be_bytes());
        h.update(accepted_mask.digest());
        h.finalize().into()
    }
}

/// A 10-minute checkpoint header `CP_k` encoded as Solidity `IFsSnapshot.FsCheckpoint`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checkpoint {
    /// Solidity `sequence`. Starts at 1, with 0 reserved for the empty genesis sentinel.
    pub cp_seq: u64,
    /// Solidity `parentHash`, the preceding checkpoint hash (`[0; 32]` for `cp_seq == 1`).
    pub prev_cp_hash: [u8; 32],
    /// Solidity `windowRoot`, the Merkle root of the 10-minute window `MT_k`.
    pub window_mt_root: [u8; 32],
    /// Consensus timestamp (Unix seconds) at window close.
    pub timestamp: u64,
}

impl Checkpoint {
    /// Canonical Keccak-256 hash matching `outbe-chain-reforge`'s `IFsSnapshot`:
    ///
    /// ```text
    /// keccak256(abi.encode(uint64(sequence), bytes32(parentHash), bytes32(windowRoot), uint64(timestamp)))
    /// ```
    pub fn hash(&self) -> [u8; 32] {
        let mut abi_buf = [0u8; 128];
        abi_buf[24..32].copy_from_slice(&self.cp_seq.to_be_bytes());
        abi_buf[32..64].copy_from_slice(&self.prev_cp_hash);
        abi_buf[64..96].copy_from_slice(&self.window_mt_root);
        abi_buf[120..128].copy_from_slice(&self.timestamp.to_be_bytes());
        Keccak256::digest(abi_buf).into()
    }
}

/// Compute the 32-byte committee signing digest for `IFsSnapshot.submitFsCheckpoints`
/// (exact match with `outbe-chain-reforge` commit `41a9c564`):
///
/// ```text
/// keccak256(abi.encode(
///     keccak256("outbe.fs.snapshot.v1"),
///     uint256(chainId),
///     address(fsSnapshot),
///     uint64(committeeRevision),
///     bytes32(tipHash)
/// ))
/// ```
pub fn checkpoint_signing_digest(
    chain_id: u64,
    fs_snapshot_addr: &[u8; 20],
    committee_revision: u64,
    tip_hash: &[u8; 32],
) -> [u8; 32] {
    let domain_hash: [u8; 32] = Keccak256::digest(SNAPSHOT_SIG_DOMAIN).into();
    let mut abi_buf = [0u8; 160];
    abi_buf[0..32].copy_from_slice(&domain_hash);
    abi_buf[56..64].copy_from_slice(&chain_id.to_be_bytes());
    abi_buf[76..96].copy_from_slice(fs_snapshot_addr);
    abi_buf[120..128].copy_from_slice(&committee_revision.to_be_bytes());
    abi_buf[128..160].copy_from_slice(tip_hash);
    Keccak256::digest(abi_buf).into()
}

/// One committee member's Ed25519 signature over [`checkpoint_signing_digest`]
/// matching `IFsSnapshot.FsCommitteeSignature`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitteeSignature {
    /// Raw 32-byte Ed25519 public key (sorted ascending in `submitFsCheckpoints`).
    pub public_key: [u8; 32],
    /// Raw 64-byte Ed25519 signature.
    pub signature: [u8; 64],
}

/// Sign a checkpoint batch tip with an FS committee member's Ed25519 seed.
pub fn sign_checkpoint_tip(
    member_sk_seed: &[u8; 32],
    chain_id: u64,
    fs_snapshot_addr: &[u8; 20],
    committee_revision: u64,
    tip_hash: &[u8; 32],
) -> CommitteeSignature {
    let sk = SigningKey::from_bytes(member_sk_seed);
    let digest =
        checkpoint_signing_digest(chain_id, fs_snapshot_addr, committee_revision, tip_hash);
    let sig = sk.sign(&digest).to_bytes();
    CommitteeSignature {
        public_key: sk.verifying_key().to_bytes(),
        signature: sig,
    }
}

/// Verify a sorted set of distinct committee signatures against [`checkpoint_signing_digest`]
/// and the supermajority quorum `floor(2 * total_members / 3) + 1`.
pub fn verify_checkpoint_quorum(
    sigs: &[CommitteeSignature],
    total_members: usize,
    chain_id: u64,
    fs_snapshot_addr: &[u8; 20],
    committee_revision: u64,
    tip_hash: &[u8; 32],
) -> bool {
    let quorum = (2 * total_members) / 3 + 1;
    if total_members == 0 || sigs.len() < quorum {
        return false;
    }
    let digest =
        checkpoint_signing_digest(chain_id, fs_snapshot_addr, committee_revision, tip_hash);
    for pair in sigs.windows(2) {
        if pair[0].public_key >= pair[1].public_key {
            return false; // must be strictly ascending (sorted & distinct)
        }
    }
    for s in sigs {
        let Ok(vk) = VerifyingKey::from_bytes(&s.public_key) else {
            return false;
        };
        let sig = Signature::from_bytes(&s.signature);
        if vk.verify_strict(&digest, &sig).is_err() {
            return false;
        }
    }
    true
}

/// A committee-signed 10-minute checkpoint ready for `FsSnapshot` / `submitSU` on Outbe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedCheckpoint {
    /// The checkpoint header.
    pub checkpoint: Checkpoint,
    /// Canonical `checkpoint.hash()`.
    pub cp_hash: [u8; 32],
    /// Committee signature over `cp_hash` (e.g. compressed BLS12-381 G1 `48` bytes or Ed25519 quorum).
    pub committee_sig: Vec<u8>,
    /// Committee public key under which `committee_sig` verifies.
    pub group_key: Vec<u8>,
}

/// Merkle inclusion proof for a leaf inside a finalized 10-minute window `MT_k`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleProof {
    /// Checkpoint sequence number of the window.
    pub cp_seq: u64,
    /// Leaf index within `MT_k`.
    pub leaf_index: u32,
    /// Total number of leaves in `MT_k`.
    pub leaf_count: u32,
    /// Canonical leaf hash being proved.
    pub leaf_hash: [u8; 32],
    /// Bottom-up sibling hashes along the Merkle path.
    pub siblings: Vec<[u8; 32]>,
    /// Expected Merkle root (`checkpoint.window_mt_root`).
    pub root: [u8; 32],
}

/// Errors returned by [`SnapshotStore`] operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SnapshotError {
    /// The requested checkpoint window is older than 62 hours and has been evicted.
    #[error("snapshot window {cp_seq} has expired (older than 62h retention)")]
    WindowExpired {
        /// Requested checkpoint sequence number.
        cp_seq: u64,
    },
    /// The requested checkpoint sequence does not exist yet.
    #[error("snapshot window {cp_seq} not found")]
    WindowNotFound {
        /// Requested checkpoint sequence number.
        cp_seq: u64,
    },
    /// The requested leaf index is out of bounds for that window.
    #[error("leaf index {leaf_index} out of bounds for window {cp_seq} (len {leaf_count})")]
    LeafOutOfBounds {
        /// Checkpoint sequence number.
        cp_seq: u64,
        /// Requested leaf index.
        leaf_index: u32,
        /// Number of leaves in the window.
        leaf_count: u32,
    },
    /// Serving is blocked because an anti-rollback check against Outbe failed.
    #[error("serving blocked by anti-rollback check: {0}")]
    ServingBlocked(String),
}

/// Critical errors detected during the Outbe `FsSnapshot` anti-rollback self-check.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RollbackError {
    /// Outbe has finalized a checkpoint ahead of this node's local history (node state rolled back).
    #[error("anti-rollback violation: Outbe cp_seq ({outbe_seq}) is ahead of local latest cp_seq ({local_seq})")]
    LocalBehindOutbe {
        /// Node's latest local checkpoint sequence.
        local_seq: u64,
        /// Outbe `FsSnapshot.lastFsCheckpoint()` sequence.
        outbe_seq: u64,
    },
    /// Outbe's checkpoint hash disagrees with this node's local checkpoint hash (shadow-fork).
    #[error(
        "shadow-fork divergence at cp_seq {cp_seq}: local hash 0x{} != Outbe hash 0x{}",
        hex::encode(local_hash),
        hex::encode(outbe_hash)
    )]
    CheckpointHashMismatch {
        /// Conflicting checkpoint sequence.
        cp_seq: u64,
        /// Hash in local history.
        local_hash: [u8; 32],
        /// Hash recorded on Outbe.
        outbe_hash: [u8; 32],
    },
}

/// Leaf hash for `IFsSnapshot.fsCheckpointLeafIncluded`: `keccak256(0x00 || leaf32)`.
fn hash_merkle_leaf(leaf: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 33];
    buf[0] = 0x00;
    buf[1..].copy_from_slice(leaf);
    Keccak256::digest(buf).into()
}

/// Internal node hash for `IFsSnapshot.fsCheckpointLeafIncluded`: `keccak256(0x01 || left32 || right32)`.
fn hash_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 65];
    buf[0] = 0x01;
    buf[1..33].copy_from_slice(left);
    buf[33..65].copy_from_slice(right);
    Keccak256::digest(buf).into()
}

/// Empty Merkle tree root (for a 10-minute window with zero accepted leaves).
pub fn empty_merkle_root() -> [u8; 32] {
    Keccak256::digest(EMPTY_DOMAIN).into()
}

/// Compute the binary Merkle root over raw 32-byte `leaves` using `IFsSnapshot`'s
/// `keccak256(0x00 || leaf)` / `keccak256(0x01 || left || right)` rules.
pub fn compute_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return empty_merkle_root();
    }
    let mut level: Vec<[u8; 32]> = leaves.iter().map(hash_merkle_leaf).collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            next.push(hash_pair(&left, &right));
        }
        level = next;
    }
    level[0]
}

/// Build a bottom-up Merkle inclusion proof for `leaf_index` in `leaves`, matching
/// `IFsSnapshot.fsCheckpointLeafIncluded`.
pub fn build_merkle_proof(
    cp_seq: u64,
    leaves: &[[u8; 32]],
    leaf_index: u32,
) -> Option<MerkleProof> {
    let idx = leaf_index as usize;
    if idx >= leaves.len() {
        return None;
    }
    let leaf_hash = leaves[idx];
    let mut level: Vec<[u8; 32]> = leaves.iter().map(hash_merkle_leaf).collect();
    let mut cur = idx;
    let mut siblings = Vec::new();

    while level.len() > 1 {
        let sibling_idx = if cur.is_multiple_of(2) {
            if cur + 1 < level.len() {
                cur + 1
            } else {
                cur
            }
        } else {
            cur - 1
        };
        siblings.push(level[sibling_idx]);

        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            next.push(hash_pair(&left, &right));
        }
        level = next;
        cur /= 2;
    }

    Some(MerkleProof {
        cp_seq,
        leaf_index,
        leaf_count: leaves.len() as u32,
        leaf_hash,
        siblings,
        root: level[0],
    })
}

/// Verify a [`MerkleProof`] against its claimed `root` using `IFsSnapshot.fsCheckpointLeafIncluded` rules:
/// `acc = keccak256(0x00 || leaf)`, then for each sibling `keccak256(0x01 || left || right)`.
pub fn verify_merkle_proof(proof: &MerkleProof) -> bool {
    if proof.leaf_count == 0
        || proof.leaf_index >= proof.leaf_count
        || proof.siblings.len() > MAX_MERKLE_PROOF_SIBLINGS
    {
        return false;
    }
    let mut acc = hash_merkle_leaf(&proof.leaf_hash);
    let mut cur = proof.leaf_index as usize;
    for sibling in &proof.siblings {
        if cur.is_multiple_of(2) {
            acc = hash_pair(&acc, sibling);
        } else {
            acc = hash_pair(sibling, &acc);
        }
        cur /= 2;
    }
    acc == proof.root
}

/// A finalized 10-minute window retained in memory.
#[derive(Debug, Clone)]
struct FinalizedWindow {
    signed_cp: SignedCheckpoint,
    leaves: Vec<SnapshotLeaf>,
    fingerprints: Vec<[u8; 32]>,
}

/// In-memory 62-hour / 10-minute `FsSnapshot` store with dedup index `HM[F] => ID`,
/// Merkle proof issuance, `unseen_checkpoints[]` delivery, and Outbe anti-rollback protection.
#[derive(Debug)]
pub struct SnapshotStore {
    /// Current open (in-progress) window sequence number (starts at 1).
    current_cp_seq: u64,
    /// Leaves accumulated in the open window.
    open_leaves: Vec<SnapshotLeaf>,
    /// Fingerprints accepted in the open window (for eviction tracking).
    open_fingerprints: Vec<[u8; 32]>,
    /// Hash of the most recently finalized checkpoint (`[0; 32]` before cp_seq 1).
    last_cp_hash: [u8; 32],
    /// Finalized 10-minute windows keyed by `cp_seq`, bounded to [`SNAPSHOT_RETENTION_WINDOWS`] (372).
    finalized: BTreeMap<u64, FinalizedWindow>,
    /// Highest `cp_seq` that has been evicted due to the 62-hour retention window.
    evicted_through_seq: u64,
    /// Dedup index `HM[F] => ID` across all retained windows + the current open window.
    dedup_index: HashMap<[u8; 32], DedupEntryId>,
    /// Atomic kill-switch flipped to `true` if anti-rollback detects rollback or shadow-fork.
    serving_blocked: AtomicBool,
    /// Human-readable reason if `serving_blocked` is `true`.
    block_reason: Option<String>,
}

impl Default for SnapshotStore {
    fn default() -> Self {
        Self::new()
    }
}

impl SnapshotStore {
    /// Create a fresh empty snapshot store starting at `cp_seq = 1`.
    pub fn new() -> Self {
        Self {
            current_cp_seq: 1,
            open_leaves: Vec::new(),
            open_fingerprints: Vec::new(),
            last_cp_hash: [0u8; 32],
            finalized: BTreeMap::new(),
            evicted_through_seq: 0,
            dedup_index: HashMap::new(),
            serving_blocked: AtomicBool::new(false),
            block_reason: None,
        }
    }

    /// Returns `true` if anti-rollback has blocked serving on this node.
    pub fn is_serving_blocked(&self) -> bool {
        self.serving_blocked.load(Ordering::Acquire)
    }

    /// Current open window's sequence number.
    pub fn current_cp_seq(&self) -> u64 {
        self.current_cp_seq
    }

    /// Sequence number of the latest finalized checkpoint (`0` if none yet).
    pub fn latest_finalized_cp_seq(&self) -> u64 {
        self.finalized.keys().next_back().copied().unwrap_or(0)
    }

    /// Number of retained finalized 10-minute windows (at most `372`).
    pub fn retained_window_count(&self) -> usize {
        self.finalized.len()
    }

    /// Look up a fingerprint in the dedup index `HM[F] => ID`.
    pub fn lookup_fingerprint(&self, f: &[u8; 32]) -> Option<DedupEntryId> {
        self.dedup_index.get(f).copied()
    }

    /// Record a batch of fingerprints under `context_id` in the current open 10-minute window.
    ///
    /// Deduplicates each `F` against `HM[F] => ID`, builds the compact [`AcceptedMask`],
    /// inserts newly accepted `F` entries into `HM`, and appends one [`SnapshotLeaf`].
    pub fn record_batch(
        &mut self,
        context_id: [u8; 32],
        salt: [u8; 32],
        fingerprints: &[[u8; 32]],
    ) -> Result<SnapshotLeaf, SnapshotError> {
        if self.is_serving_blocked() {
            return Err(SnapshotError::ServingBlocked(
                self.block_reason
                    .clone()
                    .unwrap_or_else(|| "anti-rollback violation".into()),
            ));
        }
        let cp_seq = self.current_cp_seq;
        let leaf_index = u32::try_from(self.open_leaves.len()).expect("window leaf count fits u32");
        let entry_id = DedupEntryId { cp_seq, leaf_index };

        let mut bits = Vec::with_capacity(fingerprints.len());
        for &f in fingerprints {
            if let std::collections::hash_map::Entry::Vacant(e) = self.dedup_index.entry(f) {
                e.insert(entry_id);
                self.open_fingerprints.push(f);
                bits.push(true);
            } else {
                bits.push(false);
            }
        }
        let accepted_mask = AcceptedMask::from_bools(&bits);
        let leaf_hash =
            SnapshotLeaf::compute_hash(cp_seq, leaf_index, &salt, &context_id, &accepted_mask);
        let leaf = SnapshotLeaf {
            cp_seq,
            leaf_index,
            salt,
            context_id,
            accepted_mask,
            leaf_hash,
        };
        self.open_leaves.push(leaf.clone());
        Ok(leaf)
    }

    /// Close the current 10-minute window at `timestamp`, compute `MT_k` root and `CP_k`,
    /// attach the committee signature produced by `sign_fn(cp_hash) -> (sig, group_key)`,
    /// and evict any finalized windows older than 62 hours (`372` windows or `timestamp - 223_200`).
    pub fn finalize_window<F>(
        &mut self,
        timestamp: u64,
        sign_fn: F,
    ) -> Result<SignedCheckpoint, SnapshotError>
    where
        F: FnOnce([u8; 32]) -> (Vec<u8>, Vec<u8>),
    {
        if self.is_serving_blocked() {
            return Err(SnapshotError::ServingBlocked(
                self.block_reason
                    .clone()
                    .unwrap_or_else(|| "anti-rollback violation".into()),
            ));
        }

        let cp_seq = self.current_cp_seq;
        let leaves = std::mem::take(&mut self.open_leaves);
        let fingerprints = std::mem::take(&mut self.open_fingerprints);
        let leaf_hashes: Vec<[u8; 32]> = leaves.iter().map(|l| l.leaf_hash).collect();
        let window_mt_root = compute_merkle_root(&leaf_hashes);

        let checkpoint = Checkpoint {
            cp_seq,
            prev_cp_hash: self.last_cp_hash,
            window_mt_root,
            timestamp,
        };
        let cp_hash = checkpoint.hash();
        let (committee_sig, group_key) = sign_fn(cp_hash);
        let signed_cp = SignedCheckpoint {
            checkpoint,
            cp_hash,
            committee_sig,
            group_key,
        };

        self.last_cp_hash = cp_hash;
        self.finalized.insert(
            cp_seq,
            FinalizedWindow {
                signed_cp: signed_cp.clone(),
                leaves,
                fingerprints,
            },
        );
        self.current_cp_seq += 1;

        self.evict_expired(timestamp);
        Ok(signed_cp)
    }

    /// Evict finalized windows older than 62 hours (either by wall-clock age > `SNAPSHOT_RETENTION_SECS`
    /// or count > `SNAPSHOT_RETENTION_WINDOWS`), cleaning up their `HM[F] => ID` dedup entries.
    pub fn evict_expired(&mut self, now_secs: u64) {
        let cutoff_ts = now_secs.saturating_sub(SNAPSHOT_RETENTION_SECS);
        let mut to_evict = Vec::new();

        for (&seq, win) in &self.finalized {
            let too_old = win.signed_cp.checkpoint.timestamp < cutoff_ts;
            let over_cap =
                self.finalized.len().saturating_sub(to_evict.len()) > SNAPSHOT_RETENTION_WINDOWS;
            if too_old || over_cap {
                to_evict.push(seq);
            } else {
                break;
            }
        }

        for seq in to_evict {
            if let Some(win) = self.finalized.remove(&seq) {
                for f in win.fingerprints {
                    if self.dedup_index.get(&f).map(|id| id.cp_seq) == Some(seq) {
                        self.dedup_index.remove(&f);
                    }
                }
                if seq > self.evicted_through_seq {
                    self.evicted_through_seq = seq;
                }
            }
        }
    }

    /// Return a Merkle inclusion proof for `(cp_seq, leaf_index)`.
    ///
    /// Returns [`SnapshotError::WindowExpired`] if `cp_seq` was evicted after 62 hours.
    pub fn get_inclusion_proof(
        &self,
        cp_seq: u64,
        leaf_index: u32,
    ) -> Result<MerkleProof, SnapshotError> {
        if cp_seq > 0 && cp_seq <= self.evicted_through_seq {
            return Err(SnapshotError::WindowExpired { cp_seq });
        }
        let win = self
            .finalized
            .get(&cp_seq)
            .ok_or(SnapshotError::WindowNotFound { cp_seq })?;
        let leaf_hashes: Vec<[u8; 32]> = win.leaves.iter().map(|l| l.leaf_hash).collect();
        build_merkle_proof(cp_seq, &leaf_hashes, leaf_index).ok_or(SnapshotError::LeafOutOfBounds {
            cp_seq,
            leaf_index,
            leaf_count: win.leaves.len() as u32,
        })
    }

    /// Return the chain of checkpoints newer than `outbe_last_cp_seq` (`unseen_checkpoints[]`)
    /// in ascending `cp_seq` order for submission to `FsSnapshot` / `submitSU` on Outbe.
    pub fn unseen_checkpoints(&self, outbe_last_cp_seq: u64) -> Vec<SignedCheckpoint> {
        self.finalized
            .range((outbe_last_cp_seq + 1)..)
            .map(|(_, w)| w.signed_cp.clone())
            .collect()
    }

    /// Anti-rollback self-check against Outbe `FsSnapshot.lastFsCheckpoint()`.
    ///
    /// Verifies that:
    /// 1. Outbe is not ahead of this node's local finalized checkpoint history (`LocalBehindOutbe`), and
    /// 2. If `outbe_cp_seq` is in local history, its hash matches `outbe_cp_hash` (`CheckpointHashMismatch`).
    ///
    /// On violation, logs a critical error and permanently blocks serving on this node.
    pub fn verify_outbe_checkpoint(
        &mut self,
        outbe_cp_seq: u64,
        outbe_cp_hash: [u8; 32],
    ) -> Result<(), RollbackError> {
        if outbe_cp_seq == 0 && outbe_cp_hash == [0u8; 32] {
            return Ok(());
        }
        let local_seq = self.latest_finalized_cp_seq();
        if outbe_cp_seq > local_seq {
            let err = RollbackError::LocalBehindOutbe {
                local_seq,
                outbe_seq: outbe_cp_seq,
            };
            error!(
                local_seq,
                outbe_seq = outbe_cp_seq,
                "CRITICAL: anti-rollback detected local FS behind Outbe FsSnapshot — blocking serving"
            );
            self.block_reason = Some(err.to_string());
            self.serving_blocked.store(true, Ordering::Release);
            return Err(err);
        }
        if let Some(win) = self.finalized.get(&outbe_cp_seq) {
            if win.signed_cp.cp_hash != outbe_cp_hash {
                let err = RollbackError::CheckpointHashMismatch {
                    cp_seq: outbe_cp_seq,
                    local_hash: win.signed_cp.cp_hash,
                    outbe_hash: outbe_cp_hash,
                };
                error!(
                    cp_seq = outbe_cp_seq,
                    local_hash = %hex::encode(win.signed_cp.cp_hash),
                    outbe_hash = %hex::encode(outbe_cp_hash),
                    "CRITICAL: shadow-fork divergence between local FS and Outbe FsSnapshot — blocking serving"
                );
                self.block_reason = Some(err.to_string());
                self.serving_blocked.store(true, Ordering::Release);
                return Err(err);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_sign(cp_hash: [u8; 32]) -> (Vec<u8>, Vec<u8>) {
        (cp_hash.to_vec(), vec![0xAA; 96])
    }

    #[test]
    fn merkle_proof_dedup_and_unseen_checkpoints_work() {
        let mut store = SnapshotStore::new();
        let f1 = [0x01u8; 32];
        let f2 = [0x02u8; 32];
        let f3 = [0x03u8; 32];

        let leaf0 = store
            .record_batch([0xA0; 32], [0x10; 32], &[f1, f2])
            .expect("leaf0");
        assert_eq!(leaf0.leaf_index, 0);
        assert_eq!(leaf0.accepted_mask.accepted_count(), 2);
        assert_eq!(leaf0.accepted_mask.get(0), Some(true));
        assert_eq!(leaf0.accepted_mask.get(1), Some(true));

        // f2 is a duplicate, f3 is accepted.
        let leaf1 = store
            .record_batch([0xA1; 32], [0x11; 32], &[f2, f3])
            .expect("leaf1");
        assert_eq!(leaf1.leaf_index, 1);
        assert_eq!(leaf1.accepted_mask.accepted_count(), 1);
        assert_eq!(leaf1.accepted_mask.get(0), Some(false));
        assert_eq!(leaf1.accepted_mask.get(1), Some(true));

        assert_eq!(
            store.lookup_fingerprint(&f1),
            Some(DedupEntryId {
                cp_seq: 1,
                leaf_index: 0
            })
        );
        assert_eq!(
            store.lookup_fingerprint(&f3),
            Some(DedupEntryId {
                cp_seq: 1,
                leaf_index: 1
            })
        );

        let cp1 = store.finalize_window(1_000_000, dummy_sign).expect("cp1");
        assert_eq!(cp1.checkpoint.cp_seq, 1);
        assert_eq!(cp1.checkpoint.prev_cp_hash, [0u8; 32]);

        let proof0 = store.get_inclusion_proof(1, 0).expect("proof0");
        let proof1 = store.get_inclusion_proof(1, 1).expect("proof1");
        assert!(verify_merkle_proof(&proof0));
        assert!(verify_merkle_proof(&proof1));
        assert_eq!(proof0.root, cp1.checkpoint.window_mt_root);

        // Finalize a second window and check unseen_checkpoints.
        let cp2 = store
            .finalize_window(1_000_000 + SNAPSHOT_WINDOW_SECS, dummy_sign)
            .expect("cp2");
        assert_eq!(cp2.checkpoint.prev_cp_hash, cp1.cp_hash);
        assert_eq!(store.unseen_checkpoints(0).len(), 2);
        assert_eq!(store.unseen_checkpoints(1).len(), 1);
        assert_eq!(store.unseen_checkpoints(1)[0].checkpoint.cp_seq, 2);
        assert!(store.unseen_checkpoints(2).is_empty());
    }

    #[test]
    fn windows_older_than_62_hours_expire_and_evict_dedup_index() {
        let mut store = SnapshotStore::new();
        let f_old = [0xEEu8; 32];
        store
            .record_batch([0xB0; 32], [0x20; 32], &[f_old])
            .expect("record");
        let t0 = 10_000_000u64;
        store.finalize_window(t0, dummy_sign).expect("cp1");
        assert!(store.lookup_fingerprint(&f_old).is_some());
        assert!(store.get_inclusion_proof(1, 0).is_ok());

        // Advance 372 more windows (exactly 62 hours + 10 min = 373 windows total).
        for i in 1..=SNAPSHOT_RETENTION_WINDOWS {
            let ts = t0 + (i as u64) * SNAPSHOT_WINDOW_SECS;
            store.finalize_window(ts, dummy_sign).expect("finalize");
        }

        // Window 1 is now > 62h old and evicted; retained count is capped at 372.
        assert_eq!(store.retained_window_count(), SNAPSHOT_RETENTION_WINDOWS);
        assert_eq!(
            store.get_inclusion_proof(1, 0),
            Err(SnapshotError::WindowExpired { cp_seq: 1 })
        );
        assert_eq!(
            store.lookup_fingerprint(&f_old),
            None,
            "dedup index entry from expired window must be cleaned up"
        );
    }

    #[test]
    fn anti_rollback_detects_local_behind_outbe_and_shadow_fork_hash_mismatch() {
        let mut store = SnapshotStore::new();
        let cp1 = store.finalize_window(1_000_000, dummy_sign).expect("cp1");
        let cp2 = store
            .finalize_window(1_000_000 + SNAPSHOT_WINDOW_SECS, dummy_sign)
            .expect("cp2");

        // Matching Outbe head succeeds.
        store
            .verify_outbe_checkpoint(2, cp2.cp_hash)
            .expect("matching Outbe head");
        assert!(!store.is_serving_blocked());

        // Shadow-fork: wrong hash at cp_seq 1 => blocks serving!
        let mut wrong_hash = cp1.cp_hash;
        wrong_hash[0] ^= 0xFF;
        let err = store
            .verify_outbe_checkpoint(1, wrong_hash)
            .expect_err("hash mismatch");
        assert!(matches!(
            err,
            RollbackError::CheckpointHashMismatch { cp_seq: 1, .. }
        ));
        assert!(store.is_serving_blocked());
        assert!(matches!(
            store.record_batch([0x01; 32], [0x02; 32], &[[0x03; 32]]),
            Err(SnapshotError::ServingBlocked(_))
        ));

        // Fresh store where Outbe is ahead of local => LocalBehindOutbe blocks serving!
        let mut store2 = SnapshotStore::new();
        store2.finalize_window(1_000_000, dummy_sign).expect("cp1");
        let err2 = store2
            .verify_outbe_checkpoint(5, [0x44; 32])
            .expect_err("local behind Outbe");
        assert!(matches!(
            err2,
            RollbackError::LocalBehindOutbe {
                local_seq: 1,
                outbe_seq: 5
            }
        ));
        assert!(store2.is_serving_blocked());
    }

    #[test]
    fn committee_checkpoint_quorum_matches_outbe_fs_snapshot_contract() {
        let fs_snapshot_addr = [
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xEE, 0x19,
        ];
        let chain_id = 9991u64;
        let revision = 3u64;
        let cp = Checkpoint {
            cp_seq: 1,
            prev_cp_hash: [0u8; 32],
            window_mt_root: compute_merkle_root(&[[0x11; 32], [0x22; 32]]),
            timestamp: 1_700_000_000,
        };
        let tip_hash = cp.hash();

        // 4-member committee => quorum = floor(8/3) + 1 = 3.
        let mut sigs = vec![
            sign_checkpoint_tip(&[1u8; 32], chain_id, &fs_snapshot_addr, revision, &tip_hash),
            sign_checkpoint_tip(&[2u8; 32], chain_id, &fs_snapshot_addr, revision, &tip_hash),
            sign_checkpoint_tip(&[3u8; 32], chain_id, &fs_snapshot_addr, revision, &tip_hash),
        ];
        sigs.sort_by_key(|s| s.public_key);

        assert!(verify_checkpoint_quorum(
            &sigs,
            4,
            chain_id,
            &fs_snapshot_addr,
            revision,
            &tip_hash
        ));
        // Below quorum (2 of 4) fails.
        assert!(!verify_checkpoint_quorum(
            &sigs[..2],
            4,
            chain_id,
            &fs_snapshot_addr,
            revision,
            &tip_hash
        ));
        // Unsorted keys fail.
        let mut reversed = sigs.clone();
        reversed.reverse();
        assert!(!verify_checkpoint_quorum(
            &reversed,
            4,
            chain_id,
            &fs_snapshot_addr,
            revision,
            &tip_hash
        ));
    }
}
