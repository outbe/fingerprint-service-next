//! Shared wire-codec bounds + the committee-members codec — the **single source of truth**
//! for values that MUST stay identical across every codec that speaks the FS wire.
//!
//! Three codecs encode committee membership / sharings: the mgmt [`Command`] codec
//! (`management`), the unified [`FsCommand`] codec (`fs` — byte-compatible with the mgmt one
//! by design), and `fp-p2p`'s directory `GetEpoch` frame. Before this module each hand-copied
//! its decode bounds (and the first two the whole members codec); nothing but comments kept
//! them in lockstep. Now they all import from here, so divergence is unrepresentable.
//!
//! [`Command`]: crate::management::Command
//! [`FsCommand`]: crate::fs::FsCommand

use bytes::{Buf, BufMut};
use commonware_codec::varint::UInt;
use commonware_codec::{EncodeSize, Error as CodecError, ReadExt, Write};

use fp_core::{FpSuite, IdentityPublic};

/// Decode bound on a committee-member list (DoS guard on a malicious frame).
pub const MAX_MEMBERS: usize = 1 << 16;
/// Decode bound on a member endpoint, in bytes (real endpoints are hostnames, far under this).
pub const MAX_ENDPOINT_LEN: usize = 1 << 12;
/// Decode bound on a DKG qualified-log set.
pub const MAX_QUALIFIED: usize = 1 << 16;
/// Max committee size bound for decoding a `Sharing` (see `Sharing::read_cfg`).
pub const MAX_PARTICIPANTS: u32 = 1 << 16;

// Decode bounds for the durable management snapshot (`management::snapshot`). These bound a
// LOCAL store's blob rather than a peer's frame, but the discipline is the same: a corrupt
// length must be rejected before it allocates.
/// Decode bound on the number of epochs in a management snapshot. The directory never prunes
/// epochs (only generations), so this must exceed the network's lifetime epoch count: `2^16`
/// epochs at `L = 7` days is ≈ 1250 years.
pub const MAX_SNAPSHOT_EPOCHS: usize = 1 << 16;
/// Decode bound on the retained reshare generations of one epoch in a snapshot (the live
/// directory keeps a handful — `DEFAULT_KEEP_GENERATIONS` — so this is pure slack).
pub const MAX_SNAPSHOT_GENERATIONS: usize = 1 << 16;
/// Decode bound on the number of epochs carrying destruction bookkeeping (acks / destroyed).
pub const MAX_ACK_EPOCHS: usize = 1 << 16;
/// Decode bound on the acking nodes of one epoch (one per committee member).
pub const MAX_ACKS_PER_EPOCH: usize = MAX_MEMBERS;
/// Decode bound on the number of DKG rounds with an agreed qualified-log set.
pub const MAX_DKG_ROUNDS: usize = 1 << 16;

/// `Vec<(u32, String, ed25519 pk)>` codec (commonware has no `String` codec): each entry is
/// the node id, a `UInt`-length-prefixed UTF-8 endpoint, then the fixed 32-byte ed25519 p2p
/// key. The one implementation both the mgmt `Command` and the unified `FsCommand` codecs
/// write with, so their byte-compatibility is by construction (and still asserted by the
/// wire-identity tests).
pub fn write_members<S: FpSuite>(
    members: &[(u32, String, IdentityPublic<S>)],
    buf: &mut impl BufMut,
) {
    UInt(members.len() as u64).write(buf);
    for (id, ep, key) in members {
        id.write(buf);
        let b = ep.as_bytes();
        UInt(b.len() as u64).write(buf);
        buf.put_slice(b);
        key.write(buf);
    }
}

/// Encoded size of [`write_members`]' output.
pub fn members_size<S: FpSuite>(members: &[(u32, String, IdentityPublic<S>)]) -> usize {
    UInt(members.len() as u64).encode_size()
        + members
            .iter()
            .map(|(id, ep, key)| {
                id.encode_size()
                    + UInt(ep.len() as u64).encode_size()
                    + ep.len()
                    + key.encode_size()
            })
            .sum::<usize>()
}

/// Inverse of [`write_members`], bounded by [`MAX_MEMBERS`]/[`MAX_ENDPOINT_LEN`]. `ctx` names
/// the enclosing codec in decode errors (`"Command"` / `"FsCommand"`), preserving each caller's
/// original error context.
pub fn read_members<S: FpSuite>(
    buf: &mut impl Buf,
    ctx: &'static str,
) -> Result<Vec<(u32, String, IdentityPublic<S>)>, CodecError> {
    let count: u64 = UInt::<u64>::read(buf)?.into();
    let count = usize::try_from(count).map_err(|_| CodecError::Invalid(ctx, "members len"))?;
    if count > MAX_MEMBERS {
        return Err(CodecError::Invalid(ctx, "too many members"));
    }
    let mut members = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        let id = u32::read(buf)?;
        let len: u64 = UInt::<u64>::read(buf)?.into();
        let len = usize::try_from(len).map_err(|_| CodecError::Invalid(ctx, "endpoint len"))?;
        if len > MAX_ENDPOINT_LEN || buf.remaining() < len {
            return Err(CodecError::Invalid(ctx, "endpoint too long / truncated"));
        }
        let mut bytes = vec![0u8; len];
        buf.copy_to_slice(&mut bytes);
        let ep =
            String::from_utf8(bytes).map_err(|_| CodecError::Invalid(ctx, "endpoint not utf8"))?;
        let key = IdentityPublic::<S>::read(buf)?;
        members.push((id, ep, key));
    }
    Ok(members)
}
