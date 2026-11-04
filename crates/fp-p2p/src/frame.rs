//! Wire codec: OPRF frames (commonware Write/Read/EncodeSize).

use bytes::{Buf, BufMut};
use commonware_codec::{
    DecodeExt, EncodeSize, Error as CodecError, RangeCfg, Read, ReadExt, Write,
};
use commonware_parallel::Strategy;

use fp_core::{FpSuite, Point};

use crate::Suite;

/// Compressed BLS12-381 G1 length (a blinded point / shard on the wire).
pub const POINT_LEN: usize = 48;

/// A blinded point as raw compressed bytes — carried undecoded in the `Evaluate`
/// frame (a point *is* 48 bytes on the wire either way) so the node can decode +
/// S2-subgroup-check it in parallel, instead of serially inside the codec.
pub(crate) type PointBytes = [u8; POINT_LEN];

/// DoS bound on the number of points (blinded inputs / shards) in one frame — the
/// codec enforces it on read, replacing the old hand-rolled `n·48` length check.
const MAX_POINTS: usize = 1 << 20;

// Frame tags (the first wire byte).
pub(crate) const TAG_EVALUATE: u8 = b'Q';
pub(crate) const TAG_SHARDS: u8 = b'S';
pub(crate) const TAG_COMBINE: u8 = b'C';
pub(crate) const TAG_SIGN_HANDLE: u8 = b'H';
pub(crate) const TAG_SIGN_ENTRY: u8 = b'N';
const TAG_COMBINED: u8 = b'R';
const TAG_FAILED: u8 = b'E';

/// An OPRF wire frame. Layout: `tag(u8) ‖ rid(u64) ‖ [variant fields]`. Every `Point`
/// is compressed on write and **subgroup-checked on read** (the commonware `Point`
/// codec *is* the S2 validation), and each point vector is `RangeCfg`-bounded — so no
/// hand-rolled offset math. `rid` is fixed-width at a known offset, so [`peek_tag_rid`]
/// can route a frame by `rid` without decoding its (possibly large) point vector.
#[derive(Debug)]
pub(crate) enum Frame {
    /// `"Q"` caller → node: blinded points to evaluate for `(epoch, generation)`. Raw
    /// (undecoded) bytes, so the node decodes + subgroup-checks them in parallel, not in the
    /// codec. The gateway pins one reshare generation per round (its `Y_i` polynomial).
    Evaluate {
        rid: u64,
        epoch: u32,
        generation: u32,
        points: Vec<PointBytes>,
    },
    /// `"H"` caller → node: sign the seal handle of the batch cursor `ctx` under
    /// `(epoch, generation)`.
    ///
    /// What travels is the **cursor**, not a point and not a message. The signing node looks
    /// `ctx` up in its OWN finalized seal state, rebuilds the handle message from the record
    /// it finds (plus the frame's epoch, which is the epoch it signs under), hashes that under
    /// [`FpSuite::DST_SEAL`](fp_core::FpSuite::DST_SEAL) and answers `[s_i]·H_seal(m)`.
    ///
    /// That is the seal path's whole trust argument, and it is why the message is not on the
    /// wire: a node that signed a caller-supplied message would be an oracle for a committee
    /// signature over any bytes shaped like a handle — including a batch that was never
    /// sealed, or one sealed with different contents. Carrying only the cursor means **a peer
    /// can obtain a partial only over a statement the signer's own state establishes**.
    ///
    /// The reply is an ordinary `"S"` [`Frame::Shards`] carrying exactly one shard: it *is*
    /// a shard on the same polynomial, verified against the same `Y_{e,i}` on the same
    /// gather path, so a separate reply variant would only duplicate the collect loop. A node
    /// with no record for `(ctx, pool_epoch, seal_id)`, or asked to sign with a share other
    /// than the pool epoch's (`epoch != pool_epoch` — a pool is certified under its own
    /// epoch's key alone), simply does not reply, exactly as a node without the share does
    /// not. `pool_epoch` names which of the cursor's seals: a cursor is sealed once per claim
    /// pool. `seal_id` names which attempt at it: attempts coexist, each with its own handle.
    /// Neither lets the caller choose the message — the signer still rebuilds it from the
    /// record its own state holds under those names.
    SignHandle {
        rid: u64,
        epoch: u32,
        generation: u32,
        ctx: [u8; 32],
        pool_epoch: u32,
        seal_id: [u8; 32],
    },
    /// `"N"` caller → node: sign the canonical directory entry of epoch `target` with the
    /// `(epoch, generation)` share — the epoch `e−1` committee certifying epoch `e`.
    ///
    /// The same rule as `"H"`: only the epoch NUMBER travels. The signing node reads the
    /// entry from its own finalized directory, hashes its digest under `DST_SEAL` and answers
    /// `[s_i]·H_seal(digest)`; a node whose directory holds no entry for `target` does not
    /// reply. So a peer can never obtain a partial over an entry the signer's consensus state
    /// did not produce — the one property that makes the chain a committee statement.
    SignEntry {
        rid: u64,
        epoch: u32,
        generation: u32,
        target: u32,
    },
    /// `"S"` node → gateway: this node's shards for the requested `generation`, raw
    /// (undecoded) bytes so the gateway decodes + subgroup-checks them in parallel. Its share
    /// index is authenticated by the p2p sender, so the wire `node_id` is only advisory; the
    /// `generation` echo lets the gateway reject a wrong-polynomial reply.
    Shards {
        rid: u64,
        node_id: u32,
        generation: u32,
        shards: Vec<PointBytes>,
    },
    /// `"C"` client → gateway: blinded batch to combine for `epoch`.
    Combine {
        rid: u64,
        epoch: u32,
        points: Vec<Point<Suite>>,
    },
    /// `"R"` gateway → client: the combined `σ_j = [k_e]B_j`.
    Combined { rid: u64, sigmas: Vec<Point<Suite>> },
    /// `"E"` gateway → client: the round could not gather a quorum.
    Failed { rid: u64 },
}

impl Write for Frame {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Frame::Evaluate {
                rid,
                epoch,
                generation,
                points,
            } => {
                TAG_EVALUATE.write(buf);
                rid.write(buf);
                epoch.write(buf);
                generation.write(buf);
                points.write(buf);
            }
            Frame::SignHandle {
                rid,
                epoch,
                generation,
                ctx,
                pool_epoch,
                seal_id,
            } => {
                TAG_SIGN_HANDLE.write(buf);
                rid.write(buf);
                epoch.write(buf);
                generation.write(buf);
                ctx.write(buf);
                pool_epoch.write(buf);
                seal_id.write(buf);
            }
            Frame::SignEntry {
                rid,
                epoch,
                generation,
                target,
            } => {
                TAG_SIGN_ENTRY.write(buf);
                rid.write(buf);
                epoch.write(buf);
                generation.write(buf);
                target.write(buf);
            }
            Frame::Shards {
                rid,
                node_id,
                generation,
                shards,
            } => {
                TAG_SHARDS.write(buf);
                rid.write(buf);
                node_id.write(buf);
                generation.write(buf);
                shards.write(buf);
            }
            Frame::Combine { rid, epoch, points } => {
                TAG_COMBINE.write(buf);
                rid.write(buf);
                epoch.write(buf);
                points.write(buf);
            }
            Frame::Combined { rid, sigmas } => {
                TAG_COMBINED.write(buf);
                rid.write(buf);
                sigmas.write(buf);
            }
            Frame::Failed { rid } => {
                TAG_FAILED.write(buf);
                rid.write(buf);
            }
        }
    }
}

impl EncodeSize for Frame {
    fn encode_size(&self) -> usize {
        1 + match self {
            Frame::Evaluate {
                rid,
                epoch,
                generation,
                points,
            } => {
                rid.encode_size()
                    + epoch.encode_size()
                    + generation.encode_size()
                    + points.encode_size()
            }
            Frame::SignHandle {
                rid,
                epoch,
                generation,
                ctx,
                pool_epoch,
                seal_id,
            } => {
                rid.encode_size()
                    + epoch.encode_size()
                    + generation.encode_size()
                    + ctx.encode_size()
                    + pool_epoch.encode_size()
                    + seal_id.encode_size()
            }
            Frame::SignEntry {
                rid,
                epoch,
                generation,
                target,
            } => {
                rid.encode_size()
                    + epoch.encode_size()
                    + generation.encode_size()
                    + target.encode_size()
            }
            Frame::Shards {
                rid,
                node_id,
                generation,
                shards,
            } => {
                rid.encode_size()
                    + node_id.encode_size()
                    + generation.encode_size()
                    + shards.encode_size()
            }
            Frame::Combine { rid, epoch, points } => {
                rid.encode_size() + epoch.encode_size() + points.encode_size()
            }
            Frame::Combined { rid, sigmas } => rid.encode_size() + sigmas.encode_size(),
            Frame::Failed { rid } => rid.encode_size(),
        }
    }
}

impl Read for Frame {
    type Cfg = ();
    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let tag = u8::read(buf)?;
        let rid = u64::read(buf)?;
        let points_cfg = (RangeCfg::from(0..=MAX_POINTS), ());
        Ok(match tag {
            TAG_EVALUATE => Frame::Evaluate {
                rid,
                epoch: u32::read(buf)?,
                generation: u32::read(buf)?,
                points: Vec::read_cfg(buf, &points_cfg)?,
            },
            TAG_SIGN_HANDLE => Frame::SignHandle {
                rid,
                epoch: u32::read(buf)?,
                generation: u32::read(buf)?,
                ctx: <[u8; 32]>::read(buf)?,
                pool_epoch: u32::read(buf)?,
                seal_id: <[u8; 32]>::read(buf)?,
            },
            TAG_SIGN_ENTRY => Frame::SignEntry {
                rid,
                epoch: u32::read(buf)?,
                generation: u32::read(buf)?,
                target: u32::read(buf)?,
            },
            TAG_SHARDS => Frame::Shards {
                rid,
                node_id: u32::read(buf)?,
                generation: u32::read(buf)?,
                shards: Vec::read_cfg(buf, &points_cfg)?,
            },
            TAG_COMBINE => Frame::Combine {
                rid,
                epoch: u32::read(buf)?,
                points: Vec::read_cfg(buf, &points_cfg)?,
            },
            TAG_COMBINED => Frame::Combined {
                rid,
                sigmas: Vec::read_cfg(buf, &points_cfg)?,
            },
            TAG_FAILED => Frame::Failed { rid },
            _ => return Err(CodecError::Invalid("fp_p2p::Frame", "unknown frame tag")),
        })
    }
}

/// Cheaply read a frame's `(tag, rid)` without decoding its points — for routing an
/// `"S"`/`"C"` frame to the right in-flight round. `rid` is fixed-width right after the
/// 1-byte tag (`u64` is fixed 8-byte BE in the commonware codec).
pub(crate) fn peek_tag_rid(bytes: &[u8]) -> Option<(u8, u64)> {
    let tag = *bytes.first()?;
    let rid = u64::from_be_bytes(bytes.get(1..9)?.try_into().ok()?);
    Some((tag, rid))
}

/// Cheaply read an `"Q"` (`Evaluate`), `"H"` (`SignHandle`) or `"N"` (`SignEntry`) frame's `(epoch, generation)`
/// without decoding its payload — so the merged Evaluate actor can look the share up **on its loop** and hand the
/// still-encoded frame to an offloaded task, never allocating the point vector on the actor.
/// Both fields are fixed-width BE `u32` right after `tag(1) ‖ rid(8)` (commonware's numeric
/// codec is fixed-width big-endian), matching [`Frame::write`]'s `Evaluate` layout. Returns
/// `None` if the buffer is too short; the caller must have already confirmed the tag is
/// [`TAG_EVALUATE`], [`TAG_SIGN_HANDLE`] or [`TAG_SIGN_ENTRY`] — the offsets are
/// variant-specific, and those variants share this `tag ‖ rid ‖ epoch ‖ generation` prefix by
/// construction.
pub(crate) fn peek_eval_header(bytes: &[u8]) -> Option<(u32, u32)> {
    let epoch = u32::from_be_bytes(bytes.get(9..13)?.try_into().ok()?);
    let generation = u32::from_be_bytes(bytes.get(13..17)?.try_into().ok()?);
    Some((epoch, generation))
}

/// Cheaply read a `"C"` (`Combine`) frame's `epoch` without decoding its points. Unlike the
/// `Evaluate`/`Shards` frames — whose points ride as raw `PointBytes` and are decoded in
/// parallel off the loop — `Combine.points` is a `Vec<Point<Suite>>`, so **decoding it
/// subgroup-checks every point serially**. A peer controls that vector's length, so the merged
/// actor must not decode on its routing loop; it peeks the epoch here, does its O(1) round
/// bookkeeping, and hands the still-encoded frame to the spawned round task. `epoch` sits at the
/// same fixed offset as [`peek_eval_header`]'s (`tag(1) ‖ rid(8)`), per [`Frame::write`]'s
/// `Combine` layout. The caller must have already confirmed the tag is [`TAG_COMBINE`].
pub(crate) fn peek_combine_epoch(bytes: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(bytes.get(9..13)?.try_into().ok()?))
}

/// Compress a blinded point to its raw wire bytes (for the `Evaluate` frame).
pub(crate) fn compress_point(p: &Point<Suite>) -> PointBytes {
    Suite::compress(p)
        .try_into()
        .expect("G1 compresses to POINT_LEN bytes")
}

/// Decode raw compressed point bytes → Points, each S2-subgroup-checked, in parallel.
/// Returns `None` if ANY point is malformed (so the caller drops the frame) — preserving
/// the rejection the codec did inline before shards were carried raw. Order-preserving;
/// small batches stay serial.
pub(crate) fn decode_points(raw: &[PointBytes]) -> Option<Vec<Point<Suite>>> {
    let decode_one = |b: &PointBytes| <Point<Suite>>::decode(b.as_ref()).ok();
    let decoded: Vec<Option<Point<Suite>>> = if raw.len() < fp_core::OPRF_PARALLEL_THRESHOLD {
        raw.iter().map(decode_one).collect()
    } else {
        fp_core::oprf_pool().map_collect_vec(raw.iter(), decode_one)
    };
    decoded.into_iter().collect()
}
