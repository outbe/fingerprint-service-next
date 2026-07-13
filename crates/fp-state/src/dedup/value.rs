//! Persistent record types: the dedup-store value and the sealed-batch record.
//!
//! Both are fixed-layout, big-endian, codec-serializable (they are `freezer`
//! values). **Neither contains `C`, `ρ`, or any amount plaintext** — only the
//! opaque BDP-attested commitments the FS is allowed to hold (`SEC-2`/`T-9`).

use commonware_codec::{Error as CodecError, FixedSize, Read, ReadExt, Write};

use super::context::LoaderContext;

/// Bit: the fingerprint is claimed (present in the dedup set).
const FLAG_CLAIMED: u8 = 0b0000_0001;

/// The value stored for a claimed fingerprint (`ST-4`): `loader_context ‖
/// submit_height ‖ flags`. Exactly 41 bytes; no `leafBody`, no `C`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DedupValue {
    /// The batch cursor `F` was first claimed under (the dedup discriminator).
    pub ctx: LoaderContext,
    /// The finalized FS block height at which the claim was applied.
    pub submit_height: u64,
    /// Status bits (claimed; never spent — spend is L2's fact).
    pub flags: u8,
}

impl DedupValue {
    /// A freshly-claimed value under `ctx` at `submit_height`.
    pub const fn claimed(ctx: LoaderContext, submit_height: u64) -> Self {
        Self { ctx, submit_height, flags: FLAG_CLAIMED }
    }
}

impl Write for DedupValue {
    fn write(&self, buf: &mut impl bytes::BufMut) {
        self.ctx.write(buf);
        self.submit_height.write(buf);
        self.flags.write(buf);
    }
}

impl Read for DedupValue {
    type Cfg = ();
    fn read_cfg(buf: &mut impl bytes::Buf, _: &()) -> Result<Self, CodecError> {
        let ctx = LoaderContext::read(buf)?;
        let submit_height = u64::read(buf)?;
        let flags = u8::read(buf)?;
        Ok(Self { ctx, submit_height, flags })
    }
}

impl FixedSize for DedupValue {
    const SIZE: usize = LoaderContext::SIZE + 8 + 1;
}

/// A sealed-batch record (`FR-3`): the BDP-attested aggregates plus the height the
/// seal finalized at. Stored opaquely — the FS cannot recompute `cfold`/`total_c`
/// (it has no `C`). The sealed *handle* L2 reads is `(ctx, this record)`; the
/// threshold attestation is the FS block's finalization certificate (FS = the
/// validators), not a separate signature.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SealRecord {
    /// BDP-attested chained fold over the batch's records.
    pub cfold: [u8; 32],
    /// BDP-attested `ΣC` (opaque commitment).
    pub total_c: [u8; 32],
    /// BDP-attested record count.
    pub count: u64,
    /// The finalized FS block height the seal was applied at.
    pub applied_height: u64,
}

impl Write for SealRecord {
    fn write(&self, buf: &mut impl bytes::BufMut) {
        self.cfold.write(buf);
        self.total_c.write(buf);
        self.count.write(buf);
        self.applied_height.write(buf);
    }
}

impl Read for SealRecord {
    type Cfg = ();
    fn read_cfg(buf: &mut impl bytes::Buf, _: &()) -> Result<Self, CodecError> {
        let cfold = <[u8; 32]>::read(buf)?;
        let total_c = <[u8; 32]>::read(buf)?;
        let count = u64::read(buf)?;
        let applied_height = u64::read(buf)?;
        Ok(Self { cfold, total_c, count, applied_height })
    }
}

impl FixedSize for SealRecord {
    const SIZE: usize = 32 + 32 + 8 + 8;
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::{DecodeExt, Encode};

    #[test]
    fn dedup_value_round_trips() {
        let v = DedupValue::claimed(LoaderContext::new([3; 32]), 7);
        assert_eq!(v.encode().len(), DedupValue::SIZE);
        assert_eq!(DedupValue::decode(v.encode()).unwrap(), v);
    }

    #[test]
    fn seal_record_round_trips() {
        let r = SealRecord { cfold: [1; 32], total_c: [2; 32], count: 9, applied_height: 100 };
        assert_eq!(r.encode().len(), SealRecord::SIZE);
        assert_eq!(SealRecord::decode(r.encode()).unwrap(), r);
    }
}
