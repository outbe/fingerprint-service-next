//! Persistent record types: the dedup-store value (plus the sealed-batch record,
//! re-exported from its Phase-6 home in [`fp_types::dedup`]).
//!
//! Both are fixed-layout, big-endian, codec-serializable (they are `freezer`
//! values). **Neither contains `C`, `ρ`, or any amount plaintext** — only the
//! opaque BDP-attested commitments the FS is allowed to hold (`SEC-2`/`T-9`).
//! [`SealRecord`] doubles as caller-facing vocabulary (fp-grpc returns it), so it
//! lives in fp-types; [`DedupValue`] is a pure storage detail and stays here.

use commonware_codec::{Error as CodecError, FixedSize, Read, ReadExt, Write};

use fp_types::dedup::LoaderContext;
// Re-exported at its pre-Phase-6 path: `SealRecord` moved to `fp_types::dedup` so
// transport crates can name it without fp-state's storage cone.
pub use fp_types::dedup::{SealCertificate, SealRecord, SealState};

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
    /// Status bits (claimed; never spent — spend is Outbe's fact).
    pub flags: u8,
}

impl DedupValue {
    /// A freshly-claimed value under `ctx` at `submit_height`.
    pub const fn claimed(ctx: LoaderContext, submit_height: u64) -> Self {
        Self {
            ctx,
            submit_height,
            flags: FLAG_CLAIMED,
        }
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
    fn read_cfg(buf: &mut impl commonware_codec::Buf, _: &()) -> Result<Self, CodecError> {
        let ctx = LoaderContext::read(buf)?;
        let submit_height = u64::read(buf)?;
        let flags = u8::read(buf)?;
        Ok(Self {
            ctx,
            submit_height,
            flags,
        })
    }
}

impl FixedSize for DedupValue {
    const SIZE: usize = LoaderContext::SIZE + 8 + 1;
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
}
