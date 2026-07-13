//! `LoaderContext` — the per-batch start cursor, the FS dedup discriminator.
//!
//! A fixed **32-byte opaque** value the BDP supplies on every `Claim`/`Seal`. The
//! FS treats it purely as an equality token (spec `FR-6`/`FR-7`): two claims of the
//! same `(fs_epoch, F)` under the *same* `loader_context` are the same claim
//! (idempotent `ok`); under a *different* one they collide (duplicate). The FS
//! **never interprets its bytes** — ownership derivation (`sraOf`) is entirely L2's
//! concern (there is no EVM / ownership logic in the FS). Its exact 32-byte layout
//! is a cross-repo wire contract (BDP ↔ FS ↔ TP ↔ L2) owned by the BDP; here it is
//! opaque, which is all dedup needs.

use commonware_codec::{FixedSize, Read, ReadExt, Write};

/// Length, in bytes, of a `loader_context` and of a fingerprint `F`.
pub(crate) const CONTEXT_LEN: usize = 32;

/// A per-batch start cursor: a fixed 32-byte opaque dedup discriminator.
///
/// Ordering/equality/hash are over the raw bytes, so it is a deterministic
/// `BTreeMap` key (no host-endian or pointer identity leaks into state).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct LoaderContext(pub [u8; CONTEXT_LEN]);

impl LoaderContext {
    /// Wrap 32 raw cursor bytes.
    pub const fn new(bytes: [u8; CONTEXT_LEN]) -> Self {
        Self(bytes)
    }

    /// The raw 32 bytes.
    pub const fn as_bytes(&self) -> &[u8; CONTEXT_LEN] {
        &self.0
    }
}

impl From<[u8; CONTEXT_LEN]> for LoaderContext {
    fn from(bytes: [u8; CONTEXT_LEN]) -> Self {
        Self(bytes)
    }
}

// Fixed 32-byte codec (no length prefix), matching the repo's big-endian,
// fixed-layout wire convention. `FixedSize` gives `EncodeSize`/`Encode`/`Codec`
// for free (blanket impls in commonware-codec).
impl Write for LoaderContext {
    fn write(&self, buf: &mut impl bytes::BufMut) {
        self.0.write(buf);
    }
}

impl Read for LoaderContext {
    type Cfg = ();
    fn read_cfg(buf: &mut impl bytes::Buf, _: &()) -> Result<Self, commonware_codec::Error> {
        Ok(Self(<[u8; CONTEXT_LEN]>::read(buf)?))
    }
}

impl FixedSize for LoaderContext {
    const SIZE: usize = CONTEXT_LEN;
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::{DecodeExt, Encode};

    #[test]
    fn codec_round_trip_and_size() {
        let ctx = LoaderContext::new([7u8; 32]);
        let bytes = ctx.encode();
        assert_eq!(bytes.len(), LoaderContext::SIZE);
        assert_eq!(LoaderContext::decode(bytes).unwrap(), ctx);
    }

    #[test]
    fn ordering_is_byte_lexicographic() {
        let a = LoaderContext::new([0u8; 32]);
        let mut hi = [0u8; 32];
        hi[0] = 1;
        let b = LoaderContext::new(hi);
        assert!(a < b);
    }
}
