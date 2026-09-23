//! [`FsBlock`] — the UNIFIED FS consensus block (step 2 of the plane unification,
//! `docs/unified-plane-architecture.md`): `FsCommand`s carried **inline** so they
//! disseminate over the wire, over the union command set.
//!
//! `FsCommand` is not `Eq`/`Debug` (its `Sharing`/`QualifiedLogs` payloads aren't). Verified
//! against the marshal: `Block: Codec + Digestible + Heightable + Send + Sync + 'static`
//! and the marshal needs only `Block + Clone` — never `Eq`/`Debug` — so this block satisfies
//! it. A manual `Clone` keeps the suite marker `S` free of a `Clone` bound.

use bytes::{Buf, BufMut};
use commonware_codec::{EncodeSize, Error as CodecError, RangeCfg, Read, ReadExt, Write};
use commonware_consensus::types::Height;
use commonware_consensus::{Block, CertifiableBlock, Heightable};
use commonware_cryptography::{Digest, Digestible, Hasher};

use fp_core::FpSuite;
use fp_state::dedup::MAX_CLAIMS_PER_BATCH;
use fp_state::fs::FsCommand;

/// Decode bound on the number of commands inline in one block (DoS guard on a malicious
/// frame). One command may itself be a large `ClaimBatch`; this bounds the *count* of
/// commands, each independently bounded by `MAX_CLAIMS_PER_BATCH`.
pub const MAX_COMMANDS_PER_BLOCK: usize = MAX_CLAIMS_PER_BATCH;

/// How far ahead of a verifier's wall clock a proposed block's [`FsBlock::timestamp_secs`]
/// may run (verify rule 2, `docs/consensus-time.md` §3.3): ≈ 2× the Simplex certification
/// timeout. A 2f+1 quorum contains ≥ f+1 honest verifiers each enforcing this against
/// their own clock, so a finalized timestamp can never run more than `δ + honest clock
/// skew` ahead of real time — and the bias never compounds, because every block is
/// re-bounded against live clocks. Assumes NTP-disciplined validator hosts: a clock more
/// than ~δ fast starts rejecting honest proposals. Consensus-binding (folded into the
/// genesis digest): all nodes of a deployment must share it.
pub const MAX_AHEAD_DRIFT_SECS: u64 = 5;

/// A unified FS consensus block carrying its [`FsCommand`]s **inline**. `C` is the
/// consensus context retained for [`CertifiableBlock`] (`()` in practice).
pub struct FsBlock<S: FpSuite, D: Digest, C> {
    /// The consensus context used when proposed.
    pub context: C,
    /// The parent block's digest.
    pub parent: D,
    /// Height in the FS chain.
    pub height: Height,
    /// Leader-stamped Unix seconds; the consensus clock (`docs/consensus-time.md`).
    /// Monotone non-decreasing along the chain, bounded ahead of wall time by verify.
    pub timestamp_secs: u64,
    /// The commands this block orders.
    pub commands: Vec<FsCommand<S>>,
    /// Pre-computed digest (binds all fields).
    digest: D,
}

// Manual `Clone` so the suite marker `S` need not be `Clone` (`FsCommand` is).
impl<S: FpSuite, D: Digest, C: Clone> Clone for FsBlock<S, D, C> {
    fn clone(&self) -> Self {
        Self {
            context: self.context.clone(),
            parent: self.parent,
            height: self.height,
            timestamp_secs: self.timestamp_secs,
            commands: self.commands.clone(),
            digest: self.digest,
        }
    }
}

impl<S: FpSuite, D: Digest, C: commonware_codec::Codec> FsBlock<S, D, C> {
    fn compute_digest<H: Hasher<Digest = D>>(
        context: &C,
        parent: &D,
        height: Height,
        timestamp_secs: u64,
        commands: &[FsCommand<S>],
    ) -> D {
        use commonware_codec::Encode;
        // commonware 2026.9 dropped `Hasher::new`; `Hasher: Default` and `finalize`
        // returns the reset hasher with the digest. The bytes hashed are unchanged.
        let mut hasher = H::default();
        hasher.update(parent);
        hasher.update(&height.get().to_be_bytes());
        hasher.update(&timestamp_secs.to_be_bytes());
        hasher.update(&context.encode());
        hasher.update(&(commands.len() as u64).to_be_bytes());
        for c in commands {
            hasher.update(&c.encode());
        }
        hasher.finalize().1
    }

    /// Build a block, computing its digest with hasher `H`.
    pub fn new<H: Hasher<Digest = D>>(
        context: C,
        parent: D,
        height: Height,
        timestamp_secs: u64,
        commands: Vec<FsCommand<S>>,
    ) -> Self {
        let digest =
            Self::compute_digest::<H>(&context, &parent, height, timestamp_secs, &commands);
        Self {
            context,
            parent,
            height,
            timestamp_secs,
            commands,
            digest,
        }
    }
}

impl<S: FpSuite, D: Digest, C: Write> Write for FsBlock<S, D, C> {
    fn write(&self, w: &mut impl BufMut) {
        self.context.write(w);
        self.parent.write(w);
        self.height.write(w);
        self.timestamp_secs.write(w);
        self.commands.write(w);
        self.digest.write(w);
    }
}

impl<S: FpSuite, D: Digest, C: Read<Cfg = ()>> Read for FsBlock<S, D, C> {
    type Cfg = ();
    fn read_cfg(r: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let context = C::read(r)?;
        let parent = D::read(r)?;
        let height = Height::read(r)?;
        let timestamp_secs = u64::read(r)?;
        let range: RangeCfg<usize> = (0..=MAX_COMMANDS_PER_BLOCK).into();
        let commands = Vec::<FsCommand<S>>::read_cfg(r, &(range, ()))?;
        let digest = D::read(r)?;
        Ok(Self {
            context,
            parent,
            height,
            timestamp_secs,
            commands,
            digest,
        })
    }
}

impl<S: FpSuite, D: Digest, C: EncodeSize> EncodeSize for FsBlock<S, D, C> {
    fn encode_size(&self) -> usize {
        self.context.encode_size()
            + self.parent.encode_size()
            + self.height.encode_size()
            + self.timestamp_secs.encode_size()
            + self.commands.encode_size()
            + self.digest.encode_size()
    }
}

impl<S: FpSuite, D: Digest, C: Clone + Send + Sync + 'static> Digestible for FsBlock<S, D, C> {
    type Digest = D;
    fn digest(&self) -> D {
        self.digest
    }
}

impl<S: FpSuite, D: Digest, C: Clone + Send + Sync + 'static> Heightable for FsBlock<S, D, C> {
    fn height(&self) -> Height {
        self.height
    }
}

impl<
        S: FpSuite,
        D: Digest,
        C: commonware_codec::Codec<Cfg = ()> + Clone + Send + Sync + 'static,
    > Block for FsBlock<S, D, C>
{
    fn parent(&self) -> D {
        self.parent
    }
}

impl<
        S: FpSuite,
        D: Digest,
        C: commonware_codec::Codec<Cfg = ()> + Clone + Send + Sync + 'static,
    > CertifiableBlock for FsBlock<S, D, C>
{
    type Context = C;
    fn context(&self) -> C {
        self.context.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::{DecodeExt, Encode};
    use commonware_cryptography::sha256;
    use commonware_cryptography::Sha256;
    use fp_core::PsoFpV1;
    use fp_state::dedup::{ClaimEntry, LoaderContext};

    #[test]
    fn block_codec_round_trips_and_binds_commands() {
        let cmds: Vec<FsCommand<PsoFpV1>> = vec![FsCommand::ClaimBatch {
            fs_epoch: 7,
            claims: vec![ClaimEntry::new([1; 32], LoaderContext::new([9; 32]))],
        }];
        let parent = Sha256::hash(&[b"parent"]);
        // commonware-codec 2026.9 dropped its `()` impl, so the context this round-trips
        // through is the real one rather than the unit placeholder.
        let context = crate::genesis::fs_genesis_context(&fp_canonical::Calendar::new(0, 86_400));
        let block = FsBlock::<PsoFpV1, _, _>::new::<Sha256>(
            context.clone(),
            parent,
            Height::new(1),
            1_700_000_000,
            cmds,
        );

        // FsBlock/FsCommand have no `Eq`; round-trip is checked by re-encoding equality.
        let bytes = block.encode();
        let decoded =
            FsBlock::<PsoFpV1, sha256::Digest, crate::engine::FsContext>::decode(bytes.clone())
                .unwrap();
        assert_eq!(decoded.encode(), bytes, "round-trip not byte-stable");
        assert_eq!(decoded.commands.len(), 1);
        assert_eq!(decoded.height, Height::new(1));
        assert_eq!(decoded.timestamp_secs, 1_700_000_000);

        // A different command set yields a different digest (binds the payload).
        let empty = FsBlock::<PsoFpV1, _, _>::new::<Sha256>(
            context.clone(),
            parent,
            Height::new(1),
            1_700_000_000,
            Vec::new(),
        );
        assert_ne!(empty.digest(), block.digest());

        // A different timestamp yields a different digest (binds the clock).
        let later = FsBlock::<PsoFpV1, _, _>::new::<Sha256>(
            context.clone(),
            parent,
            Height::new(1),
            1_700_000_001,
            block.commands.clone(),
        );
        assert_ne!(later.digest(), block.digest());
    }
}
