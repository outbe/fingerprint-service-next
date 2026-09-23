//! Genesis construction for the unified FS chain: the deterministic height-0 anchor block
//! whose digest is the Simplex/marshal floor.
//!
//! The genesis digest is also the **calendar gate** (`docs/consensus-time.md` §9): the
//! deployment [`Calendar`] (`genesis_secs`, `day_secs`) and the timestamp drift bound are
//! folded into the sentinel-parent preimage, so a node running a divergent calendar
//! configuration computes a different floor and is rejected at the consensus seam instead
//! of joining and silently diverging at the first rollover or eviction.

use commonware_consensus::simplex::types::Context as SimplexContext;
use commonware_consensus::types::{Epoch, Height, Round, View};
use commonware_cryptography::ed25519::PrivateKey;
use commonware_cryptography::{Hasher, Sha256, Signer as _};

use fp_canonical::Calendar;
use fp_core::FpSuite;

use crate::block::{FsBlock, MAX_AHEAD_DRIFT_SECS};
use crate::engine::{FsBlk, FsContext};

/// The fixed, deterministic consensus context embedded in the genesis anchor block. Any
/// fixed value works (the genesis is never proposed/verified), but it must be identical on
/// every node so the genesis digest — the Simplex/marshal floor — matches. The calendar
/// parameters are part of the preimage on purpose (see the module doc).
pub(crate) fn fs_genesis_context(calendar: &Calendar) -> FsContext {
    // 2026.9: one-shot multi-part hash. Same concatenation, so the genesis digest —
    // which every node must agree on — is unchanged.
    let parent = Sha256::hash(&[
        b"PSO-FP-fs-genesis-parent",
        &calendar.genesis_secs.to_be_bytes(),
        &calendar.day_secs.to_be_bytes(),
        &MAX_AHEAD_DRIFT_SECS.to_be_bytes(),
    ]);
    SimplexContext {
        round: Round::new(Epoch::new(0), View::zero()),
        leader: PrivateKey::from_seed(0).public_key(),
        parent: (View::zero(), parent),
    }
}

/// The height-0 genesis anchor block (empty; a calendar-bound sentinel parent). Its digest
/// is the Simplex/marshal floor. Deterministic across nodes sharing the same [`Calendar`].
/// The genesis timestamp is `genesis_secs` itself, so verify rule 1 (`ts >= parent.ts`)
/// transitively enforces `ts >= genesis_secs` on every descendant.
pub fn fs_genesis_block<S: FpSuite>(calendar: &Calendar) -> FsBlk<S> {
    let context = fs_genesis_context(calendar);
    let parent = context.parent.1;
    FsBlock::new::<Sha256>(
        context,
        parent,
        Height::new(0),
        calendar.genesis_secs,
        Vec::new(),
    )
}
