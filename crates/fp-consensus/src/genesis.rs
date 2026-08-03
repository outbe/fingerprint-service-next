//! Genesis construction for the unified FS chain: the deterministic height-0 anchor block
//! whose digest is the Simplex/marshal floor.

use commonware_consensus::simplex::types::Context as SimplexContext;
use commonware_consensus::types::{Epoch, Height, Round, View};
use commonware_cryptography::ed25519::PrivateKey;
use commonware_cryptography::{Hasher, Sha256, Signer as _};

use fp_core::FpSuite;

use crate::block::FsBlock;
use crate::engine::{FsBlk, FsContext};

/// The fixed, deterministic consensus context embedded in the genesis anchor block. Any
/// fixed value works (the genesis is never proposed/verified), but it must be identical on
/// every node so the genesis digest — the Simplex/marshal floor — matches.
pub(crate) fn fs_genesis_context() -> FsContext {
    let mut h = Sha256::new();
    h.update(b"PSO-FP-fs-genesis-parent");
    let parent = h.finalize();
    SimplexContext {
        round: Round::new(Epoch::new(0), View::zero()),
        leader: PrivateKey::from_seed(0).public_key(),
        parent: (View::zero(), parent),
    }
}

/// The height-0 genesis anchor block (empty; a fixed sentinel parent). Its digest is the
/// Simplex/marshal floor. Deterministic across nodes.
pub fn fs_genesis_block<S: FpSuite>() -> FsBlk<S> {
    let context = fs_genesis_context();
    let parent = context.parent.1;
    FsBlock::new::<Sha256>(context, parent, Height::new(0), Vec::new())
}
