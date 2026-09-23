//! Live **unified FS-plane** consensus (step 2 of the plane unification,
//! `docs/unified-plane-architecture.md`): the commonware `Application` extension + the
//! `marshal` subsystem over the union command set, carrying [`FsCommand`](fp_state::fs::FsCommand)
//! / [`FsState`](fp_state::fs::FsState) / [`FsBlock`](crate::block::FsBlock).
//!
//! - [`FsStore`] is the **front actor** ([`actor`]): it owns the pending mempool + the sync
//!   claim/seal waiters and routes every state touch to the
//!   [`FsApplier`](applier::FsApplier) task — the sole owner of the unified
//!   [`FsState`](fp_state::fs::FsState) (the mgmt directory + the dedup freezer store). No
//!   `Arc<Mutex>`.
//! - [`FsMailbox`] is the cloneable mailbox ([`ingress`]): the Simplex
//!   [`Application`](commonware_consensus::Application) + the marshal
//!   [`Reporter`](commonware_consensus::Reporter), plus submit/claim/seal/agree/query for
//!   the gRPC backend and the DKG agreement seam.
//! - [`policy`] is the block-budget + idle-pace policy the leader's `Build` applies.
//! - [`FsEngine`](crate::engine::FsEngine) assembles this subsystem with the marshal/Simplex
//!   stack (see [`crate::engine`]) and spawns the applier as its last listed handle.
//!
//! `FsCommand` is not `Eq`/`Hash`/`PartialEq` (its `Sharing`/`QualifiedLogs` payloads
//! aren't), so — unlike the dedup store — the mempool and the sync-reply waiters are keyed
//! by a **command-id** = `sha256(encode(cmd))` rather than by the command value.
//!
//! ## Finalized-block fan-out
//!
//! Everything downstream of finalization rides one chain: Simplex reports activity into the
//! `Reporters` fan-out (the marshal mailbox is the one real sink; wired in
//! [`FsEngine::new`](crate::engine::FsEngine::new)) → marshal delivers each finalized block
//! as `Update::Block` → [`FsMailbox`]'s `Reporter` impl forwards it as
//! [`FsStoreMessage::Apply`] → the [`FsStore`] front actor prunes the block's commands from
//! the mempool and hands the block to the [`ApplierMailbox`](applier::ApplierMailbox) → the
//! [`FsApplier`](applier::FsApplier) applies it through [`FsState`](fp_state::fs::FsState),
//! acks marshal once durable, and reports [`ApplyDone`](applier::ApplyDone) back → the front
//! resolves the sync claim/seal waiters and pings the applied-height subscribers. Four
//! external subscriber classes ride those pings: the DKG-agreement poller
//! ([`FsConsensusAgreement`](crate::agreement::FsConsensusAgreement)`::agree`), the keyring
//! driver ([`KeyringDriver`](crate::keyring::KeyringDriver)), and node-full's
//! directory-refresh feed + keyring lifecycle bridge (`bin/src/bin/node-full.rs`).

pub mod actor;
pub mod applier;
pub mod ingress;
pub mod policy;

pub use actor::FsStore;
pub use ingress::{FsMailbox, FsStoreMessage, FsSubmitError};

use commonware_codec::Encode;
use commonware_cryptography::sha256::Digest;
use commonware_cryptography::{Hasher, Sha256};
use fp_core::FpSuite;
use fp_state::fs::FsCommand;

/// A pending/finalized command's identity: `sha256(encode(cmd))`. Keys the mempool and the
/// sync-reply waiters, since `FsCommand` is not `Hash`/`Eq`.
pub(crate) fn command_id<S: FpSuite>(cmd: &FsCommand<S>) -> Digest {
    // 2026.9: one-shot multi-part hash; same bytes as the old streaming form.
    Sha256::hash(&[&cmd.encode()])
}
