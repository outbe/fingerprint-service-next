//! # fp-consensus — the unified FS consensus plane
//!
//! One always-on commonware Simplex + `marshal` engine per node that totally-orders the
//! **union command set** — the DKG-agreement + epoch lifecycle (`AgreeQualifiedLogs` /
//! `Finalize` / `DestructionAck`) and the dedup mutations (`ClaimBatch` / `Seal` / `Evict`)
//! — driving one [`FsState`](fp_state::fs::FsState). See `docs/unified-plane-architecture.md`.
//!
//! - [`block`] — the inline-command consensus block [`FsBlock`](block::FsBlock).
//! - [`fs_store`] — the [`FsStore`](fs_store::FsStore) front actor + the
//!   [`FsMailbox`](fs_store::FsMailbox) ingress + the ordered
//!   [`FsApplier`](fs_store::applier::FsApplier) (sole state owner) + the block-budget /
//!   idle-pace [`policy`](fs_store::policy).
//! - [`engine`] — [`FsEngine`](engine::FsEngine)
//!   (`Deferred`/`Marshaled` + Simplex + marshal + broadcast + backfill).
//! - `rotation` — the per-epoch Simplex lifecycle: one consensus instance per
//!   `FixedEpocher` epoch over per-epoch muxed subchannels, rotated at each finalized
//!   boundary, with the backup-channel → `hint_finalized` catch-up for nodes that
//!   rejoin epochs late (unified-plane §5 step 7).
//! - [`genesis`] — the deterministic height-0 genesis anchor block.
//! - [`agreement`] — the consensus-backed [`DkgAgreement`](fp_state::management::DkgAgreement)
//!   ([`FsConsensusAgreement`](agreement::FsConsensusAgreement)) over the one log.
//! - [`keyring`] — the **per-epoch key lifecycle driver**: the gen-0 boot ceremonies
//!   (height-anchored, retryable, fail-safe — §6.1 boot-round unification), automatic epoch
//!   rollover (a fresh `k_{e+1}` DKG ahead of each week's `opens_day`), and the proactive
//!   reshare (generation `g+1` per `R`-block boundary, same `k_e`/`PK_e`/`F`), all over the
//!   one always-on engine.

pub mod agreement;
pub mod block;
pub mod engine;
pub mod fs_store;
pub mod genesis;
pub mod keyring;
mod rotation;

pub use engine::{FsBlk, FsEngine, FsEngineConfig, FsEngineTuning};
pub use fs_store::{FsMailbox, FsStore, FsStoreMessage, FsSubmitError};
pub use genesis::fs_genesis_block;
pub use keyring::{
    BootParams, DkgRound, EpochSigner, GenerationSink, KeyringDkgChannel, KeyringDriver,
    KeyringParams, RoundError, RoundOutput, RoundParams, SinkClosed, StrayFetchResponder,
};
