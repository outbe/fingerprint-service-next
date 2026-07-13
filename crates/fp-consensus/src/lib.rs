//! # fp-consensus — the unified FS consensus plane
//!
//! One always-on commonware Simplex + `marshal` engine per node that totally-orders the
//! **union command set** — the DKG-agreement + epoch lifecycle (`AgreeQualifiedLogs` /
//! `Finalize` / `DestructionAck`) and the dedup mutations (`ClaimBatch` / `Seal` / `Evict`)
//! — driving one [`FsState`](fp_state::fs::FsState). See `docs/unified-plane-architecture.md`.
//!
//! - [`block`] — the inline-command consensus block [`FsBlock`](block::FsBlock).
//! - [`marshal`] — the [`FsStore`](marshal::FsStore) actor + [`FsHandle`](marshal::FsHandle)
//!   + [`FsEngine`](marshal::FsEngine) (`Deferred`/`Marshaled` + Simplex + marshal + broadcast + backfill).
//! - [`agreement`] — the consensus-backed [`DkgAgreement`](fp_state::management::DkgAgreement)
//!   ([`FsConsensusAgreement`](agreement::FsConsensusAgreement)) over the one log.
//! - [`reshare`] — the **proactive-reshare driver** (Stage 5): drives generation `g+1` at each
//!   `R`-block boundary (same `k_e`/`PK_e`/`F`, refreshed shares) over the one always-on engine.

pub mod agreement;
pub mod block;
pub mod marshal;
pub mod reshare;
