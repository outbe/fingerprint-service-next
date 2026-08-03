//! # keyring — the per-epoch key lifecycle driver (rollover + proactive reshare)
//!
//! The generalization of the old single-epoch reshare driver: ONE driver owns the host's
//! whole **keyring** — a chain per served epoch — and drives every DKG round the keyring
//! ever needs at runtime:
//!
//! - **Rollover** (the epoch fix): at the first finalized height whose consensus day
//!   reaches `opens_day(e_next) - rollover_lead_days`, run a **fresh-key** DKG for the next
//!   settlement week (`k_{e+1}` is new — a rollover is a new key, never a reshare), submit
//!   its `Finalize`, install the share into the share ring, and publish the pinned view
//!   after a crossover grace. `rollover_lead_days = 0` is the kill switch.
//! - **Proactive reshare**: per epoch, every `R = reshare_interval_blocks` blocks measured
//!   from that epoch's own chain origin, reshare to generation `g+1` (same `k_e`/`PK_e`/`F`,
//!   refreshed shares) — the old driver's behavior, now origin-relative so concurrently
//!   served epochs each keep their own cadence.
//! - **Pruning**: a chain past its `expires_day` is dropped from the driver (the share
//!   erasure itself is the lifecycle bridge's job — verdicts drive S4; the driver merely
//!   stops driving rounds for a dead epoch).
//!
//! Every trigger is a **pure function of finalized height** through the
//! [`TimeAnchor`](fp_state::dedup::TimeAnchor) (never wall clock) — the pure trigger math
//! lives in [`schedule`] — so all nodes pick identical rounds in an identical order; round
//! numbers are the packed [`fp_types::key_round`]`(epoch, generation)` namespace (D1), so
//! concurrent epochs' rounds can never collide on the shared agreement log.
//!
//! ## How the DKG channel is supplied per round
//!
//! A ceremony ([`fp_p2p::Ceremony`]) consumes its `Receiver` for a single round (its internal
//! demux reader is torn down when the round returns). A recurring driver therefore owns ONE
//! dedicated persistent keyring p2p channel and hands each round a **fresh** receiver: a
//! persistent `keyring_reader` actor (owned by [`KeyringDkgChannel`], see [`channel`]) owns
//! the real receiver and forwards each message to the current round's inbox; a
//! [`RoundReceiver`] adapter (`commonware_p2p::Receiver`) drains that inbox. The `Sender` is
//! simply cloned per round (`LimitedSender: Clone`). This works identically on the real
//! `authenticated::lookup` network and the deterministic simulated network — the channel is
//! registered once, up front. [`KeyringDkgChannel`] is **public** because the boot path
//! reuses it: cold boot runs up to four serialized gen-0 DKGs (one per in-window epoch, D5)
//! over the one `DKG_CHANNEL` registration.
//!
//! ## Serialization + crypto placement (hardening)
//!
//! Only ONE round is ever in flight — rollover or reshare, at most one per applied-height
//! ping: the loop `await`s the round to completion before it will act on the next trigger.
//! The round's ceremony — BLS-heavy `Dealer::start` / `player.finalize` (Lagrange +
//! pairings) — is spawned `.shared(true)` onto the runtime's blocking pool, so it never
//! starves the cooperative OPRF `gather` + Simplex timers.
//!
//! ## Reliable + ordered rollout
//!
//! Both halves of a rollover/reshare land on the host's ONE Evaluate actor
//! ([`EvalMailbox`](fp_p2p::EvalMailbox)) — but they remain two distinct, ORDERED steps. A
//! new share reaches the share ring **reliably**
//! ([`EvalMailbox::install_generation`](fp_p2p::EvalMailbox::install_generation), whose
//! `Err` means the actor is gone — not the lossy, idempotent status verdicts), and only
//! then, after a crossover grace, does this host roll the `(epoch, generation)` its own
//! gathers PIN ([`EvalMailbox::install_view`](fp_p2p::EvalMailbox::install_view)). Never pin
//! before enough hosts can answer for it, or the pinned gather finds too few answerers.
//! `N ≥ 2` keeps the old generation serving throughout a reshare crossover; a rollover's new
//! epoch serves only from its `opens_day`, so its grace merely paces the pinned-view publish.

pub mod channel;
pub mod driver;
pub mod schedule;

pub use channel::{ChannelClosed, KeyringDkgChannel, RoundReceiver};
pub use driver::{KeyringDriver, KeyringParams};
