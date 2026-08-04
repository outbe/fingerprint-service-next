//! # keyring — the per-epoch key lifecycle driver (rollover + proactive reshare)
//!
//! The generalization of the old single-epoch reshare driver: ONE driver owns the host's
//! whole **keyring** — a chain per served epoch — and drives every DKG round the keyring
//! ever needs, from the gen-0 boot ceremonies on:
//!
//! - **Gen-0 boot rounds** (§6.1 boot-round unification): with [`BootParams`] supplied, the
//!   driver runs one serialized generation-0 DKG per in-window epoch
//!   ([`schedule::in_window_epochs`] of the genesis day) not already in the consensus
//!   directory ([`schedule::partition_boot_epochs`] — a recovered epoch is never re-DKG'd),
//!   then submits its gen-0 `Finalize`. Triggers are the driver's own start plus the
//!   applied-height pings — **height-anchored, never a wall-clock warmup** — and a failed
//!   attempt (a half-connected committee at cold boot) is **fail-safe**: WARN + retry on a
//!   later ping, at most one boot attempt per ping, interleaved so the recurring half below
//!   is never starved. A boot round refuses to propose a partial dealer set (the
//!   full-committee agreement gate), so a premature attempt cannot pin
//!   `key_round(epoch, 0)` against later retries.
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
//! registered once, up front. The driver owns **two** such channels: the recurring one over
//! the reshare registration, and — when [`BootParams`] is supplied — a boot one over the
//! `DKG_CHANNEL` registration, serving up to four serialized gen-0 rounds (one per
//! in-window epoch, D5). [`KeyringDkgChannel`] stays **public** for harnesses that run
//! gen-0 ceremonies externally.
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
pub use driver::{BootParams, KeyringDriver, KeyringParams};
