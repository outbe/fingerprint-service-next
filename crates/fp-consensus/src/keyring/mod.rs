//! # keyring — the per-epoch key lifecycle driver (rollover + proactive reshare)
//!
//! The generalization of the old single-epoch reshare driver: ONE driver owns the host's
//! whole **keyring** — a chain per served epoch — and drives every DKG round the keyring
//! ever needs, from the gen-0 boot ceremonies on:
//!
//! - **Gen-0 boot rounds** (§6.1 boot-round unification): with [`BootParams`] supplied, the
//!   driver runs one serialized generation-0 DKG per in-window epoch
//!   ([`schedule::boot_epochs`] — `[0]` under genesis-relative time) not already in the consensus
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
//!   after a crossover grace. `rollover_lead_days = 0` is the kill switch. The round is
//!   `key_round(e_next, g)` for the first generation `g` that is not **dead**
//!   (`schedule::fresh_round_dead`: an agreement pinned below the finalize floor, which no
//!   node can ever finalize) — `0` unless an earlier attempt was burned — and the epoch's
//!   first directory record carries that generation. A failed attempt is retried on a height
//!   grid so the committee re-deals together, and an epoch the committee finalized without
//!   this node is left behind (no share for it) rather than retried forever.
//! - **Proactive reshare**: per epoch, every `R = reshare_interval_blocks` blocks measured
//!   from that epoch's own chain origin, reshare to generation `g+1` (same `k_e`/`PK_e`/`F`,
//!   refreshed shares) — the old driver's behavior, now origin-relative so concurrently
//!   served epochs each keep their own cadence.
//! - **Successor certification**: once epoch `e+1`'s `Finalize` has applied and this host
//!   still holds an epoch-`e` share, the driver gathers the epoch-`e` committee's threshold
//!   signature over epoch `e+1`'s canonical directory entry (the [`EpochSigner`] seam —
//!   production: fp-p2p's `DirectGateway::sign_epoch_entry`) and submits it as
//!   `FsCommand::CertifyEpoch`, which every replica verifies under `PK_att(e)` and stores beside
//!   the entry. Retried on a height grid until the directory shows the signature.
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
//! ## The seams (§3.5) — no fp-p2p dependency
//!
//! The driver needs three capabilities, not a crate dependency: install a generation,
//! install a view, run a DKG round. The first two are [`GenerationSink`] (production: the
//! host's ONE Evaluate actor behind fp-p2p's `EvalMailbox`), the third is [`DkgRound`]
//! (production: fp-p2p's `Ceremony`, spawned `.shared(true)` so its BLS-heavy
//! `Dealer::start`/`player.finalize` stays off the cooperative pool). `bin`'s wiring
//! implements both adapters at assembly time; the live tests carry the identical adapter
//! shape in `tests/common`. Rollout stays reliable + ordered: a new share reaches the ring
//! first ([`GenerationSink::install_generation`], whose `Err` means the sink is gone — not
//! a lossy drop), and only then, after a crossover grace, does this host roll the
//! `(epoch, generation)` its own gathers PIN ([`GenerationSink::install_view`]). Never pin
//! before enough hosts can answer for it, or the pinned gather finds too few answerers.
//! `N ≥ 2` keeps the old generation serving throughout a reshare crossover; a rollover's
//! new epoch serves only from its `opens_day`, so its grace merely paces the pinned-view
//! publish. (The agreement seam is NOT new here: it stays
//! [`fp_state::management::DkgAgreement`].)
//!
//! ## ONE DKG channel, supplied per round (the 0+10 merge)
//!
//! A ceremony consumes its `Receiver` for a single round (its internal demux reader is
//! torn down when the round returns). The driver therefore owns ONE persistent DKG p2p
//! channel — `DKG_CHANNEL`, id 0, carrying **every** ceremony: gen-0 boot, rollover,
//! reshare — and hands each round a **fresh** receiver: a persistent `keyring_reader`
//! actor (owned by [`KeyringDkgChannel`], see [`channel`]) owns the real receiver and
//! forwards each current-round frame to the round's inbox; a [`RoundReceiver`] adapter
//! (`commonware_p2p::Receiver`) drains that inbox. The `Sender` is cloned per round behind
//! the round's tag ([`TaggedSender`]). Cross-round isolation is the driver's own
//! serialization plus the per-frame `key_round` tag the reader filters on — see
//! [`channel`] for the verified analysis of what the ceremony's signature checks do and do
//! not reject. This works identically on the real `authenticated::lookup` network and the
//! deterministic simulated network — the channel is registered once, up front.
//! [`KeyringDkgChannel`] stays **public** for harnesses that run gen-0 ceremonies
//! externally. Frames tagged for a round the reader is NOT running are offered to the
//! channel's [`StrayFetchResponder`] before being dropped — the standing serve path that
//! lets a lone straggler fetch a pinned round's durable transcripts from peers whose
//! ceremonies have long returned (see [`seam`]).
//!
//! ## Serialization + crypto placement (hardening)
//!
//! Only ONE round is ever in flight — boot, rollover or reshare, at most one per
//! applied-height ping: the loop `await`s the round to completion before it will act on
//! the next trigger. The round's BLS-heavy ceremony work belongs on the runtime's blocking
//! pool (the production [`DkgRound`] adapter spawns it `.shared(true)`), so it never
//! starves the cooperative OPRF `gather` + Simplex timers.

pub mod channel;
pub mod driver;
pub mod schedule;
pub mod seam;

pub use channel::{ChannelClosed, KeyringDkgChannel, RoundReceiver, TaggedSender, ROUND_TAG_LEN};
pub use driver::{BootParams, KeyringDriver, KeyringParams};
pub use seam::{
    DkgRound, EpochSigner, GenerationSink, RoundDkgOutput, RoundError, RoundOutput, RoundParams,
    SinkClosed, StrayFetchResponder,
};
