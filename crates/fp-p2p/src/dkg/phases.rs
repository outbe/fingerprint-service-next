//! The per-phase functions of the DKG ceremony, called in order by
//! [`Ceremony::run`](super::Ceremony::run) — do not reorder. Bodies are the former
//! `dkg.rs` phase fns, verbatim.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::num::NonZeroU32;
use std::time::Duration;

use bytes::Bytes;
use commonware_codec::{Decode, Encode};
use commonware_cryptography::bls12381::dkg::feldman_desmedt::{
    Dealer, DealerLog, DealerLogSummary, DealerPrivMsg, DealerPubMsg, Info, Logs, Player,
    PlayerAck, SignedDealerLog,
};
use commonware_cryptography::bls12381::primitives::group::Share;
use commonware_cryptography::ed25519::{PrivateKey, PublicKey};
use commonware_p2p::{Recipients, Sender};
use commonware_parallel::Sequential;
use commonware_runtime::Clock;
use commonware_utils::ordered::Quorum;
use commonware_utils::ordered::Set;
use futures::channel::mpsc;
use futures::{FutureExt, StreamExt};

use fp_core::csprng;
use fp_state::management::{AgreementError, DkgAgreement, QualifiedLogs};

use super::ceremony::{DkgError, DkgOutput, ShareStore};
use super::frame::{digest32, DkgFrame, KeyLane};
use super::Faults;
use crate::{Suite, Var};

/// Re-broadcast interval for still-pending fetch-by-digest requests in phase 5a (an agreed
/// log this node lacks): short enough to beat the phase deadline comfortably, long enough
/// not to spam peers that are still decoding.
const FETCH_RETRY_INTERVAL: Duration = Duration::from_millis(200);

/// How many deal re-sends fit in one phase 3 window: a dealer re-unicasts its `(pub, priv)`
/// pair to each not-yet-acked player every `phase_timeout / DEAL_RESENDS_PER_PHASE` while it
/// waits for acks. The p2p layer buffers nothing for a mailbox that is momentarily full
/// (a full inbound mailbox is a silent-drop threshold) and buffers nothing for a peer whose
/// round inbox isn't installed yet, so the one-shot phase 1 unicast can vanish; re-dealing
/// is dup-safe (`Player::dealer_message` returns `Ok(None)` for a dealer it already
/// processed, and phase 2 filters `done` dealers before buffering), byte-identical on the
/// wire (the same two frame kinds), and bounded (≤ this many resends × unacked players).
const DEAL_RESENDS_PER_PHASE: u32 = 4;

// ----- shared per-round state + loop/serve helpers for the phases -----

/// The lane-wide resources every phase shares — the p2p sender, the runtime
/// clock (phase deadlines), this node's identity, the agreed committees, the
/// deterministic lane [`Info`], the per-phase deadline, and the round's durable
/// [`ShareStore`] (keyed by this lane's `round`) — grouped so each phase's signature
/// carries only the state that phase actually transforms. One per [`KeyLane`].
pub(super) struct RoundCtx<S, E, St> {
    pub(super) sender: S,
    pub(super) context: E,
    pub(super) my_pk: PublicKey,
    pub(super) dealer_set: Set<PublicKey>,
    pub(super) player_set: Set<PublicKey>,
    pub(super) info: Info<Var, PublicKey>,
    pub(super) phase_timeout: Duration,
    /// This lane's agreement / transcript round ([`KeyLane::round`] of the ceremony's).
    pub(super) round: u64,
    pub(super) lane: KeyLane,
    pub(super) store: St,
}

impl<S, E, St> RoundCtx<S, E, St> {
    /// Encode `frame` on this lane's wire (the lane rides in the tag byte).
    pub(super) fn frame(&self, frame: DkgFrame) -> Bytes {
        self.lane.frame(&frame)
    }
}

/// All distinct verified log variants gathered for one dealer (phase 4), keyed
/// by the SHA-256 digest of the *signed* log (its cross-node identity). Each
/// variant keeps its checked `DealerLog` (for finalize) alongside the raw
/// signed-log bytes (to re-serve on a peer's fetch-by-digest — see phase 5).
pub(super) type Variants = BTreeMap<[u8; 32], (DealerLog<Var, PublicKey>, Bytes)>;

/// Why a dealer log can NEVER pass finalize — decidable **statically**, from the signed log
/// and the round's public committees alone, by any node (no view, no share, no peer state).
///
/// Finalize's per-log validity rule is commonware's `Info::check_dealer_log` (the
/// `Logs::select` path `Player::finalize` and `observe` share). From the raw
/// `SignedDealerLog`, a proposer can evaluate every one of its **structural** conditions:
///
/// 1. the log decodes under the round's player-count bound and its signature verifies for
///    this round's `Info` (`SignedDealerLog::check`) — enforced where bytes enter (`gather`
///    ingest, store seed, fetch reply), before any log reaches a [`Variants`] map;
/// 2. the signer is a member of the round's dealer set — enforced at the same three entries;
/// 3. the dealer actually **published results** — a log carrying the dealer's own
///    too-many-reveals marker (`DealerLogSummary::TooManyReveals`) yields no per-player
///    results at all ([`ResultsOmitted`](Self::ResultsOmitted));
/// 4. the results cover **exactly the player set** — finalize zips results against the
///    players and rejects any other key set ([`ResultsPlayerSetMismatch`](Self::ResultsPlayerSetMismatch));
/// 5. the results carry **at most `f` reveals** (`max_faults` of the player count; a
///    Byzantine dealer can sign `Ok` results with more — an honest one omits them per
///    condition 3) ([`TooManyReveals`](Self::TooManyReveals)).
///
/// The remaining `check_dealer_log` conditions are **cryptographic**, not structural — the
/// commitment's degree, a reshare commitment's binding to the previous sharing, each ack's
/// signature, and each revealed share's consistency with the commitment. The vendored crate
/// exposes no per-log public API for them (the commitment and ack internals are private), so
/// they stay finalize's job; only a Byzantine dealer can violate them, and only by signing a
/// log that fails every honest node's finalize identically (deterministic exclusion — no
/// fork, and `Logs::select` skips an invalid log as long as enough valid ones remain).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unfinalizable {
    /// The dealer published no per-player results (its own too-many-reveals marker):
    /// finalize can neither verify acks nor recover reveals from this log.
    ResultsOmitted,
    /// The results carry more reveals than the fault model tolerates (`reveals > f`):
    /// finalize rejects the log outright — revealing that many shares would let an
    /// aggregating adversary reconstruct extra evaluation points.
    TooManyReveals {
        /// How many players the log records as reveals.
        reveals: usize,
        /// The round's cap: `max_faults` (`f`) of the player count.
        max_reveals: usize,
    },
    /// The per-player results do not cover exactly the round's player set (missing or
    /// foreign entries): finalize's player zip rejects the log.
    ResultsPlayerSetMismatch,
}

impl fmt::Display for Unfinalizable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ResultsOmitted => {
                write!(
                    f,
                    "the dealer omitted its results (its own too-many-reveals marker)"
                )
            }
            Self::TooManyReveals {
                reveals,
                max_reveals,
            } => {
                write!(f, "{reveals} reveals > f = {max_reveals}")
            }
            Self::ResultsPlayerSetMismatch => {
                write!(f, "results do not cover exactly the round's player set")
            }
        }
    }
}

/// Statically classify `log` against the round's `player_set`: `Some(reason)` iff the log
/// can **never** pass finalize (see [`Unfinalizable`] for the exact condition list and why
/// this is the complete statically-checkable subset of finalize's validity rule). `None`
/// means "structurally finalizable" — the cryptographic conditions remain finalize's job.
pub fn log_unfinalizable(
    log: &DealerLog<Var, PublicKey>,
    player_set: &Set<PublicKey>,
) -> Option<Unfinalizable> {
    match log.summary() {
        DealerLogSummary::TooManyReveals => Some(Unfinalizable::ResultsOmitted),
        DealerLogSummary::Ok { acks, reveals } => {
            let max_reveals = player_set.max_faults::<super::Faults>() as usize;
            if reveals.len() > max_reveals {
                return Some(Unfinalizable::TooManyReveals {
                    reveals: reveals.len(),
                    max_reveals,
                });
            }
            // `acks` and `reveals` partition the results' (deduped) keys, so full coverage
            // == disjoint membership + exact count.
            let covered = acks.len() + reveals.len() == player_set.len()
                && acks.iter().all(|p| player_set.position(p).is_some())
                && reveals.iter().all(|p| player_set.position(p).is_some());
            if !covered {
                return Some(Unfinalizable::ResultsPlayerSetMismatch);
            }
            None
        }
    }
}

/// Render a poisoned-log list for an error/WARN line: `dealer <pk>: <reason>; …`.
fn offenders(list: &[(PublicKey, Unfinalizable)]) -> String {
    list.iter()
        .map(|(pk, r)| format!("dealer {pk:?}: {r}"))
        .collect::<Vec<_>>()
        .join("; ")
}

/// The shared deadline-bounded gather loop (phases 3 and 4): drain `rx` into
/// `state` via `on_msg` until `is_done(state)` reports the phase complete, one
/// `phase_timeout` deadline fires (bounding liveness), or the channel closes
/// (reader gone).
async fn gather_until<E, T, St>(
    context: &E,
    phase_timeout: Duration,
    rx: &mut mpsc::UnboundedReceiver<T>,
    state: &mut St,
    is_done: impl Fn(&St) -> bool,
    mut on_msg: impl FnMut(&mut St, T),
) where
    E: Clock,
{
    let deadline = context.sleep(phase_timeout).fuse();
    futures::pin_mut!(deadline);
    while !is_done(&*state) {
        // Plain `select!` (deviating from the house `select_biased!` rule) here and in the
        // other phase loops: 2-way-ish races between a deadline and message stream(s), where
        // polling order is immaterial — no branch can starve another.
        futures::select! {
            _ = deadline => break,
            m = rx.next() => match m {
                Some(msg) => on_msg(&mut *state, msg),
                None => break,
            },
        }
    }
}

/// Answer one fetch-by-digest request: if we hold the signed log `digest` names —
/// **memory first** (`signed_by_digest`, this attempt's gathered logs), **then the durable
/// store** (a transcript persisted by this or an earlier attempt of the round) — reply to
/// `from` with its raw bytes in an `R` frame. The store fallback is what keeps a *pinned*
/// round servable for as long as its transcripts live: a peer retrying the round can fetch
/// pinned logs from a node whose current attempt gathered nothing (its memory is empty),
/// not just from one that happens to be inside the old serve-grace window. Served bytes are
/// re-framed raw (digest-faithful); the fetcher verifies end-to-end regardless of which
/// side answered. Shared by phase 5a's select (peers fetch while we fetch) and the phase 5c
/// grace loop.
fn serve_fetch<S, St>(
    sender: &mut S,
    store: &St,
    lane: KeyLane,
    round: u64,
    signed_by_digest: &HashMap<[u8; 32], Bytes>,
    from: PublicKey,
    digest: [u8; 32],
) where
    S: Sender<PublicKey = PublicKey>,
    St: ShareStore,
{
    if let Some(bytes) = signed_by_digest.get(&digest) {
        sender.send(
            Recipients::One(from),
            lane.fetch_resp_raw(bytes.as_ref()),
            false,
        );
        return;
    }
    if let Some((_, raw)) = store
        .load_logs(round)
        .into_iter()
        .find(|(d, _)| *d == digest)
    {
        sender.send(Recipients::One(from), lane.fetch_resp_raw(&raw), false);
    }
}

// ----- the phases (called in order by `Ceremony::run`; do not reorder) -----

/// What phase 1 hands phase 3: the started dealer (our own deal and self-ack already
/// applied) plus the **already-encoded** `"P"`/`"V"` frames of the deal, kept so phase 3
/// can re-send them to a player whose one-shot phase 1 unicast was dropped (see
/// [`DEAL_RESENDS_PER_PHASE`]). The frames are round memory only — the priv frames carry
/// each player's share evaluation, which is never persisted.
pub(super) struct DealtRound {
    pub(super) dealer: Dealer<Var, PrivateKey>,
    /// The encoded `DkgFrame::DealerPub` broadcast frame.
    pub(super) pub_frame: Bytes,
    /// Each *other* player's encoded `DkgFrame::DealerPriv` unicast frame.
    pub(super) priv_frames: Vec<(PublicKey, Bytes)>,
}

/// Phase 1 (deal), dealer-only: `Dealer::start` → unicast each player its
/// `priv_msg` (`"V"`) + broadcast the `pub_msg` (`"P"`). Returns the started
/// dealer (with our own deal and self-ack already applied) and the encoded deal
/// frames for phase 3's ack-collection re-sends. Records the dealing we just
/// self-acked in `acked_pubs` (the finalize-consistency witness).
///
/// This is **key generation** — one of the three draws that must stay OS-seeded
/// (see [`fp_core::rng`]): the secret polynomial `Dealer::start` samples becomes this
/// node's contribution to the group key, so a predictable RNG here hands the adversary
/// the epoch key. A fresh [`csprng`] is minted per phase rather than one being held
/// across the ceremony.
pub(super) fn phase_deal<S, E, St>(
    ctx: &mut RoundCtx<S, E, St>,
    my_key: &PrivateKey,
    prior_share: Option<Share>,
    player: &mut Player<Var, PrivateKey>,
    acked_pubs: &mut BTreeMap<PublicKey, Vec<u8>>,
) -> Result<DealtRound, DkgError>
where
    S: Sender<PublicKey = PublicKey>,
{
    let (mut dealer, pub_msg, priv_msgs) = Dealer::<Var, PrivateKey>::start::<Faults>(
        csprng(),
        ctx.info.clone(),
        my_key.clone(),
        prior_share,
    )
    .map_err(|e| DkgError::Protocol(format!("dealer start: {e:?}")))?;
    let mut others = Vec::with_capacity(ctx.player_set.len());
    let mut priv_frames = Vec::with_capacity(ctx.player_set.len());
    for (player_pk, priv_msg) in priv_msgs {
        if player_pk == ctx.my_pk {
            // Feed my own deal to my own player locally (don't rely on p2p
            // self-delivery); ack it into my own dealer. commonware 2026.9 returns
            // `Ok(None)` for a duplicate and `Err` for a rejected message; neither is
            // reachable for our own correctly-formed deal.
            if let Ok(Some(ack)) =
                player.dealer_message::<Faults>(ctx.my_pk.clone(), pub_msg.clone(), priv_msg)
            {
                let _ = dealer.receive_player_ack(ctx.my_pk.clone(), ack);
                acked_pubs.insert(ctx.my_pk.clone(), pub_msg.encode().to_vec());
            }
        } else {
            let frame = ctx.frame(DkgFrame::DealerPriv(priv_msg));
            ctx.sender
                .send(Recipients::One(player_pk.clone()), frame.clone(), false);
            priv_frames.push((player_pk.clone(), frame));
            others.push(player_pk);
        }
    }
    let pub_frame = ctx.frame(DkgFrame::DealerPub(pub_msg));
    ctx.sender
        .send(Recipients::Some(others), pub_frame.clone(), false);
    Ok(DealtRound {
        dealer,
        pub_frame,
        priv_frames,
    })
}

/// Phase 2 (ack): as a player, buffer each dealer's `(pub, priv)` halves until
/// both are present, then `dealer_message` → unicast a `PlayerAck` (`"A"`) back
/// to that dealer. Returns how many dealers were processed (incl. self); each
/// dealing we acked is recorded in `acked_pubs` (encoded `DealerPubMsg` bytes —
/// the finalize-consistency witness). The two halves arrive interleaved on
/// separate channels (and a closed channel must not end the phase early), so
/// this keeps its own select loop instead of [`gather_until`].
pub(super) async fn phase_ack<S, E, St>(
    ctx: &mut RoundCtx<S, E, St>,
    player: &mut Player<Var, PrivateKey>,
    pub_rx: &mut mpsc::UnboundedReceiver<(PublicKey, DealerPubMsg<Var>)>,
    priv_rx: &mut mpsc::UnboundedReceiver<(PublicKey, DealerPrivMsg)>,
    am_dealer: bool,
    acked_pubs: &mut BTreeMap<PublicKey, Vec<u8>>,
) -> usize
where
    S: Sender<PublicKey = PublicKey>,
    E: Clock,
{
    let mut done: HashSet<PublicKey> = HashSet::new();
    if am_dealer {
        done.insert(ctx.my_pk.clone()); // self handled in phase 1
    }
    let mut bufs: HashMap<PublicKey, (Option<DealerPubMsg<Var>>, Option<DealerPrivMsg>)> =
        HashMap::new();
    let deadline = ctx.context.sleep(ctx.phase_timeout).fuse();
    futures::pin_mut!(deadline);
    while done.len() < ctx.dealer_set.len() {
        futures::select! {
            _ = deadline => break,
            m = pub_rx.next() => match m {
                Some((from, pm)) if ctx.dealer_set.position(&from).is_some() && !done.contains(&from) => {
                    bufs.entry(from).or_default().0 = Some(pm);
                }
                _ => {}
            },
            m = priv_rx.next() => match m {
                Some((from, pv)) if ctx.dealer_set.position(&from).is_some() && !done.contains(&from) => {
                    bufs.entry(from).or_default().1 = Some(pv);
                }
                _ => {}
            },
        }
        let ready: Vec<PublicKey> = bufs
            .iter()
            .filter(|(_, (p, v))| p.is_some() && v.is_some())
            .map(|(k, _)| k.clone())
            .collect();
        for dpk in ready {
            let (p, v) = bufs.remove(&dpk).unwrap();
            let (p, v) = (p.unwrap(), v.unwrap());
            let pub_bytes = p.encode();
            // Ack only an accepted deal. 2026.9 returns `Result<Option<_>, _>`: `Ok(None)`
            // means we already hold this dealer's view, and `Err` that the message was
            // rejected (dealer not in the set / bad pub_msg / bad priv_msg). Withholding the
            // ack for both is deliberate — a rejection is *distinguishable* here, but acting
            // on it (reporting/blocking the dealer) would be a protocol change. Note the
            // existing design already denies a faulty dealer the thing that matters:
            // `done.insert` below retires it either way, and with no ack from us its log
            // cannot reach the ack threshold needed to enter the qualified set.
            if let Ok(Some(ack)) = player.dealer_message::<Faults>(dpk.clone(), p, v) {
                let frame = ctx.frame(DkgFrame::PlayerAck(ack));
                ctx.sender.send(Recipients::One(dpk.clone()), frame, false);
                acked_pubs.insert(dpk.clone(), pub_bytes.to_vec());
            }
            done.insert(dpk);
        }
    }
    done.len()
}

/// Phase 3 (log), dealer-only: collect player acks (`receive_player_ack`) until
/// every player acked or the deadline fires, then `finalize` → broadcast the
/// `SignedDealerLog` (`"L"`) to the other players and return it (phase 4 ingests
/// our own log locally, not over the wire).
///
/// While waiting, the deal is **re-sent** to each not-yet-acked player every
/// `phase_timeout / `[`DEAL_RESENDS_PER_PHASE`]: the phase 1 `(pub, priv)` unicast is
/// one-shot and the p2p layer silently drops a frame at a full inbound mailbox
/// or an uninstalled round inbox, and a player whose deal vanished
/// ends up in this log only as a *reveal* — too many of those (`> f`) make the log
/// permanently unverifiable, and pinning such a log poisons the round for every retry.
/// Re-sending is dup-safe and wire-identical (see the const's doc); the happy path exits
/// on the last ack before the first re-send fires, costing nothing.
pub(super) async fn phase_log<S, E, St>(
    ctx: &mut RoundCtx<S, E, St>,
    dealt: DealtRound,
    ack_rx: &mut mpsc::UnboundedReceiver<(PublicKey, PlayerAck<PublicKey>)>,
) -> SignedDealerLog<Var, PublicKey>
where
    S: Sender<PublicKey = PublicKey>,
    E: Clock,
{
    let DealtRound {
        mut dealer,
        pub_frame,
        priv_frames,
    } = dealt;
    let mut acked: HashSet<PublicKey> = HashSet::new();
    acked.insert(ctx.my_pk.clone()); // self-ack from phase 1
    let resend_interval = ctx.phase_timeout / DEAL_RESENDS_PER_PHASE;
    let deadline = ctx.context.sleep(ctx.phase_timeout).fuse();
    futures::pin_mut!(deadline);
    'collect: while acked.len() < ctx.player_set.len() {
        let resend = ctx.context.sleep(resend_interval).fuse();
        futures::pin_mut!(resend);
        loop {
            // Plain `select!` like the other phase loops (see `gather_until`): the branches
            // cannot starve one another.
            futures::select! {
                _ = deadline => break 'collect,
                _ = resend => {
                    for (player_pk, priv_frame) in &priv_frames {
                        if !acked.contains(player_pk) {
                            ctx.sender.send(Recipients::One(player_pk.clone()), pub_frame.clone(), false);
                            ctx.sender.send(Recipients::One(player_pk.clone()), priv_frame.clone(), false);
                        }
                    }
                    break; // re-arm the resend timer
                },
                m = ack_rx.next() => match m {
                    Some((from, ack)) => {
                        if ctx.player_set.position(&from).is_some()
                            && !acked.contains(&from)
                            && dealer.receive_player_ack(from.clone(), ack).is_ok()
                        {
                            acked.insert(from);
                        }
                        if acked.len() >= ctx.player_set.len() {
                            break 'collect;
                        }
                    }
                    None => break 'collect,
                },
            }
        }
    }
    let signed = dealer.finalize::<Faults>();
    let others: Vec<PublicKey> = ctx
        .player_set
        .iter()
        .filter(|p| **p != ctx.my_pk)
        .cloned()
        .collect();
    let frame = ctx.frame(DkgFrame::DealerLog(signed.clone()));
    ctx.sender.send(Recipients::Some(others), frame, false);
    signed
}

/// Phase 4 (gather): collect each dealer's verified log VARIANTS.
///
/// Keep ALL distinct logs we receive per dealer, keyed by the SHA-256 digest of
/// the *signed* log (its cross-node identity — see [`Variants`]). A single
/// honest dealer yields one variant; a Byzantine dealer that **equivocates**
/// (signs two different logs) yields two — which we keep BOTH of, both to detect
/// the equivocation (phase 4.5) and so we can present whatever single variant
/// consensus pins for an honest dealer (phase 5). The loop waits for ALL dealers
/// (exiting early once each has ≥1 variant); the deadline bounds liveness.
pub(super) async fn phase_gather_logs<S, E, St>(
    ctx: &RoundCtx<S, E, St>,
    my_log: Option<SignedDealerLog<Var, PublicKey>>,
    log_rx: &mut mpsc::UnboundedReceiver<(PublicKey, SignedDealerLog<Var, PublicKey>)>,
) -> BTreeMap<PublicKey, Variants>
where
    E: Clock,
{
    let mut have: BTreeMap<PublicKey, Variants> = BTreeMap::new();
    let ingest = |signed: SignedDealerLog<Var, PublicKey>,
                  have: &mut BTreeMap<PublicKey, Variants>| {
        let enc = signed.encode();
        let digest = digest32(enc.as_ref());
        if let Some((dpk, log)) = signed.check(&ctx.info) {
            // Membership gate (mirrors phases 2/3): only a log signed by a key in
            // `dealer_set` may qualify. `check` verifies the signature for the
            // round but NOT dealer-set membership — without this gate an
            // unauthorized self-signed log inflates `have` and early-exits the
            // gather loop, dropping a slow *real* dealer (a one-packet liveness
            // DoS / fork vector). Gate on the SIGNER `dpk`, not the p2p `from`: a
            // relay can forward a foreign-key log over its own authenticated link.
            if ctx.dealer_set.position(&dpk).is_some() {
                have.entry(dpk)
                    .or_default()
                    .entry(digest)
                    .or_insert((log, enc));
            }
        }
    };
    if let Some(sl) = my_log {
        ingest(sl, &mut have);
    }
    gather_until(
        &ctx.context,
        ctx.phase_timeout,
        log_rx,
        &mut have,
        |have| have.len() >= ctx.dealer_set.len(),
        |have, (_from, signed)| ingest(signed, have),
    )
    .await;
    // Drain any variants already queued behind the log that completed the dealer
    // count. The loop above exits the instant every dealer has ≥1 variant, so a
    // dealer's SECOND (equivocation) variant sitting behind the honest logs would
    // otherwise be silently dropped and the equivocator wrongly qualified —
    // detection must not race the count-based early-exit. (A variant still in
    // flight past this point is the residual async gap the consensus layer owns.)
    while let Ok((_from, signed)) = log_rx.try_recv() {
        ingest(signed, &mut have);
    }
    have
}

/// What [`phase_propose`] decided for one lane.
pub(super) enum Proposal {
    /// The proposable set reaches the finalize floor: submit it (it is already durable).
    Submit(QualifiedLogs<Suite>),
    /// The proposable set is below the finalize floor: submit nothing and learn the set
    /// peers agree on. `shortfall` describes the gap, for the refusal if nothing is agreed.
    Learn { shortfall: String },
}

/// Phase 4.5 (agree): settle the canonical qualified set.
///
/// Propose one `(dealer, digest)` per dealer, sorted, EXCLUDING any dealer we
/// saw equivocate (≥2 distinct variants): such a dealer is provably Byzantine,
/// so we refuse to qualify it rather than gamble on a variant. (Recording an
/// equivocated variant would be unsound anyway — `Player::finalize` pairs the
/// selected log's commitment with our OWN received share, so a variant whose
/// commitment doesn't match our dealing yields a silently-wrong share.) The
/// agreement returns the single set every honest node finalizes over; under
/// `LocalAgreement` it is just our own proposal.
///
/// **The propose choke point** (invariant (1): nothing pinned is unreconstructible OR
/// unfinalizable). A log is proposable only if it is **durable** AND **statically
/// finalizable**, and a set is proposable only if it reaches the **finalize floor**:
///
/// * **finalizability** — every candidate is classified by [`log_unfinalizable`] and a
///   doomed log is dropped BEFORE it can be proposed: a pinned set is forever (S6), so
///   pinning a log finalize is guaranteed to reject (e.g. a degraded reshare where a
///   dropped player turned every dealer's deal into a reveal and the count crossed `f`)
///   burns the round id for every retry — durability cannot make invalid bytes valid.
/// * **the floor** — a set with fewer logs than `required_commitments` can never pass
///   finalize either, whether logs were dropped or simply never arrived (a fast node whose
///   gather deadline fired before a lagging pair produced their logs). Such a set is NEVER
///   submitted: the lane returns [`Proposal::Learn`] and [`phase_agree`] waits, proposing
///   nothing, for the set peers agree on — a lagging peer that gathered enough pins a full
///   set, which this node adopts and finalizes (it still holds this attempt's player
///   state). If nothing is agreed in time the round fails with
///   [`DkgError::ProposeRefused`]: loud, retryable, nothing pinned. The same path serves a
///   straggler that gathered nothing and only needs to LEARN an already-pinned set.
/// * **durability** — every log of a set that IS submitted is persisted through the
///   round's [`ShareStore`] BEFORE `agreement.agree` is invoked, so an agreement can only
///   ever pin digests whose bytes this node holds durably; pinning digests that live only
///   in round memory is the retry-poisoning defect this seam exists to kill. A persist
///   failure refuses the proposal the same way. (A learning lane persists the pinned logs
///   it holds once the set is known — see [`settle_pinned_transcripts`].)
///
/// Bounded by construction: at most one single-variant log per committee dealer is ever
/// persisted here (an equivocator's variants are excluded above, so a Byzantine dealer
/// cannot grow the store).
///
/// Split in two so BOTH lanes pass the choke point before EITHER agreement is invoked:
/// [`phase_propose`] gates and persists one lane's proposal; [`phase_agree`] then settles it.
/// A lane whose agreement fails must never leave the other lane's proposable logs
/// unpersisted — a retry of a round the other lane pinned would then starve.
pub(super) fn phase_propose<St>(
    round: u64,
    have: &BTreeMap<PublicKey, Variants>,
    store: &St,
    player_set: &Set<PublicKey>,
    required_commitments: usize,
) -> Result<Proposal, DkgError>
where
    St: ShareStore,
{
    let mut mine: QualifiedLogs<Suite> = have
        .iter()
        .filter(|(_, variants)| variants.len() == 1)
        .map(|(pk, variants)| (pk.clone(), *variants.keys().next().expect("len == 1")))
        .collect();
    // The finalizability half of the choke point: drop statically-unfinalizable logs.
    let mut dropped: Vec<(PublicKey, Unfinalizable)> = Vec::new();
    mine.retain(|(pk, digest)| {
        let (log, _) = have
            .get(pk)
            .and_then(|v| v.get(digest))
            .expect("the proposal is built from `have`");
        match log_unfinalizable(log, player_set) {
            Some(reason) => {
                dropped.push((pk.clone(), reason));
                false
            }
            None => true,
        }
    });
    if !dropped.is_empty() {
        tracing::warn!(
            round,
            dropped = dropped.len(),
            offenders = %offenders(&dropped),
            "dkg propose gate: dropped statically-unfinalizable dealer log(s) — pinning \
             them would burn the round for every retry"
        );
    }
    // The floor half: a set below the finalize floor is never submitted, however it got
    // there — this node learns the set its peers agree on instead.
    if mine.len() < required_commitments {
        let shortfall = if dropped.is_empty() {
            format!(
                "{} of {required_commitments} required dealer logs gathered",
                mine.len()
            )
        } else {
            format!(
                "{} of {required_commitments} required dealer logs remain proposable after \
                 dropping {} statically-unfinalizable log(s) ({})",
                mine.len(),
                dropped.len(),
                offenders(&dropped),
            )
        };
        tracing::info!(
            round,
            proposable = mine.len(),
            required = required_commitments,
            "dkg propose gate: below the finalize floor — proposing nothing, learning the \
             set peers agree on"
        );
        return Ok(Proposal::Learn { shortfall });
    }
    mine.sort_by(|a, b| a.0.cmp(&b.0));
    for (pk, digest) in &mine {
        let (_, bytes) = have
            .get(pk)
            .and_then(|v| v.get(digest))
            .expect("the proposal is built from `have`");
        store
            .persist_log(round, digest, bytes.as_ref())
            .map_err(|e| {
                DkgError::Persistence(format!("persisting a proposable dealer log: {e}"))
            })?;
    }
    Ok(Proposal::Submit(mine))
}

/// The agreement half of phase 4.5: settle one lane's canonical set — by submitting its
/// (already durable, [`phase_propose`]) proposal, or, for a lane below the finalize floor,
/// by learning the set peers agree on without proposing anything.
pub(super) async fn phase_agree<A>(
    agreement: &A,
    round: u64,
    proposal: Proposal,
) -> Result<QualifiedLogs<Suite>, DkgError>
where
    A: DkgAgreement,
{
    match proposal {
        Proposal::Submit(mine) => agreement
            .agree(round, mine)
            .await
            .map_err(|e| DkgError::Agreement(e.to_string())),
        Proposal::Learn { shortfall } => match agreement.learn(round).await {
            Ok(set) => Ok(set),
            Err(AgreementError::Timeout(_)) => Err(DkgError::ProposeRefused(format!(
                "{shortfall} and no set was agreed by peers in time — refusing to pin a set \
                 below the finalize floor (retry when the mesh heals)"
            ))),
            Err(e) => Err(DkgError::Agreement(e.to_string())),
        },
    }
}

/// Refuse a round whose PINNED canonical set can never pass finalize — the resume-path
/// mirror of [`phase_agree`]'s propose gate, for a pin this node did not make (a pre-gate
/// deployment's, or a Byzantine proposer's): `Logs::select` skips an invalid log, so a
/// pinned set stays completable as long as at least `required_commitments` of its logs are
/// valid — but once the statically-poisoned pinned logs alone sink the count below that
/// floor, no fetch and no retry of this round id can ever succeed (the pin is forever, S6).
/// Fail it with a **diagnosable** error naming each offending dealer instead of spinning on
/// fetch/finalize retries.
///
/// Counting is optimistic about pinned logs this node does not hold yet (they may still be
/// valid — they are fetched and re-checked later), so the guard is safe to run BEFORE the
/// peer fetch (failing fast without burning a fetch deadline when the poison is already on
/// hand) and is exact when re-run AFTER it, when every pinned log is held.
pub(super) fn guard_pinned_finalizable(
    canonical: &QualifiedLogs<Suite>,
    have: &BTreeMap<PublicKey, Variants>,
    player_set: &Set<PublicKey>,
    required_commitments: usize,
) -> Result<(), DkgError> {
    let mut poisoned: Vec<(PublicKey, Unfinalizable)> = Vec::new();
    let mut usable = 0usize;
    for (dpk, digest) in canonical {
        match have.get(dpk).and_then(|v| v.get(digest)) {
            // Not held yet (left for the peer fetch): optimistically usable — see above.
            None => usable += 1,
            Some((log, _)) => match log_unfinalizable(log, player_set) {
                Some(reason) => poisoned.push((dpk.clone(), reason)),
                None => usable += 1,
            },
        }
    }
    if usable < required_commitments {
        return Err(DkgError::PinnedUnfinalizable {
            usable,
            required: required_commitments,
            offenders: if poisoned.is_empty() {
                "no held log is poisoned — the pinned set itself is below the finalize floor".into()
            } else {
                format!(
                    "statically-unfinalizable pinned log(s): {}",
                    offenders(&poisoned)
                )
            },
        });
    }
    Ok(())
}

/// Settle the canonical (pinned) transcripts against the durable store, right after the
/// agreement returns — the two halves of "a pinned round is completable from durable
/// transcripts":
///
/// * **durability sweep** — every pinned log we already hold in `have` is persisted
///   (idempotent; the propose choke point covered our own proposal, this covers a pinned
///   variant we held but did not propose — e.g. one variant of a dealer we saw equivocate,
///   pinned off a peer's proposal);
/// * **seed (the resume path)** — every pinned log we lack is reloaded from the store,
///   re-verified END-TO-END exactly like a fetched reply (bounded decode + digest identity
///   over the raw bytes + round signature + dealer-set membership + signer must be the
///   pinned dealer), and inserted into the gathered set, so a retry of an already-pinned
///   round starts from disk and only what is on neither side is left for the peer fetch.
///
/// Seeded logs deliberately do NOT enter this attempt's `signed_by_digest` serve map — the
/// serve path reads the store directly (see [`serve_fetch`]), keeping one owner per medium.
/// Returns how many logs were seeded.
pub(super) fn settle_pinned_transcripts<S, E, St>(
    ctx: &RoundCtx<S, E, St>,
    canonical: &QualifiedLogs<Suite>,
    have: &mut BTreeMap<PublicKey, Variants>,
) -> Result<usize, DkgError>
where
    St: ShareStore,
{
    let mut on_disk: Option<HashMap<[u8; 32], Vec<u8>>> = None;
    let mut seeded = 0usize;
    for (dpk, digest) in canonical {
        if let Some((_, bytes)) = have.get(dpk).and_then(|v| v.get(digest)) {
            ctx.store
                .persist_log(ctx.round, digest, bytes.as_ref())
                .map_err(|e| {
                    DkgError::Persistence(format!("persisting a pinned dealer log: {e}"))
                })?;
            continue;
        }
        // Load lazily, once: the common case (nothing pinned that we don't hold) never
        // touches the store.
        let disk =
            on_disk.get_or_insert_with(|| ctx.store.load_logs(ctx.round).into_iter().collect());
        let Some(raw) = disk.get(digest) else {
            continue;
        }; // left for phase 5a's peer fetch
        let n_players =
            NonZeroU32::new(ctx.player_set.len() as u32).expect("player set checked non-empty");
        let Ok(signed) =
            SignedDealerLog::<Var, PublicKey>::decode_cfg(Bytes::from(raw.clone()), &n_players)
        else {
            continue;
        };
        let enc = signed.encode();
        if digest32(enc.as_ref()) != *digest {
            continue;
        }
        let Some((signer, log)) = signed.check(&ctx.info) else {
            continue;
        };
        if signer == *dpk && ctx.dealer_set.position(&signer).is_some() {
            have.entry(signer)
                .or_default()
                .entry(*digest)
                .or_insert((log, enc));
            seeded += 1;
        }
    }
    Ok(seeded)
}

/// Refuse to finalize over a pinned log that commits to a DIFFERENT dealing than the one
/// this attempt's player acked for that dealer.
///
/// `Player::finalize` pairs each selected log with the priv share in the player's own view
/// when one exists — it never re-checks that the view's dealing matches the log's
/// commitment. On a retry of an already-pinned round every dealer re-deals a FRESH
/// polynomial, so this attempt's view is consistent with this attempt's logs, not with the
/// pinned ones: finalizing would silently emit a share that fails against the pinned
/// `Y_{e,i}` (PK_e still matches, so nothing downstream would catch it). The witness is
/// `acked_pubs` (the encoded `DealerPubMsg` this node acked per dealer this attempt);
/// a pinned log matches iff its canonical encoding starts with those exact bytes
/// (`DealerLog` encodes `pub_msg ‖ results`, a byte-frozen layout pinned by the golden
/// vectors). No entry for a dealer means this attempt holds no view for it — finalize then
/// soundly falls back to the log's *reveal* of our share (or fails loudly with
/// `MissingPlayerDealing` if the pinned log records our ack, in which case the acked
/// dealing existed only in a previous attempt's memory and is genuinely unrecoverable
/// from broadcast material).
pub(super) fn guard_pinned_consistency(
    canonical: &QualifiedLogs<Suite>,
    have: &BTreeMap<PublicKey, Variants>,
    acked_pubs: &BTreeMap<PublicKey, Vec<u8>>,
) -> Result<(), DkgError> {
    for (dpk, digest) in canonical {
        let Some(pub_bytes) = acked_pubs.get(dpk) else {
            continue;
        };
        let Some((log, _)) = have.get(dpk).and_then(|v| v.get(digest)) else {
            continue;
        };
        if !log.encode().starts_with(pub_bytes) {
            return Err(DkgError::Protocol(
                "pinned dealer log commits to a different dealing than the one this attempt \
                 acked (a re-dealt retry under an already-pinned agreement) — refusing to \
                 finalize a share that would not match the pinned commitments"
                    .into(),
            ));
        }
    }
    Ok(())
}

/// Phase 5a (fetch): retrieve any agreed log we don't already hold.
///
/// An agreed `(dealer, digest)` we're missing (its log raced our gather deadline
/// or we simply never saw that variant) is fetched **by digest** from a peer that
/// holds it — otherwise we'd finalize over fewer dealers and fork. We re-broadcast
/// the request periodically (a peer's responder may start late) until every
/// wanted log arrives or the deadline fires. Each reply is verified end-to-end
/// (`check` signature + digest match + dealer-set membership) before we trust it.
/// The nested retry loop + inline serving make this a genuinely different loop
/// shape from [`gather_until`]. Every verified reply is **persisted on receipt**
/// (before it counts as fetched), so a finalize that later fails leaves the
/// pinned transcripts on disk and the retry starts from the store, not from peers.
pub(super) async fn phase_fetch_missing<S, E, St>(
    ctx: &mut RoundCtx<S, E, St>,
    canonical: &QualifiedLogs<Suite>,
    have: &mut BTreeMap<PublicKey, Variants>,
    signed_by_digest: &HashMap<[u8; 32], Bytes>,
    req_rx: &mut mpsc::UnboundedReceiver<(PublicKey, [u8; 32])>,
    resp_rx: &mut mpsc::UnboundedReceiver<(PublicKey, SignedDealerLog<Var, PublicKey>)>,
) -> Result<(), DkgError>
where
    S: Sender<PublicKey = PublicKey>,
    E: Clock,
    St: ShareStore,
{
    let wanted: HashMap<[u8; 32], PublicKey> = canonical
        .iter()
        .filter(|(dpk, d)| have.get(dpk).is_none_or(|v| !v.contains_key(d)))
        .map(|(dpk, d)| (*d, dpk.clone()))
        .collect();
    if wanted.is_empty() {
        return Ok(());
    }
    let peers: Vec<PublicKey> = ctx
        .player_set
        .iter()
        .filter(|p| **p != ctx.my_pk)
        .cloned()
        .collect();
    let mut pending: HashSet<[u8; 32]> = wanted.keys().copied().collect();
    let deadline = ctx.context.sleep(ctx.phase_timeout).fuse();
    futures::pin_mut!(deadline);
    'fetch: loop {
        for d in &pending {
            let frame = ctx.frame(DkgFrame::FetchReq(*d));
            ctx.sender
                .send(Recipients::Some(peers.clone()), frame, false);
        }
        let retry = ctx.context.sleep(FETCH_RETRY_INTERVAL).fuse();
        futures::pin_mut!(retry);
        loop {
            futures::select! {
                _ = deadline => break 'fetch,
                _ = retry => break, // re-broadcast the still-pending requests
                // Serve peers concurrently while we fetch (a peer may be fetching from us).
                m = req_rx.next() => if let Some((from, digest)) = m {
                    serve_fetch(&mut ctx.sender, &ctx.store, ctx.lane, ctx.round, signed_by_digest, from, digest);
                },
                m = resp_rx.next() => match m {
                    Some((_from, signed)) => {
                        let enc = signed.encode();
                        let digest = digest32(enc.as_ref());
                        if let Some(expected) = wanted.get(&digest) {
                            if pending.contains(&digest) {
                                if let Some((dpk, log)) = signed.check(&ctx.info) {
                                    if dpk == *expected && ctx.dealer_set.position(&dpk).is_some() {
                                        // Durable BEFORE it counts as fetched: a pinned log
                                        // must never again exist only in round memory.
                                        ctx.store.persist_log(ctx.round, &digest, enc.as_ref()).map_err(
                                            |e| DkgError::Persistence(format!("persisting a fetched dealer log: {e}")),
                                        )?;
                                        have.entry(dpk).or_default().entry(digest).or_insert((log, enc));
                                        pending.remove(&digest);
                                    }
                                }
                            }
                        }
                        if pending.is_empty() {
                            break 'fetch;
                        }
                    }
                    None => break 'fetch,
                },
            }
        }
    }
    // A still-pending agreed log we couldn't fetch means we'd finalize over a
    // STRICT SUBSET of the agreed set — a silent fork. Fail the round loudly
    // (retryable) rather than emit a divergent key.
    if !pending.is_empty() {
        return Err(DkgError::Agreement(format!(
            "could not fetch {} agreed dealer log(s) before the deadline",
            pending.len()
        )));
    }
    Ok(())
}

/// Phase 5b (finalize): record exactly the agreed variant per dealer — for each
/// agreed `(dealer, digest)`, record our copy of THAT variant (gathered or just
/// fetched) iff we hold it, so every honest node's `Logs` is identical — then
/// `player.finalize` → `(output, this node's own share)`.
///
/// `Player::finalize` draws the coefficients for its batched ack-signature verification, so
/// this RNG is security-critical for the same reason `verify_batch`'s is (see [`fp_core::rng`]):
/// a predictable draw lets a dealer slip a forged ack past the batch. Fresh [`csprng`] per call.
pub(super) fn phase_finalize(
    info: &Info<Var, PublicKey>,
    player: Player<Var, PrivateKey>,
    canonical: &QualifiedLogs<Suite>,
    have: &BTreeMap<PublicKey, Variants>,
) -> Result<(DkgOutput, Share), DkgError> {
    let mut logs = Logs::<Var, PublicKey, Faults>::new(info.clone());
    for (dpk, agreed_digest) in canonical {
        if let Some(variants) = have.get(dpk) {
            if let Some((log, _)) = variants.get(agreed_digest) {
                logs.record(dpk.clone(), log.clone());
            }
        }
    }
    player
        .finalize::<Faults>(&mut csprng(), logs, &Sequential)
        .map_err(|e| DkgError::Protocol(format!("player finalize: {e:?}")))
}

/// One lane's serve-grace inputs: its context, this attempt's gathered logs by digest, and
/// its fetch-request inbox.
pub(super) type ServeLane<'a, S, E, St> = (
    &'a mut RoundCtx<S, E, St>,
    &'a HashMap<[u8; 32], Bytes>,
    &'a mut mpsc::UnboundedReceiver<(PublicKey, [u8; 32])>,
);

/// Phase 5c (serve): keep answering peers' fetches on BOTH lanes before returning.
///
/// We finalized, but a slower peer may still need a log we hold — in this attempt's
/// memory or in the round's durable store (a retrying peer fetches pinned transcripts,
/// which this attempt may hold only on disk). Returning now would tear down our reader
/// (the runtime aborts a completed task's subtree), so we linger, serving fetch requests,
/// until one full `phase_timeout` passes with no request on either lane. The initial idle
/// window bridges the gather-deadline gap between an early finisher and a straggler's
/// first request; each request resets it, so we serve exactly as long as peers keep
/// fetching.
pub(super) async fn phase_serve_grace<S, E, St>(lanes: &mut [ServeLane<'_, S, E, St>; 2])
where
    S: Sender<PublicKey = PublicKey>,
    E: Clock,
    St: ShareStore,
{
    let [(a, a_logs, a_rx), (b, b_logs, b_rx)] = lanes;
    loop {
        let idle = a.context.sleep(a.phase_timeout).fuse();
        futures::pin_mut!(idle);
        futures::select! {
            _ = idle => break,
            m = a_rx.next() => match m {
                Some((from, digest)) => {
                    serve_fetch(&mut a.sender, &a.store, a.lane, a.round, a_logs, from, digest);
                }
                None => break,
            },
            m = b_rx.next() => match m {
                Some((from, digest)) => {
                    serve_fetch(&mut b.sender, &b.store, b.lane, b.round, b_logs, from, digest);
                }
                None => break,
            },
        }
    }
}
