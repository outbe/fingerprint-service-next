//! The per-phase functions of the DKG ceremony, called in order by
//! [`Ceremony::run`](super::Ceremony::run) — do not reorder. Bodies are the former
//! `dkg.rs` phase fns, verbatim.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;

use bytes::Bytes;
use commonware_codec::Encode;
use commonware_cryptography::bls12381::dkg::feldman_desmedt::{
    Dealer, DealerLog, DealerPrivMsg, DealerPubMsg, Info, Logs, Player, PlayerAck,
    SignedDealerLog, Verdict,
};
use commonware_cryptography::bls12381::primitives::group::Share;
use commonware_cryptography::ed25519::{PrivateKey, PublicKey};
use commonware_parallel::Sequential;
use commonware_p2p::{Recipients, Sender};
use commonware_runtime::Clock;
use commonware_utils::ordered::Set;
use futures::channel::mpsc;
use futures::{FutureExt, StreamExt};

use fp_state::management::{DkgAgreement, QualifiedLogs};
use fp_core::csprng;

use super::ceremony::{DkgError, DkgOutput};
use super::frame::{digest32, DkgFrame};
use super::{Faults, IdBatch};
use crate::{Suite, Var};

/// Re-broadcast interval for still-pending fetch-by-digest requests in phase 5a (an agreed
/// log this node lacks): short enough to beat the phase deadline comfortably, long enough
/// not to spam peers that are still decoding.
const FETCH_RETRY_INTERVAL: Duration = Duration::from_millis(200);

// ----- shared per-round state + loop/serve helpers for the phases -----

/// The round-wide resources every phase shares — the p2p sender, the runtime
/// clock (phase deadlines), this node's identity, the agreed committees, the
/// deterministic round [`Info`], and the per-phase deadline — grouped so each
/// phase's signature carries only the state that phase actually transforms.
pub(super) struct RoundCtx<S, E> {
    pub(super) sender: S,
    pub(super) context: E,
    pub(super) my_pk: PublicKey,
    pub(super) dealer_set: Set<PublicKey>,
    pub(super) player_set: Set<PublicKey>,
    pub(super) info: Info<Var, PublicKey>,
    pub(super) phase_timeout: Duration,
}

/// All distinct verified log variants gathered for one dealer (phase 4), keyed
/// by the SHA-256 digest of the *signed* log (its cross-node identity). Each
/// variant keeps its checked `DealerLog` (for finalize) alongside the raw
/// signed-log bytes (to re-serve on a peer's fetch-by-digest — see phase 5).
pub(super) type Variants = BTreeMap<[u8; 32], (DealerLog<Var, PublicKey>, Bytes)>;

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

/// Answer one fetch-by-digest request: if we hold the signed log `digest` names,
/// reply to `from` with its raw bytes in an `R` frame. Shared by phase 5a's
/// select (peers fetch while we fetch) and the phase 5c grace loop.
fn serve_fetch<S>(
    sender: &mut S,
    signed_by_digest: &HashMap<[u8; 32], Bytes>,
    from: PublicKey,
    digest: [u8; 32],
) where
    S: Sender<PublicKey = PublicKey>,
{
    if let Some(bytes) = signed_by_digest.get(&digest) {
        sender.send(Recipients::One(from), DkgFrame::fetch_resp_raw(bytes.as_ref()), false);
    }
}

// ----- the phases (called in order by `Ceremony::run`; do not reorder) -----

/// Phase 1 (deal), dealer-only: `Dealer::start` → unicast each player its
/// `priv_msg` (`"V"`) + broadcast the `pub_msg` (`"P"`). Returns the started
/// dealer (with our own deal and self-ack already applied) for phase 3.
///
/// This is **key generation** — one of the three draws that must stay OS-seeded
/// (see [`fp_core::rng`]): the secret polynomial `Dealer::start` samples becomes this
/// node's contribution to the group key, so a predictable RNG here hands the adversary
/// the epoch key. A fresh [`csprng`] is minted per phase rather than one being held
/// across the ceremony.
pub(super) fn phase_deal<S, E>(
    ctx: &mut RoundCtx<S, E>,
    my_key: &PrivateKey,
    prior_share: Option<Share>,
    player: &mut Player<Var, PrivateKey>,
) -> Result<Dealer<Var, PrivateKey>, DkgError>
where
    S: Sender<PublicKey = PublicKey>,
{
    let (mut dealer, pub_msg, priv_msgs) =
        Dealer::<Var, PrivateKey>::start::<Faults>(csprng(), ctx.info.clone(), my_key.clone(), prior_share)
            .map_err(|e| DkgError::Protocol(format!("dealer start: {e:?}")))?;
    let mut others = Vec::with_capacity(ctx.player_set.len());
    for (player_pk, priv_msg) in priv_msgs {
        if player_pk == ctx.my_pk {
            // Feed my own deal to my own player locally (don't rely on p2p
            // self-delivery); ack it into my own dealer. `Verdict::Valid` is commonware
            // 2026.5's `Some` — that API collapsed today's `Skip`/`Fault` into `None`, and
            // neither is reachable for our own correctly-formed deal.
            if let Verdict::Valid(ack) =
                player.dealer_message::<Faults>(ctx.my_pk.clone(), pub_msg.clone(), priv_msg)
            {
                let _ = dealer.receive_player_ack(ctx.my_pk.clone(), ack);
            }
        } else {
            ctx.sender.send(Recipients::One(player_pk.clone()), DkgFrame::DealerPriv(priv_msg).encode(), false);
            others.push(player_pk);
        }
    }
    ctx.sender.send(Recipients::Some(others), DkgFrame::DealerPub(pub_msg).encode(), false);
    Ok(dealer)
}

/// Phase 2 (ack): as a player, buffer each dealer's `(pub, priv)` halves until
/// both are present, then `dealer_message` → unicast a `PlayerAck` (`"A"`) back
/// to that dealer. Returns how many dealers were processed (incl. self). The two
/// halves arrive interleaved on separate channels (and a closed channel must not
/// end the phase early), so this keeps its own select loop instead of
/// [`gather_until`].
pub(super) async fn phase_ack<S, E>(
    ctx: &mut RoundCtx<S, E>,
    player: &mut Player<Var, PrivateKey>,
    pub_rx: &mut mpsc::UnboundedReceiver<(PublicKey, DealerPubMsg<Var>)>,
    priv_rx: &mut mpsc::UnboundedReceiver<(PublicKey, DealerPrivMsg)>,
    am_dealer: bool,
) -> usize
where
    S: Sender<PublicKey = PublicKey>,
    E: Clock,
{
    let mut done: HashSet<PublicKey> = HashSet::new();
    if am_dealer {
        done.insert(ctx.my_pk.clone()); // self handled in phase 1
    }
    let mut bufs: HashMap<PublicKey, (Option<DealerPubMsg<Var>>, Option<DealerPrivMsg>)> = HashMap::new();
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
        let ready: Vec<PublicKey> =
            bufs.iter().filter(|(_, (p, v))| p.is_some() && v.is_some()).map(|(k, _)| k.clone()).collect();
        for dpk in ready {
            let (p, v) = bufs.remove(&dpk).unwrap();
            // Ack only a `Valid` deal. commonware 2026.5 returned `Option` here and `None`
            // covered every case 2026.7 now splits into `Skip` (we already hold this dealer's
            // view) and `Fault` (dealer not in the set / bad pub_msg / bad priv_msg), so
            // withholding the ack for both preserves the prior behaviour exactly. `Fault` is
            // newly *distinguishable*, but acting on it (reporting/blocking the dealer) would
            // be a protocol change, not part of this migration. Note the existing design
            // already denies a faulty dealer the thing that matters: `done.insert` below
            // retires it either way, and with no ack from us its log cannot reach the
            // ack threshold needed to enter the qualified set.
            if let Verdict::Valid(ack) = player.dealer_message::<Faults>(dpk.clone(), p.unwrap(), v.unwrap()) {
                ctx.sender.send(Recipients::One(dpk.clone()), DkgFrame::PlayerAck(ack).encode(), false);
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
pub(super) async fn phase_log<S, E>(
    ctx: &mut RoundCtx<S, E>,
    dealer: Dealer<Var, PrivateKey>,
    ack_rx: &mut mpsc::UnboundedReceiver<(PublicKey, PlayerAck<PublicKey>)>,
) -> SignedDealerLog<Var, PrivateKey>
where
    S: Sender<PublicKey = PublicKey>,
    E: Clock,
{
    let mut acked: HashSet<PublicKey> = HashSet::new();
    acked.insert(ctx.my_pk.clone()); // self-ack from phase 1
    let mut st = (dealer, acked);
    gather_until(
        &ctx.context,
        ctx.phase_timeout,
        ack_rx,
        &mut st,
        |(_, acked)| acked.len() >= ctx.player_set.len(),
        |(dealer, acked), (from, ack)| {
            if ctx.player_set.position(&from).is_some()
                && !acked.contains(&from)
                && dealer.receive_player_ack(from.clone(), ack).is_ok()
            {
                acked.insert(from);
            }
        },
    )
    .await;
    let (dealer, _) = st;
    let signed = dealer.finalize::<Faults>();
    let others: Vec<PublicKey> = ctx.player_set.iter().filter(|p| **p != ctx.my_pk).cloned().collect();
    ctx.sender.send(Recipients::Some(others), DkgFrame::DealerLog(signed.clone()).encode(), false);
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
pub(super) async fn phase_gather_logs<S, E>(
    ctx: &RoundCtx<S, E>,
    my_log: Option<SignedDealerLog<Var, PrivateKey>>,
    log_rx: &mut mpsc::UnboundedReceiver<(PublicKey, SignedDealerLog<Var, PrivateKey>)>,
) -> BTreeMap<PublicKey, Variants>
where
    E: Clock,
{
    let mut have: BTreeMap<PublicKey, Variants> = BTreeMap::new();
    let ingest = |signed: SignedDealerLog<Var, PrivateKey>, have: &mut BTreeMap<PublicKey, Variants>| {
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
                have.entry(dpk).or_default().entry(digest).or_insert((log, enc));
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
pub(super) async fn phase_agree<A>(
    agreement: A,
    round: u64,
    have: &BTreeMap<PublicKey, Variants>,
) -> Result<QualifiedLogs<Suite>, DkgError>
where
    A: DkgAgreement,
{
    let mut mine: QualifiedLogs<Suite> = have
        .iter()
        .filter(|(_, variants)| variants.len() == 1)
        .map(|(pk, variants)| (pk.clone(), *variants.keys().next().expect("len == 1")))
        .collect();
    mine.sort_by(|a, b| a.0.cmp(&b.0));
    agreement.agree(round, mine).await.map_err(|e| DkgError::Agreement(e.to_string()))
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
/// shape from [`gather_until`].
pub(super) async fn phase_fetch_missing<S, E>(
    ctx: &mut RoundCtx<S, E>,
    canonical: &QualifiedLogs<Suite>,
    have: &mut BTreeMap<PublicKey, Variants>,
    signed_by_digest: &HashMap<[u8; 32], Bytes>,
    req_rx: &mut mpsc::UnboundedReceiver<(PublicKey, [u8; 32])>,
    resp_rx: &mut mpsc::UnboundedReceiver<(PublicKey, SignedDealerLog<Var, PrivateKey>)>,
) -> Result<(), DkgError>
where
    S: Sender<PublicKey = PublicKey>,
    E: Clock,
{
    let wanted: HashMap<[u8; 32], PublicKey> = canonical
        .iter()
        .filter(|(dpk, d)| have.get(dpk).is_none_or(|v| !v.contains_key(d)))
        .map(|(dpk, d)| (*d, dpk.clone()))
        .collect();
    if wanted.is_empty() {
        return Ok(());
    }
    let peers: Vec<PublicKey> = ctx.player_set.iter().filter(|p| **p != ctx.my_pk).cloned().collect();
    let mut pending: HashSet<[u8; 32]> = wanted.keys().copied().collect();
    let deadline = ctx.context.sleep(ctx.phase_timeout).fuse();
    futures::pin_mut!(deadline);
    'fetch: loop {
        for d in &pending {
            ctx.sender.send(Recipients::Some(peers.clone()), DkgFrame::FetchReq(*d).encode(), false);
        }
        let retry = ctx.context.sleep(FETCH_RETRY_INTERVAL).fuse();
        futures::pin_mut!(retry);
        loop {
            futures::select! {
                _ = deadline => break 'fetch,
                _ = retry => break, // re-broadcast the still-pending requests
                // Serve peers concurrently while we fetch (a peer may be fetching from us).
                m = req_rx.next() => if let Some((from, digest)) = m {
                    serve_fetch(&mut ctx.sender, signed_by_digest, from, digest);
                },
                m = resp_rx.next() => match m {
                    Some((_from, signed)) => {
                        let enc = signed.encode();
                        let digest = digest32(enc.as_ref());
                        if let Some(expected) = wanted.get(&digest) {
                            if pending.contains(&digest) {
                                if let Some((dpk, log)) = signed.check(&ctx.info) {
                                    if dpk == *expected && ctx.dealer_set.position(&dpk).is_some() {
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
        .finalize::<Faults, IdBatch>(&mut csprng(), logs, &Sequential)
        .map_err(|e| DkgError::Protocol(format!("player finalize: {e:?}")))
}

/// Phase 5c (serve): keep answering peers' fetches before returning.
///
/// We finalized, but a slower peer may still need a log we hold. Returning now
/// would tear down our reader (the runtime aborts a completed task's subtree),
/// so we linger, serving fetch requests, until one full `phase_timeout` passes
/// with no request. The initial idle window bridges the gather-deadline gap
/// between an early finisher and a straggler's first request; each request
/// resets it, so we serve exactly as long as peers keep fetching.
pub(super) async fn phase_serve_grace<S, E>(
    ctx: &mut RoundCtx<S, E>,
    signed_by_digest: &HashMap<[u8; 32], Bytes>,
    req_rx: &mut mpsc::UnboundedReceiver<(PublicKey, [u8; 32])>,
) where
    S: Sender<PublicKey = PublicKey>,
    E: Clock,
{
    loop {
        let idle = ctx.context.sleep(ctx.phase_timeout).fuse();
        futures::pin_mut!(idle);
        futures::select! {
            _ = idle => break,
            m = req_rx.next() => match m {
                Some((from, digest)) => serve_fetch(&mut ctx.sender, signed_by_digest, from, digest),
                None => break,
            },
        }
    }
}
