//! # Distributed Key Generation over commonware-p2p (spec-0004 §4 "Birth")
//!
//! The real, no-dealer DKG: every committee member runs **both a Dealer and a
//! Player** of commonware's Feldman–Desmedt protocol, exchanges the protocol
//! messages over p2p, and finalizes **only its own share** `s_{e,i}`. The group
//! key `k_e` is the sum of the dealers' secrets and is **never assembled
//! anywhere** — no process ever holds it (S1). This replaces the single-process
//! `fp_state::management::dkg::LocalCommittee::generate` (a trusted-dealer simulation)
//! for any real deployment.
//!
//! Each node's `ed25519` key is **both** its p2p identity and its DKG identity
//! (`IdentityPublic<PsoFpV1> = ed25519::PublicKey`), so messages route by their
//! authenticated p2p sender.
//!
//! ## Protocol (four deadline-bounded phases)
//!
//! 1. **Deal** — as a dealer: `Dealer::start` → broadcast `pub_msg` (`"P"`) +
//!    unicast each player its `priv_msg` (`"V"`). The dealer's *own* share is fed
//!    to its own player locally (not over the wire), so it never depends on p2p
//!    self-delivery.
//! 2. **Ack** — as a player: for each dealer's `(pub, priv)`, `dealer_message` →
//!    unicast a `PlayerAck` (`"A"`) back to that dealer.
//! 3. **Log** — as a dealer: collect acks (`receive_player_ack`), `finalize` →
//!    broadcast the `SignedDealerLog` (`"L"`).
//! 4. **Finalize** — as a player: collect + `check` signed logs into `Logs`, then
//!    `player.finalize` → `(sharing = PK_e + each Y_i, my own share)`.
//!
//! A demux reader task owns the p2p receiver and routes the four message kinds
//! into channels, so messages that arrive out of phase are buffered, not dropped.
//!
//! Faults: under `N3f1` the protocol completes from a quorum (`t = 2f+1`) of
//! qualified dealers; an absent or invalid dealer is simply excluded (its log
//! never enters `Logs`, or fails `player.finalize`'s verification).
//!
//! ## Agreement (important)
//!
//! Phase 4 gathers the dealer logs a node can verify, keyed by dealer with the
//! SHA-256 digest of each signed log. Phase 4.5 then runs them through the
//! [`DkgAgreement`] seam: the node proposes its `(dealer, digest)` set and adopts
//! the **canonical** set the agreement returns; phase 5 finalizes over **exactly**
//! that set, so `Logs::select` (deterministic, by dealer key) yields the **same
//! `PK_e`** on every honest node.
//!
//! Phase 4 keeps **all** distinct log variants per dealer (a `BTreeMap` keyed by
//! digest), so a dealer that **equivocates** — signs two different logs — is
//! *detected* (≥2 variants) and **excluded** from the proposed set: we refuse to
//! qualify a provably-Byzantine dealer rather than gamble on a variant (recording
//! the wrong one would be unsound, since `Player::finalize` pairs the selected
//! commitment with our own received share). The honest dealers still form a usable
//! threshold key.
//!
//! The seam's strength is the agreement impl. With [`LocalAgreement`](crate::LocalAgreement) a node
//! trusts its **own** gathered set — fine on the happy path (same logs ⇒ same
//! set), but a *silent fork* is still possible if a deadline fires before a slow
//! dealer's log arrives, so honest nodes finalize over **different** dealer sets;
//! such a fork is **detected, not prevented** (the caller, e.g. `fp-server`,
//! compares every node's `PK_e`). The consensus-backed impl (spec-0004 §5) closes
//! that gap by agreeing one canonical set through the management plane before
//! anyone finalizes. And a node that never received an agreed dealer's log
//! **fetches it by digest** (phase 5a): it requests the missing digest from its
//! peers; every node serves the logs it holds (inline, through phase 5 and a
//! post-finalize grace window) and the reply is verified end-to-end (`check` +
//! digest + membership), so a log that raced one node's deadline no longer drops
//! it below quorum. A fetch that still fails by the deadline fails the round
//! loudly (retryable) rather than finalizing a divergent key.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::num::NonZeroU32;
use std::time::{Duration, Instant};

use bytes::Bytes;
use commonware_codec::{Decode, Encode};
use commonware_cryptography::bls12381::dkg::feldman_desmedt::{
    Dealer, DealerLog, DealerPrivMsg, DealerPubMsg, Info, Logs, Output, Player, PlayerAck,
    SignedDealerLog, Verdict,
};
use commonware_cryptography::bls12381::primitives::{group::Share, sharing::Mode};
use commonware_cryptography::ed25519::{PrivateKey, PublicKey};
use commonware_cryptography::{Hasher, Sha256, Signer};
use commonware_parallel::Sequential;
use commonware_p2p::{Receiver, Recipients, Sender};
use commonware_runtime::{Clock, Spawner};
use commonware_utils::ordered::Set;
use futures::channel::mpsc;
use futures::{FutureExt, StreamExt};
use thiserror::Error;

use fp_state::management::{DkgAgreement, QualifiedLogs};
use fp_core::{csprng, FpSuite, Sharing};

use crate::{Suite, Var};

/// Re-broadcast interval for still-pending fetch-by-digest requests in phase 5a (an agreed
/// log this node lacks): short enough to beat the phase deadline comfortably, long enough
/// not to spam peers that are still decoding.
const FETCH_RETRY_INTERVAL: Duration = Duration::from_millis(200);

type Faults = <Suite as FpSuite>::Faults;
type IdBatch = <Suite as FpSuite>::IdentityBatch;
/// The Feldman–Desmedt output for our suite (carries `PK_e` + the players).
pub type DkgOutput = Output<Var, PublicKey>;

/// The result of a node's DKG / reshare round: the public `sharing` (`PK_e` +
/// each `Y_{e,i}`, identical across honest nodes), this node's own secret
/// `share`, and the full `output`. To **reshare** later (same `k_e`, new
/// committee), pass this round's `output` as `previous` and `share` as
/// `prior_share` to the next [`dkg_run`].
pub struct DkgShare {
    /// `PK_e` + each `Y_{e,i}`.
    pub sharing: Sharing<Var>,
    /// This node's secret share `s_{e,i}`.
    pub share: Share,
    /// The full round output — feed as `previous` to a reshare.
    pub output: DkgOutput,
}

/// Why a distributed DKG round failed for this node.
#[derive(Debug, Error)]
pub enum DkgError {
    /// Bad configuration (empty player set, etc.).
    #[error("dkg config: {0}")]
    Config(&'static str),
    /// A commonware Feldman–Desmedt step failed.
    #[error("dkg protocol: {0}")]
    Protocol(String),
    /// The agreement step (settling the canonical qualified-log set through the
    /// management consensus) failed or was abandoned for this round.
    #[error("dkg agreement: {0}")]
    Agreement(String),
}

/// SHA-256 of `bytes` as a fixed 32-byte array — the stable identity of a
/// `SignedDealerLog` that the agreement compares across nodes.
fn digest32(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(bytes);
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

// ----- wire framing: one prefix byte + the codec-encoded payload -----

fn frame(tag: u8, payload: &[u8]) -> Bytes {
    let mut b = Vec::with_capacity(1 + payload.len());
    b.push(tag);
    b.extend_from_slice(payload);
    Bytes::from(b)
}

// ----- demux channels: one per message kind, split into sender/receiver halves -----

/// The sender half of the demux — one channel per message kind, moved into
/// [`dkg_reader`] (the receiver half stays with [`dkg_run`]'s phases).
struct DkgDemux {
    pub_tx: mpsc::UnboundedSender<(PublicKey, DealerPubMsg<Var>)>,
    priv_tx: mpsc::UnboundedSender<(PublicKey, DealerPrivMsg)>,
    ack_tx: mpsc::UnboundedSender<(PublicKey, PlayerAck<PublicKey>)>,
    log_tx: mpsc::UnboundedSender<(PublicKey, SignedDealerLog<Var, PrivateKey>)>,
    req_tx: mpsc::UnboundedSender<(PublicKey, [u8; 32])>,
    resp_tx: mpsc::UnboundedSender<(PublicKey, SignedDealerLog<Var, PrivateKey>)>,
}

/// The receiver half of the demux, drained phase-by-phase by [`dkg_run`]:
/// messages that arrive out of phase sit buffered in their (unbounded) channel,
/// not dropped. The effective cap lives upstream: the p2p DKG channel admits at
/// most `DKG_QUOTA_PER_S` (1024 msg/s, `fp-types/src/lib.rs:60`) per peer, and
/// every phase is bounded by its `phase_timeout` deadline — so buffered depth is
/// quota × deadline per peer, never open-ended.
struct DkgChannels {
    pub_rx: mpsc::UnboundedReceiver<(PublicKey, DealerPubMsg<Var>)>,
    priv_rx: mpsc::UnboundedReceiver<(PublicKey, DealerPrivMsg)>,
    ack_rx: mpsc::UnboundedReceiver<(PublicKey, PlayerAck<PublicKey>)>,
    log_rx: mpsc::UnboundedReceiver<(PublicKey, SignedDealerLog<Var, PrivateKey>)>,
    req_rx: mpsc::UnboundedReceiver<(PublicKey, [u8; 32])>,
    resp_rx: mpsc::UnboundedReceiver<(PublicKey, SignedDealerLog<Var, PrivateKey>)>,
}

/// Create the six demux channels: the sender half for [`dkg_reader`], the
/// receiver half for [`dkg_run`]. All six are unbounded (buffered-not-dropped
/// is the point); [`DkgChannels`] documents the effective cap.
fn dkg_channels() -> (DkgDemux, DkgChannels) {
    let (pub_tx, pub_rx) = mpsc::unbounded();
    let (priv_tx, priv_rx) = mpsc::unbounded();
    let (ack_tx, ack_rx) = mpsc::unbounded();
    let (log_tx, log_rx) = mpsc::unbounded();
    let (req_tx, req_rx) = mpsc::unbounded();
    let (resp_tx, resp_rx) = mpsc::unbounded();
    (
        DkgDemux { pub_tx, priv_tx, ack_tx, log_tx, req_tx, resp_tx },
        DkgChannels { pub_rx, priv_rx, ack_rx, log_rx, req_rx, resp_rx },
    )
}

/// The demux reader: owns the p2p receiver, decodes each frame by its prefix, and
/// routes the typed message (tagged with its authenticated p2p sender) to the
/// matching phase channel. Runs until the receiver closes.
async fn dkg_reader<R>(mut receiver: R, n_players: NonZeroU32, demux: DkgDemux)
where
    R: Receiver<PublicKey = PublicKey>,
{
    let DkgDemux { pub_tx, priv_tx, ack_tx, log_tx, req_tx, resp_tx } = demux;
    while let Ok((from, buf)) = receiver.recv().await {
        let b = buf.as_ref();
        let Some((&tag, payload)) = b.split_first() else { continue };
        match tag {
            b'P' => {
                if let Ok(m) = <DealerPubMsg<Var>>::decode_cfg(payload, &n_players) {
                    let _ = pub_tx.unbounded_send((from, m));
                }
            }
            b'V' => {
                if let Ok(m) = <DealerPrivMsg>::decode_cfg(payload, &()) {
                    let _ = priv_tx.unbounded_send((from, m));
                }
            }
            b'A' => {
                if let Ok(m) = <PlayerAck<PublicKey>>::decode_cfg(payload, &()) {
                    let _ = ack_tx.unbounded_send((from, m));
                }
            }
            b'L' => {
                if let Ok(m) = <SignedDealerLog<Var, PrivateKey>>::decode_cfg(payload, &n_players) {
                    let _ = log_tx.unbounded_send((from, m));
                }
            }
            // Fetch-by-digest (spec-0004 §5): `Q` = a 32-byte log digest requested by
            // `from`; `R` = a signed log served in reply (decoded like `L`).
            b'Q' => {
                if let Ok(digest) = <[u8; 32]>::try_from(payload) {
                    let _ = req_tx.unbounded_send((from, digest));
                }
            }
            b'R' => {
                if let Ok(m) = <SignedDealerLog<Var, PrivateKey>>::decode_cfg(payload, &n_players) {
                    let _ = resp_tx.unbounded_send((from, m));
                }
            }
            _ => {}
        }
    }
}

// ----- shared per-round state + loop/serve helpers for the phases -----

/// The round-wide resources every phase shares — the p2p sender, the runtime
/// clock (phase deadlines), this node's identity, the agreed committees, the
/// deterministic round [`Info`], and the per-phase deadline — grouped so each
/// phase's signature carries only the state that phase actually transforms.
struct RoundCtx<S, E> {
    sender: S,
    context: E,
    my_pk: PublicKey,
    dealer_set: Set<PublicKey>,
    player_set: Set<PublicKey>,
    info: Info<Var, PublicKey>,
    phase_timeout: Duration,
}

/// All distinct verified log variants gathered for one dealer (phase 4), keyed
/// by the SHA-256 digest of the *signed* log (its cross-node identity). Each
/// variant keeps its checked `DealerLog` (for finalize) alongside the raw
/// signed-log bytes (to re-serve on a peer's fetch-by-digest — see phase 5).
type Variants = BTreeMap<[u8; 32], (DealerLog<Var, PublicKey>, Bytes)>;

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
        sender.send(Recipients::One(from), frame(b'R', bytes.as_ref()), false);
    }
}

// ----- the phases (called in order by `dkg_run`; do not reorder) -----

/// Phase 1 (deal), dealer-only: `Dealer::start` → unicast each player its
/// `priv_msg` (`"V"`) + broadcast the `pub_msg` (`"P"`). Returns the started
/// dealer (with our own deal and self-ack already applied) for phase 3.
///
/// This is **key generation** — one of the three draws that must stay OS-seeded
/// (see [`fp_core::rng`]): the secret polynomial `Dealer::start` samples becomes this
/// node's contribution to the group key, so a predictable RNG here hands the adversary
/// the epoch key. A fresh [`csprng`] is minted per phase rather than one being held
/// across the ceremony.
fn phase_deal<S, E>(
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
    let pub_bytes = pub_msg.encode();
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
            ctx.sender.send(Recipients::One(player_pk.clone()), frame(b'V', &priv_msg.encode()), false);
            others.push(player_pk);
        }
    }
    ctx.sender.send(Recipients::Some(others), frame(b'P', &pub_bytes), false);
    Ok(dealer)
}

/// Phase 2 (ack): as a player, buffer each dealer's `(pub, priv)` halves until
/// both are present, then `dealer_message` → unicast a `PlayerAck` (`"A"`) back
/// to that dealer. Returns how many dealers were processed (incl. self). The two
/// halves arrive interleaved on separate channels (and a closed channel must not
/// end the phase early), so this keeps its own select loop instead of
/// [`gather_until`].
async fn phase_ack<S, E>(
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
                ctx.sender.send(Recipients::One(dpk.clone()), frame(b'A', &ack.encode()), false);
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
async fn phase_log<S, E>(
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
    ctx.sender.send(Recipients::Some(others), frame(b'L', &signed.encode()), false);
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
async fn phase_gather_logs<S, E>(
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
async fn phase_agree<A>(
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
async fn phase_fetch_missing<S, E>(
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
            ctx.sender.send(Recipients::Some(peers.clone()), frame(b'Q', d), false);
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
fn phase_finalize(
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
async fn phase_serve_grace<S, E>(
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

/// Run one distributed DKG / reshare round for **this** node and return the
/// public `sharing` (`PK_e` + each `Y_{e,i}`, identical across all honest nodes)
/// and **this node's own secret share**. `k_e` is never reconstructed.
///
/// `my_key` is the node's ed25519 identity (p2p + DKG). `dealer_set`/`player_set`
/// are the agreed committees (public, identical across nodes). `prior_share` +
/// `previous` are `Some` only for a reshare (carry the same `k_e` forward).
/// `phase_timeout` bounds each of the four phases. `agreement` settles the
/// canonical qualified-dealer-log set (pass [`LocalAgreement`](crate::LocalAgreement) for the legacy
/// trust-your-own-set behavior, or a consensus-backed impl to prevent forks).
///
/// **Precondition — the mesh must already be connected.** Real p2p DROPS a send to a
/// not-yet-connected peer (no buffering), so the caller must warm the node mesh before
/// invoking this (the all-in-one server does so with a warmup exchange). A robust
/// in-protocol readiness barrier needs a global ready-signal exchange (a per-node
/// "am I connected" probe doesn't guarantee every *peer* is ready when I deal) — a
/// follow-up, ideally coordinated by the mgmt consensus.
#[allow(clippy::too_many_arguments)]
#[tracing::instrument(skip_all, fields(round = round, n = player_set.len()))]
pub async fn dkg_run<S, R, E, A>(
    sender: S,
    receiver: R,
    context: E,
    my_key: PrivateKey,
    dealer_set: Set<PublicKey>,
    player_set: Set<PublicKey>,
    prior_share: Option<Share>,
    round: u64,
    namespace: Vec<u8>,
    previous: Option<DkgOutput>,
    phase_timeout: Duration,
    agreement: A,
) -> Result<DkgShare, DkgError>
where
    S: Sender<PublicKey = PublicKey>,
    R: Receiver<PublicKey = PublicKey>,
    E: Spawner + Clock,
    A: DkgAgreement,
{
    let n_players = NonZeroU32::new(player_set.len() as u32).ok_or(DkgError::Config("empty player set"))?;
    let my_pk = my_key.public_key();

    // Info is deterministic from the public inputs → identical across nodes.
    let info = Info::<Var, PublicKey>::new::<Faults>(
        &namespace,
        round,
        previous,
        Mode::default(),
        dealer_set.clone(),
        player_set.clone(),
    )
    .map_err(|e| DkgError::Protocol(format!("info: {e:?}")))?;

    // Spawn the demux reader.
    let (demux, mut chans) = dkg_channels();
    context.child("dkg_reader").spawn(move |_| dkg_reader(receiver, n_players, demux));

    // Every committee member is a player.
    let mut player = Player::<Var, PrivateKey>::new(info.clone(), my_key.clone())
        .map_err(|e| DkgError::Protocol(format!("player new: {e:?}")))?;
    let am_dealer = dealer_set.position(&my_pk).is_some();

    // The round-wide resources the phases share (see [`RoundCtx`]).
    let mut ctx = RoundCtx { sender, context, my_pk, dealer_set, player_set, info, phase_timeout };

    // Per-phase boot timing: this runs once per node at boot, so these one-shot `info` lines are
    // the DKG portion of the boot trace — they localize whether the DKG cost is ack/log/gather
    // (message round-trips, bounded by `phase_timeout` + arrivals), the consensus `agree` step,
    // or `finalize` (the Feldman–Desmedt share recovery CPU). `mark` is reset after each phase.
    let dkg_start = Instant::now();
    let mut mark = dkg_start;

    // ----- Phase 1 (deal): only if I'm a dealer -----
    let mut my_dealer = None;
    if am_dealer {
        my_dealer = Some(phase_deal(&mut ctx, &my_key, prior_share, &mut player)?);
    }
    tracing::info!(round, am_dealer, phase_ms = mark.elapsed().as_millis() as u64, "dkg phase 1 (deal) done");
    mark = Instant::now();

    // ----- Phase 2 (ack): as a player, process each dealer's (pub, priv) -----
    let dealers_processed = phase_ack(&mut ctx, &mut player, &mut chans.pub_rx, &mut chans.priv_rx, am_dealer).await;
    tracing::info!(round, dealers_processed, of = ctx.dealer_set.len(), phase_ms = mark.elapsed().as_millis() as u64, "dkg phase 2 (ack) done");
    mark = Instant::now();

    // ----- Phase 3 (log): as a dealer, collect acks → finalize → broadcast -----
    let mut my_log: Option<SignedDealerLog<Var, PrivateKey>> = None;
    if let Some(dealer) = my_dealer.take() {
        my_log = Some(phase_log(&mut ctx, dealer, &mut chans.ack_rx).await);
    }
    tracing::info!(round, produced_log = my_log.is_some(), phase_ms = mark.elapsed().as_millis() as u64, "dkg phase 3 (log) done");
    mark = Instant::now();

    // ----- Phase 4 (gather): collect each dealer's verified log VARIANTS -----
    let mut have = phase_gather_logs(&ctx, my_log.take(), &mut chans.log_rx).await;
    tracing::info!(round, dealers_gathered = have.len(), of = ctx.dealer_set.len(), phase_ms = mark.elapsed().as_millis() as u64, "dkg phase 4 (gather) done");
    mark = Instant::now();

    // Index our gathered logs by digest so we can SERVE them (by digest) to any
    // peer whose agreed set names a log it never received. We serve INLINE — from
    // phase 5a's select and a post-finalize grace loop — because a task spawned as
    // a child of `dkg_run` is aborted the instant `dkg_run` returns (the runtime
    // aborts a completed task's whole subtree), which would strand a late fetcher.
    let signed_by_digest: HashMap<[u8; 32], Bytes> = have
        .values()
        .flat_map(|variants| variants.iter().map(|(d, (_, bytes))| (*d, bytes.clone())))
        .collect();

    // ----- Phase 4.5 (agree): settle the canonical qualified set -----
    let canonical = phase_agree(agreement, round, &have).await?;
    tracing::info!(round, agreed = canonical.len(), phase_ms = mark.elapsed().as_millis() as u64, "dkg phase 4.5 (agree via FS consensus) done");
    mark = Instant::now();

    // ----- Phase 5a (fetch): retrieve any agreed log we don't already hold -----
    phase_fetch_missing(&mut ctx, &canonical, &mut have, &signed_by_digest, &mut chans.req_rx, &mut chans.resp_rx)
        .await?;

    // ----- Phase 5b (finalize): record exactly the agreed variant per dealer -----
    let (output, share) = phase_finalize(&ctx.info, player, &canonical, &have)?;
    tracing::info!(
        round,
        phase_ms = mark.elapsed().as_millis() as u64,
        total_ms = dkg_start.elapsed().as_millis() as u64,
        "dkg phase 5 (fetch+finalize) done — round complete"
    );

    // ----- Phase 5c (serve): keep answering peers' fetches before returning -----
    phase_serve_grace(&mut ctx, &signed_by_digest, &mut chans.req_rx).await;

    Ok(DkgShare { sharing: output.public().clone(), share, output })
}
