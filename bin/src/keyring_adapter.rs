//! Production adapters for the keyring driver's §3.5 seams — [`GenerationSink`] over the
//! host's real Evaluate-actor mailbox ([`EvalMailbox`]), [`DkgRound`] over the real
//! [`Ceremony`], and [`EpochSigner`] over the host's [`DirectGateway`] — the same adapter
//! move [`crate::fs_adapter`] makes for `FsMailbox` → `DedupBackend`. The [`KeyringDriver`](fp_consensus::KeyringDriver) is generic over these
//! traits, so `fp-consensus` carries no fp-p2p dependency; this module (assembled in
//! `engine/wiring.rs`) is where the two crates actually meet.
//!
//! # Share durability (P2) is structural — the ceremony persists, the adapter supplies the store
//!
//! Durability has exactly ONE owner: [`Ceremony::run`] itself persists the round's dealer-log
//! transcripts (proposable/pinned/fetched — so a pinned agreement is completable from disk on
//! any retry) and the completed `(share, output)` through its **required**
//! [`fp_p2p::ShareStore`] seam, all **before `run` returns `Ok`**. [`CeremonyRound`] only
//! passes bin's [`ShareFileStore`] (plus the `keep` retention window) into the construction;
//! it must NOT persist the returned share again (idempotent, but one owner). The driver only
//! ever submits the round's `Finalize` and installs/serves the share AFTER `run` returns, so
//! the invariant *a share is durable before it is ever served* holds with the strongest
//! ordering available: durable before the `Finalize` is even submitted. The store rides the
//! round executor rather than [`EvalSink`] because the [`GenerationSink`] seam deliberately
//! carries only `(epoch, generation, share)` — the full transcript (`DkgOutput`) the durable
//! record needs is visible bin-side only here. A persist failure fails the round loudly
//! (`DkgError::Persistence`, retryable at the driver's next trigger): serving a share — or
//! pinning an agreement over logs — that would not survive a restart is exactly the state
//! this seam exists to prevent.

use commonware_cryptography::ed25519::PublicKey;
use commonware_p2p::Sender;
use commonware_runtime::{Clock, Spawner};

use fp_consensus::keyring::{
    DkgRound, EpochSigner, GenerationSink, RoundError, RoundOutput, RoundParams, SinkClosed,
    StrayFetchResponder,
};
use fp_core::{FpSuite, Point, PsoFpV1, Share, Sharing};
use fp_p2p::{Ceremony, DirectGateway, EvalMailbox, ShareStore as _};
use fp_state::management::DkgAgreement;

use crate::sharefile::ShareFileStore;

type Var = <PsoFpV1 as FpSuite>::Variant;

/// [`GenerationSink`] over the host's ONE Evaluate actor: `install_generation` is the
/// reliable share-ring install (`Err` only when the actor is gone → [`SinkClosed`]),
/// `install_view` the fire-and-forget pinned-view publish. By the time either is called for
/// a freshly-dealt generation, its durable record is already on disk (see the module doc —
/// the [`Ceremony`] persisted it before the driver got the round back).
pub struct EvalSink {
    /// The host's ONE Evaluate mailbox (the actor that owns the share ring).
    pub mailbox: EvalMailbox,
    /// The lifecycle bridge's ShareInstalled feed (`docs/engine-state-machine.md` §2.3):
    /// each successful share-ring install reports its epoch, so a RelayOnly epoch this
    /// host re-admits to via a reshare round flips Live in the bridge's serving map — the
    /// machine's one back-edge. Fire-and-forget on an unbounded channel (at most one event
    /// per completed round); a closed receiver (a harness without the bridge) is ignored.
    pub installed: futures::channel::mpsc::UnboundedSender<u32>,
}

impl GenerationSink for EvalSink {
    async fn install_generation(
        &mut self,
        epoch: u32,
        generation: u32,
        share: Share,
        att_share: Share,
    ) -> Result<(), SinkClosed> {
        self.mailbox
            .install_generation(epoch, generation, share, att_share)
            .await
            .map_err(|_| SinkClosed)?;
        let _ = self.installed.unbounded_send(epoch);
        Ok(())
    }

    fn install_view(
        &mut self,
        epoch: u32,
        generation: u32,
        sharing: Sharing<Var>,
        att_sharing: Sharing<Var>,
    ) {
        self.mailbox
            .install_view(epoch, generation, sharing, att_sharing);
    }
}

/// [`DkgRound`] over the real [`Ceremony`]: constructs it field-for-field from the round
/// params — plus this adapter's [`store`](Self::store) and [`keep`](Self::keep), the
/// ceremony's required durability seam — and spawns it `.shared(true)` on the adapter's own
/// context (the ceremony's BLS work must stay off the cooperative pool). Rounds are
/// serialized by the driver, so one spawned ceremony at a time.
///
/// **P2 persist-before-return is the ceremony's own invariant now** (see the module doc):
/// `Ceremony::run` persists the round's dealer-log transcripts and the completed
/// `(share, output)` through [`ShareFileStore`] (0600-at-open, atomic tmp+fsync+rename,
/// zeroizing codec for the share record, best-effort prune to the newest `keep`
/// generations) before it returns `Ok` — the driver installs and serves only what `run`
/// returned, so no share is ever served that a restart would lose, and no pinned agreement
/// exists whose transcripts a retry could not fetch. This adapter therefore does NOT
/// persist anything itself (one owner); a persist failure inside the ceremony is a failed
/// round (`DkgError::Persistence`, flattened into [`RoundError::Ceremony`]).
pub struct CeremonyRound<E> {
    /// The adapter-owned spawn context (a child of the engine's, labeled at wiring).
    pub ctx: E,
    /// The durable share store, handed INTO each [`Ceremony`] — one per node, rooted at the
    /// node's storage directory (the same directory the FS partitions live in,
    /// `Config::storage_dir`).
    pub store: ShareFileStore,
    /// `N = active_generations` — the one retention number, here the DISK window the
    /// ceremony hands [`fp_p2p::ShareStore::persist`]: after the completed-share persist,
    /// generations of the epoch older than the newest `keep` are pruned (best-effort; see
    /// the [`fp_p2p::ShareStore`] contract).
    pub keep: usize,
}

impl<E> DkgRound for CeremonyRound<E>
where
    E: Spawner + Clock + Send + Sync + 'static,
{
    async fn run<S, A>(&mut self, params: RoundParams<S, A>) -> Result<RoundOutput, RoundError>
    where
        S: Sender<PublicKey = PublicKey>,
        A: DkgAgreement + 'static,
    {
        let RoundParams {
            sender,
            receiver,
            my_key,
            dealer_set,
            player_set,
            prior_share,
            prior_att_share,
            round,
            namespace,
            previous,
            previous_att,
            phase_timeout,
            agreement,
            min_acks,
        } = params;
        // The ceremony persists for itself (transcripts at the propose/pin/fetch points, the
        // completed share before returning — see the module doc), so the adapter's only job
        // is handing it the store and the retention window.
        let store = self.store.clone();
        let keep = self.keep;
        let handle = self.ctx.child("keyring_dkg").shared(true).spawn(move |c| {
            Ceremony {
                sender,
                receiver,
                context: c,
                my_key,
                dealer_set,
                player_set,
                prior_share,
                prior_att_share,
                round,
                namespace,
                previous,
                previous_att,
                phase_timeout,
                agreement,
                store,
                keep,
                min_acks,
            }
            .run()
        });
        match handle.await {
            Ok(Ok(s)) => Ok(RoundOutput {
                sharing: s.sharing,
                share: s.share,
                output: s.output,
                att_sharing: s.att_sharing,
                att_share: s.att_share,
                att_output: s.att_output,
            }),
            Ok(Err(e)) => Err(RoundError::Ceremony(e.to_string())),
            Err(e) => Err(RoundError::Task(format!("{e:?}"))),
        }
    }
}

/// [`EpochSigner`] over the host's [`DirectGateway`]: one `"N"` fan-out under this host's
/// epoch-`e` attestation share for epoch `e+1`'s directory entry, combined and verified
/// against `PK_att` inside the gateway before the driver re-verifies and submits it.
pub struct EntrySigner<S, E>(pub DirectGateway<S, E>);

impl<S, E> EpochSigner for EntrySigner<S, E>
where
    S: Sender<PublicKey = PublicKey>,
    E: Spawner + Clock + Send + Sync + 'static,
{
    async fn sign_epoch_entry(
        &self,
        epoch: u32,
        target: u32,
        digest: [u8; 32],
    ) -> Result<Point<PsoFpV1>, String> {
        self.0
            .sign_epoch_entry(epoch, target, &digest)
            .await
            .map(|(sig, _)| sig)
            .map_err(|e| e.to_string())
    }
}

/// [`StrayFetchResponder`] over the SAME durable [`ShareFileStore`] the ceremonies persist
/// through: the standing serve half of the pinned-round retry story. A ceremony serves its
/// round's fetches only while it runs (plus a grace window); once every peer completed a
/// round, its transcripts exist on each node's disk but nothing answers for them — this
/// responder, consulted by the keyring channel's persistent reader for every frame tagged
/// with a round the node is NOT running, closes that gap for the transcripts' whole life
/// (they retire with their epoch's `delete_epoch` sweep, after which `load_logs` is simply
/// empty and the fetch is dropped again).
///
/// **The reader stays dumb; the bound lives here**: [`fp_p2p::decode_fetch_request`] accepts
/// exactly the fixed-33-byte fetch-request frame — every other frame kind returns `None`
/// before any disk read, so stray deals/acks/logs are dropped precisely as before. The disk
/// read itself is one directory scan per genuine fetch, rate-bounded upstream by the DKG
/// channel's ingress quota (`fp_types::DKG_QUOTA_PER_S` = 1024/s per peer). The reply is
/// the stored raw bytes re-framed ([`fp_p2p::encode_fetch_response`] — byte-identical to the
/// ceremony's own serve path, golden-vector pinned); the fetching peer verifies it
/// end-to-end (decode + signature + digest + dealer-set membership) regardless of who
/// served, so a tampered store entry can only be ignored, never trusted.
pub struct StrayTranscriptServer {
    /// The node's one durable share/transcript store (`Config::storage_dir`) — the same
    /// store handed into every [`CeremonyRound`].
    pub store: ShareFileStore,
}

impl StrayFetchResponder for StrayTranscriptServer {
    fn respond(&self, round: u64, frame: &[u8]) -> Option<Vec<u8>> {
        let (lane, digest) = fp_p2p::decode_fetch_request(frame)?;
        let (_, raw) = self
            .store
            .load_logs(lane.round(round))
            .into_iter()
            .find(|(d, _)| *d == digest)?;
        Some(fp_p2p::encode_fetch_response(lane, &raw))
    }
}

#[cfg(test)]
mod tests {
    //! The RESIDUAL-2 scenario, end-to-end on the deterministic runtime + simulated p2p,
    //! with the REAL production pieces: a lone straggler retries a pinned round after every
    //! peer completed it — no live ceremony, no serve-grace window anywhere — and completes
    //! it by fetching the pinned transcripts from the peers' standing
    //! [`StrayTranscriptServer`]s (the keyring channel's persistent readers over each
    //! node's durable [`ShareFileStore`]).

    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use commonware_cryptography::ed25519;
    use commonware_cryptography::Signer as _;
    use commonware_math::algebra::Random as _;
    use commonware_p2p::simulated::{Config as NetConfig, Link, Network};
    use commonware_runtime::{deterministic, Quota, Runner as _, Supervisor as _};
    use commonware_utils::ordered::Set;

    use fp_consensus::keyring::KeyringDkgChannel;
    use fp_p2p::DkgShare;
    use fp_state::management::{AgreementError, QualifiedLogs};

    use super::*;

    type Suite = PsoFpV1;

    /// First proposer pins; everyone after adopts the pinned set — the S6 pin-is-forever
    /// shape, shared across both attempts (a retry consults the same pinned agreement).
    #[derive(Clone, Default)]
    struct PinningAgreement {
        /// round → pinned set (both lanes pin their own round). Test oracle, not production
        /// actor style.
        pinned: Arc<Mutex<std::collections::BTreeMap<u64, QualifiedLogs<Suite>>>>,
    }

    impl DkgAgreement for PinningAgreement {
        async fn agree(
            &self,
            round: u64,
            mine: QualifiedLogs<Suite>,
        ) -> Result<QualifiedLogs<Suite>, AgreementError> {
            Ok(self
                .pinned
                .lock()
                .unwrap()
                .entry(round)
                .or_insert(mine)
                .clone())
        }

        async fn learn(&self, round: u64) -> Result<QualifiedLogs<Suite>, AgreementError> {
            self.pinned
                .lock()
                .unwrap()
                .get(&round)
                .cloned()
                .ok_or(AgreementError::Timeout(round))
        }
    }

    /// A per-test storage directory under the system temp dir (same idiom as
    /// `sharefile`'s tests — no `tempfile` dev-dependency).
    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("fp-straggler-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    /// Committee {0,1,2} (dealers = players 0..3) completes and pins `key_round(5, 0)` while
    /// node 3 is fully offline (every dealer's log records it as a reveal — 1 = f for n=4,
    /// still finalizable). Attempt 2 heals node 3's links and retries the round with a
    /// WIPED store while NO peer runs any ceremony: the only thing standing on the wire is
    /// each peer's keyring reader + `StrayTranscriptServer` over its durable store. The
    /// straggler must fetch all 3 pinned transcripts through that path, persist them on
    /// receipt, and finalize a share that genuinely belongs to the pinned sharing.
    #[test]
    fn lone_straggler_completes_a_pinned_round_from_standing_responders() {
        let executor = deterministic::Runner::timed(Duration::from_secs(240));
        executor.start(|mut context| async move {
            let n = 4usize;
            let keys: Vec<ed25519::PrivateKey> = (0..n)
                .map(|_| ed25519::PrivateKey::random(&mut context))
                .collect();
            let pks: Vec<ed25519::PublicKey> = keys.iter().map(|k| k.public_key()).collect();

            let (network, oracle) = Network::new_with_peers(
                context.child("net"),
                NetConfig {
                    max_size: 1 << 20,
                    disconnect_on_block: true,
                    tracked_peer_sets: std::num::NonZeroUsize::new(1).unwrap(),
                    max_peers_per_set: commonware_utils::NZUsize!(64),
                },
                pks.clone(),
            )
            .await;
            network.start();
            let quota = Quota::per_second(std::num::NonZeroU32::MAX);
            let link = Link {
                latency: Duration::from_millis(10),
                jitter: Duration::from_millis(1),
                success_rate: commonware_utils::Probability::new(1, 1).unwrap(),
            };
            // Attempt 1 mesh: full links among the committee {0,1,2} ONLY — node 3 is down
            // (its deals-to and acks-from all vanish, so every log reveals it).
            for a in 0..3 {
                for b in 0..3 {
                    if a != b {
                        oracle
                            .add_link(pks[a].clone(), pks[b].clone(), link.clone())
                            .await
                            .unwrap();
                    }
                }
            }

            let dealer_set: Set<ed25519::PublicKey> =
                Set::from_iter_dedup(pks[0..3].iter().cloned());
            let player_set: Set<ed25519::PublicKey> = Set::from_iter_dedup(pks.iter().cloned());
            let namespace = b"pso-fp-straggler".to_vec();
            let round = fp_types::key_round(5, 0);
            let timeout = Duration::from_secs(2);
            let agreement = PinningAgreement::default();
            let stores: Vec<ShareFileStore> = (0..n)
                .map(|i| ShareFileStore::new(scratch(&format!("node{i}"))))
                .collect();

            // Every node's ONE keyring channel (registered up front, held for the whole
            // test — dropping it would tear down the standing reader). Peers 0..3 get the
            // production responder over their durable store; the straggler serves nothing.
            let mut channels: Vec<KeyringDkgChannel<_>> = Vec::new();
            for i in 0..n {
                let (tx, rx) = oracle
                    .control(pks[i].clone())
                    .register(0, quota)
                    .await
                    .unwrap();
                let ctx = context.child("chan").with_attribute("node", i);
                channels.push(if i < 3 {
                    KeyringDkgChannel::new(
                        &ctx,
                        tx,
                        rx,
                        StrayTranscriptServer {
                            store: stores[i].clone(),
                        },
                    )
                } else {
                    // The straggler holds nothing to serve; `()` drops stray frames.
                    KeyringDkgChannel::new(&ctx, tx, rx, ())
                });
            }

            // ----- Attempt 1: the committee completes + pins; node 3 is offline -----
            let mut rounds = Vec::new();
            for channel in channels.iter_mut().take(3) {
                rounds.push(channel.round(round));
            }
            let mut handles = Vec::new();
            for (i, (tx, rx)) in rounds.into_iter().enumerate() {
                let (k, ds, ps, ns, ag, st) = (
                    keys[i].clone(),
                    dealer_set.clone(),
                    player_set.clone(),
                    namespace.clone(),
                    agreement.clone(),
                    stores[i].clone(),
                );
                handles.push(
                    context
                        .child("a1")
                        .with_attribute("node", i)
                        .spawn(move |c| {
                            Ceremony {
                                sender: tx,
                                receiver: rx,
                                context: c,
                                my_key: k,
                                dealer_set: ds,
                                player_set: ps,
                                prior_share: None,
                                prior_att_share: None,
                                round,
                                namespace: ns,
                                previous: None,
                                previous_att: None,
                                phase_timeout: timeout,
                                agreement: ag,
                                store: st,
                                keep: 2,
                                min_acks: 0,
                            }
                            .run()
                        }),
                );
            }
            let mut committee: Vec<DkgShare> = Vec::new();
            for h in handles {
                committee.push(
                    h.await
                        .expect("attempt-1 task joined")
                        .expect("committee node ok"),
                );
            }
            let pk_e = *committee[0].sharing.public();
            for s in &committee {
                assert_eq!(
                    *s.sharing.public(),
                    pk_e,
                    "attempt-1 committee disagrees on PK_e"
                );
            }
            // The residual's precondition: the round is pinned and each completed node
            // holds every pinned transcript DURABLY — but no ceremony is running anywhere
            // (the handles above all returned), so nothing in the old world would serve.
            for lane in fp_p2p::KeyLane::ALL {
                let pinned = agreement
                    .pinned
                    .lock()
                    .unwrap()
                    .get(&lane.round(round))
                    .cloned();
                assert_eq!(
                    pinned.map(|s| s.len()),
                    Some(3),
                    "the full dealer set must be pinned ({lane:?})"
                );
                for (i, store) in stores.iter().enumerate().take(3) {
                    assert_eq!(
                        store.load_logs(lane.round(round)).len(),
                        3,
                        "node {i} holds the {lane:?} transcripts"
                    );
                }
            }

            // ----- Attempt 2: node 3 (wiped store) retries alone -----
            for b in 0..3 {
                oracle
                    .add_link(pks[3].clone(), pks[b].clone(), link.clone())
                    .await
                    .unwrap();
                oracle
                    .add_link(pks[b].clone(), pks[3].clone(), link.clone())
                    .await
                    .unwrap();
            }
            let (tx, rx) = channels[3].round(round);
            let (k, ds, ps, ns, ag, st) = (
                keys[3].clone(),
                dealer_set.clone(),
                player_set.clone(),
                namespace.clone(),
                agreement.clone(),
                stores[3].clone(),
            );
            let share = context
                .child("a2")
                .spawn(move |c| {
                    Ceremony {
                        sender: tx,
                        receiver: rx,
                        context: c,
                        my_key: k,
                        dealer_set: ds,
                        player_set: ps,
                        prior_share: None,
                        prior_att_share: None,
                        round,
                        namespace: ns,
                        previous: None,
                        previous_att: None,
                        phase_timeout: timeout,
                        agreement: ag,
                        store: st,
                        keep: 2,
                        min_acks: 0,
                    }
                    .run()
                })
                .await
                .expect("retry task joined")
                .expect("the straggler must complete the pinned round from standing responders");

            // The straggler converged on the PINNED key, and every fetched transcript was
            // persisted on receipt (its wiped store ends the round holding the full set).
            assert_eq!(
                *share.sharing.public(),
                pk_e,
                "straggler diverged from the pinned PK_e"
            );
            for lane in fp_p2p::KeyLane::ALL {
                assert_eq!(
                    stores[3].load_logs(lane.round(round)).len(),
                    3,
                    "fetched pinned transcripts must be durable on the straggler ({lane:?})"
                );
            }
            assert_eq!(
                *share.att_sharing.public(),
                *committee[0].att_sharing.public(),
                "straggler diverged from the pinned PK_att"
            );

            // And the share is a REAL member of the pinned sharing: t = quorum(4) = 3
            // shards — two committee shares + the straggler's — combine to a σ that
            // verifies against the attempt-1 PK_e.
            let t = committee[0].sharing.required() as usize;
            assert_eq!(t, 3, "expected quorum 3 for n=4");
            let p = Suite::h1(b"PSO-FP-v1 straggler probe");
            let mut parts: Vec<_> = committee
                .iter()
                .take(2)
                .map(|s| Suite::node_eval(&s.share, &p))
                .collect();
            parts.push(Suite::node_eval(&share.share, &p));
            let sigma =
                Suite::combine(&committee[0].sharing, &parts).expect("combine quorum shards");
            assert!(
                Suite::verify_combined(&pk_e, &p, &sigma),
                "the straggler's share does not belong to the pinned sharing"
            );

            drop(channels); // the standing readers live until here by construction
        });
    }
}
