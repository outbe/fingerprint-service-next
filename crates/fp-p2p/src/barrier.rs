//! Boot-time mesh readiness barrier.
//!
//! `dkg_run` documents the hazard it cannot solve alone: real p2p DROPS a send to a
//! not-yet-connected peer, so a node that starts dealing before the mesh is up loses those
//! deals outright. A fixed warmup sleep only makes the race less likely — under a
//! simultaneous cold boot (every pod created at once, every first dial refused because no
//! listener is accepting yet) the links can still settle *after* the timer expires, and the
//! one-shot boot DKG then fails with `dealers_processed = 1 of n`.
//!
//! A per-node "am I connected?" probe is not enough, as `dkg_run`'s note says: my links being
//! up tells me nothing about whether *my peers* can receive when I deal. So this is a
//! two-round barrier over a ready-signal exchange:
//!
//! 1. Every node periodically broadcasts one byte: whether it has yet heard from all n-1 peers.
//! 2. A node leaves the barrier once every peer has told it "I have heard from everyone".
//!
//! That exit condition is what makes it sound in both directions. A peer reporting complete
//! has received a signal from me, so my sends reach it; and I could only read that peer's
//! flag by receiving from it, so its sends reach me. When all n-1 peers report complete,
//! every link the DKG is about to use has carried a message in both directions.

use std::collections::HashSet;
use std::time::Duration;

use bytes::Bytes;
use commonware_cryptography::ed25519::PublicKey;
use commonware_p2p::{Receiver, Recipients, Sender};
use commonware_runtime::{Clock, Spawner};
use commonware_utils::ordered::Set;
use futures::channel::mpsc;
use futures::{FutureExt, StreamExt};
use thiserror::Error;

/// Why the mesh never converged.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum BarrierError {
    /// `timeout` elapsed with `ready` of `need` peers reporting a complete view. The counts are
    /// the diagnosis: 0 means nothing was ever received (addressing or connectivity), and n-1
    /// means peers heard us but we never heard their completion (asymmetric reachability).
    #[error("mesh did not converge in {timeout:?}: {ready} of {need} peers ready")]
    Timeout {
        timeout: Duration,
        ready: usize,
        need: usize,
    },
    /// The barrier channel closed underneath us — the network task is gone, so no signal can
    /// ever arrive and waiting for the deadline would only delay the same failure.
    #[error("barrier channel closed before the mesh converged")]
    Closed,
}

/// "I have not yet heard from the whole committee."
const PARTIAL: &[u8] = b"0";
/// "I have heard from every other committee member."
const COMPLETE: &[u8] = b"1";

/// How many extra `COMPLETE` announcements to emit before returning. A peer that has not yet
/// received OUR completion is still waiting on it, and once we return there is nobody left to
/// answer — so the last thing we do is repeat ourselves into a mesh that is known to be up.
const GRACE_TICKS: usize = 3;

/// Forward each signal as `(sender, is_complete)`. Same shape as `dkg_run`'s demux: reading in a
/// spawned task and selecting on an mpsc keeps the caller's `select!` cancel-safe, where a
/// dropped `recv()` future could otherwise swallow a signal.
async fn barrier_reader<R>(mut receiver: R, tx: mpsc::UnboundedSender<(PublicKey, bool)>)
where
    R: Receiver<PublicKey = PublicKey>,
{
    while let Ok((from, buf)) = receiver.recv().await {
        if tx.unbounded_send((from, buf.as_ref() == COMPLETE)).is_err() {
            break;
        }
    }
}

/// Block until every other committee member reports it can hear the whole committee.
///
/// `heartbeat` is the re-announce interval — signals are broadcast repeatedly because a send to
/// an unconnected peer is dropped, not queued. `timeout` bounds the whole barrier: failing here
/// is strictly better than dealing into a mesh that silently discards it.
pub async fn await_mesh_ready<S, R, E>(
    mut sender: S,
    receiver: R,
    context: E,
    me: PublicKey,
    committee: Set<PublicKey>,
    heartbeat: Duration,
    timeout: Duration,
) -> Result<(), BarrierError>
where
    S: Sender<PublicKey = PublicKey>,
    R: Receiver<PublicKey = PublicKey>,
    E: Spawner + Clock,
{
    // Addressed explicitly rather than with `Recipients::All`: the tracked mesh is committee ∪
    // light, and a light host registers no barrier channel. Commonware answers an unregistered
    // channel by tearing the whole connection down, so a stray signal would cost the committee
    // that host's links.
    let others: Vec<PublicKey> = committee.iter().filter(|pk| **pk != me).cloned().collect();
    let need = others.len();
    if need == 0 {
        return Ok(());
    }

    let (tx, mut rx) = mpsc::unbounded();
    context
        .child("barrier_reader")
        .spawn(move |_| barrier_reader(receiver, tx));

    // `heard` drives what we announce; `complete` drives when we leave.
    let mut heard: HashSet<PublicKey> = HashSet::new();
    let mut complete: HashSet<PublicKey> = HashSet::new();

    let deadline = context.sleep(timeout).fuse();
    futures::pin_mut!(deadline);

    while complete.len() < need {
        let flag = if heard.len() >= need {
            COMPLETE
        } else {
            PARTIAL
        };
        sender.send(
            Recipients::Some(others.clone()),
            Bytes::from_static(flag),
            true,
        );

        let tick = context.sleep(heartbeat).fuse();
        futures::pin_mut!(tick);
        while complete.len() < need {
            futures::select! {
                _ = deadline => {
                    return Err(BarrierError::Timeout { timeout, ready: complete.len(), need })
                }
                _ = tick => break,
                m = rx.next() => match m {
                    Some((from, is_complete)) => {
                        if from == me || committee.position(&from).is_none() {
                            continue;
                        }
                        if is_complete {
                            complete.insert(from.clone());
                        }
                        heard.insert(from);
                    }
                    None => return Err(BarrierError::Closed),
                },
            }
        }
    }

    for _ in 0..GRACE_TICKS {
        sender.send(
            Recipients::Some(others.clone()),
            Bytes::from_static(COMPLETE),
            true,
        );
        context.sleep(heartbeat).await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::num::{NonZeroU32, NonZeroUsize};

    use commonware_cryptography::ed25519;
    use commonware_cryptography::Signer;
    use commonware_math::algebra::Random as _;
    use commonware_p2p::simulated::{Config as NetConfig, Link, Network};
    use commonware_runtime::{deterministic, Quota, Runner, Spawner, Supervisor};

    const BARRIER_CHANNEL: u64 = 0;
    const DEAL_CHANNEL: u64 = 1;

    fn link() -> Link {
        Link {
            latency: Duration::from_millis(10),
            jitter: Duration::from_millis(1),
            success_rate: 1.0,
        }
    }

    /// The production cold boot: every node is up and dialing before any link works, and the
    /// links only settle seconds later. A node that leaves the barrier too early deals into a
    /// mesh that drops the deal, which is exactly the `dealers_processed = 1 of 4` failure.
    #[test]
    fn barrier_holds_until_every_peer_receives_the_first_broadcast() {
        let executor = deterministic::Runner::timed(Duration::from_secs(300));
        executor.start(|mut context| async move {
            let n = 4usize;
            let keys: Vec<ed25519::PrivateKey> = (0..n)
                .map(|_| ed25519::PrivateKey::random(&mut context))
                .collect();
            let peers: Vec<PublicKey> = keys.iter().map(|k| k.public_key()).collect();
            let committee = Set::try_from(peers.clone()).unwrap();

            let (network, oracle) = Network::new_with_peers(
                context.child("net"),
                NetConfig {
                    max_size: 1 << 20,
                    disconnect_on_block: true,
                    tracked_peer_sets: NonZeroUsize::new(1).unwrap(),
                },
                peers.clone(),
            )
            .await;
            network.start();

            let quota = Quota::per_second(NonZeroU32::MAX);
            let mut handles = Vec::new();
            for me in &peers {
                let (barrier_tx, barrier_rx) = oracle
                    .control(me.clone())
                    .register(BARRIER_CHANNEL, quota)
                    .await
                    .unwrap();
                let (mut deal_tx, mut deal_rx) = oracle
                    .control(me.clone())
                    .register(DEAL_CHANNEL, quota)
                    .await
                    .unwrap();
                let me = me.clone();
                let committee = committee.clone();
                handles.push(context.child("node").spawn(move |context| async move {
                    await_mesh_ready(
                        barrier_tx,
                        barrier_rx,
                        context.child("barrier"),
                        me,
                        committee,
                        Duration::from_millis(500),
                        Duration::from_secs(120),
                    )
                    .await
                    .expect("mesh should converge");

                    // Deal the instant the barrier releases — no extra grace, because the
                    // barrier is the only thing `dkg_run` gets to rely on.
                    deal_tx.send(Recipients::All, Bytes::from_static(b"deal"), true);

                    let deadline = context.sleep(Duration::from_secs(30)).fuse();
                    futures::pin_mut!(deadline);
                    let mut seen: HashSet<PublicKey> = HashSet::new();
                    while seen.len() < n - 1 {
                        futures::select! {
                            _ = deadline => break,
                            m = deal_rx.recv().fuse() => match m {
                                Ok((from, _)) => { seen.insert(from); }
                                Err(_) => break,
                            },
                        }
                    }
                    seen.len()
                }));
            }

            // Links appear only after every node has already started and dialed.
            let linker = {
                let oracle = oracle.clone();
                let peers = peers.clone();
                context.child("linker").spawn(move |context| async move {
                    context.sleep(Duration::from_secs(3)).await;
                    for a in &peers {
                        for b in &peers {
                            if a != b {
                                oracle.add_link(a.clone(), b.clone(), link()).await.unwrap();
                            }
                        }
                    }
                })
            };
            linker.await.unwrap();

            for handle in handles {
                let received = handle.await.unwrap();
                assert_eq!(
                    received,
                    n - 1,
                    "every peer's first broadcast must be delivered"
                );
            }
        });
    }

    /// The barrier is a COMMITTEE protocol. A light host is tracked in the same mesh but registers
    /// no barrier channel, and commonware answers an unregistered channel by tearing down the
    /// whole connection — so a signal addressed to one costs the committee that host's links, not
    /// just a wasted frame.
    #[test]
    fn barrier_never_signals_a_peer_outside_the_committee() {
        let executor = deterministic::Runner::timed(Duration::from_secs(300));
        executor.start(|mut context| async move {
            let keys: Vec<ed25519::PrivateKey> = (0..4)
                .map(|_| ed25519::PrivateKey::random(&mut context))
                .collect();
            let peers: Vec<PublicKey> = keys.iter().map(|k| k.public_key()).collect();
            // The last host is tracked by the network but is NOT a committee member.
            let committee = Set::try_from(peers[..3].to_vec()).unwrap();
            let outsider = peers[3].clone();

            let (network, oracle) = Network::new_with_peers(
                context.child("net"),
                NetConfig {
                    max_size: 1 << 20,
                    disconnect_on_block: true,
                    tracked_peer_sets: NonZeroUsize::new(1).unwrap(),
                },
                peers.clone(),
            )
            .await;
            network.start();

            let quota = Quota::per_second(NonZeroU32::MAX);
            let mut handles = Vec::new();
            for me in &peers[..3] {
                let (barrier_tx, barrier_rx) = oracle
                    .control(me.clone())
                    .register(BARRIER_CHANNEL, quota)
                    .await
                    .unwrap();
                let me = me.clone();
                let committee = committee.clone();
                handles.push(context.child("node").spawn(move |context| async move {
                    await_mesh_ready(
                        barrier_tx,
                        barrier_rx,
                        context.child("barrier"),
                        me,
                        committee,
                        Duration::from_millis(500),
                        Duration::from_secs(60),
                    )
                    .await
                    .expect("the committee should converge")
                }));
            }

            // The outsider registers the channel only so the harness can observe what it is sent;
            // in production it would have no receiver at all and the link would be torn down.
            let (_out_tx, mut out_rx) = oracle
                .control(outsider.clone())
                .register(BARRIER_CHANNEL, quota)
                .await
                .unwrap();

            for a in &peers {
                for b in &peers {
                    if a != b {
                        oracle.add_link(a.clone(), b.clone(), link()).await.unwrap();
                    }
                }
            }

            for handle in handles {
                handle.await.unwrap();
            }

            // Give any stray in-flight signal time to land before concluding none exists.
            let idle = context.sleep(Duration::from_secs(5)).fuse();
            futures::pin_mut!(idle);
            let mut stray = None;
            futures::select! {
                _ = idle => {}
                m = out_rx.recv().fuse() => stray = m.ok().map(|(from, _)| from),
            }
            assert!(
                stray.is_none(),
                "a non-committee peer was sent a barrier signal from {stray:?}"
            );
        });
    }

    /// A mesh that never comes up must fail with the counts an operator needs, not hang. `ready
    /// = 0` says nothing was ever received, which is the addressing/connectivity case.
    #[test]
    fn barrier_times_out_when_no_link_ever_comes_up() {
        let executor = deterministic::Runner::timed(Duration::from_secs(300));
        executor.start(|mut context| async move {
            let n = 3usize;
            let keys: Vec<ed25519::PrivateKey> = (0..n)
                .map(|_| ed25519::PrivateKey::random(&mut context))
                .collect();
            let peers: Vec<PublicKey> = keys.iter().map(|k| k.public_key()).collect();
            let committee = Set::try_from(peers.clone()).unwrap();

            let (network, oracle) = Network::new_with_peers(
                context.child("net"),
                NetConfig {
                    max_size: 1 << 20,
                    disconnect_on_block: true,
                    tracked_peer_sets: NonZeroUsize::new(1).unwrap(),
                },
                peers.clone(),
            )
            .await;
            network.start();

            let quota = Quota::per_second(NonZeroU32::MAX);
            let (barrier_tx, barrier_rx) = oracle
                .control(peers[0].clone())
                .register(BARRIER_CHANNEL, quota)
                .await
                .unwrap();
            let timeout = Duration::from_secs(10);
            let err = await_mesh_ready(
                barrier_tx,
                barrier_rx,
                context.child("barrier"),
                peers[0].clone(),
                committee,
                Duration::from_millis(500),
                timeout,
            )
            .await
            .expect_err("an unlinked mesh cannot converge");

            assert_eq!(
                err,
                BarrierError::Timeout {
                    timeout,
                    ready: 0,
                    need: n - 1
                }
            );
        });
    }

    /// Why the barrier needs a second round. Here node 0 can HEAR everyone almost immediately,
    /// but its own link *to* node 2 stays down for another 5s. A one-round barrier ("I have
    /// heard from all n-1") releases node 0 while its deal to node 2 is still being dropped;
    /// only waiting for every peer to report a complete view holds it back.
    #[test]
    fn barrier_holds_until_our_own_slow_outbound_link_is_up() {
        let executor = deterministic::Runner::timed(Duration::from_secs(300));
        executor.start(|mut context| async move {
            let n = 3usize;
            let keys: Vec<ed25519::PrivateKey> = (0..n)
                .map(|_| ed25519::PrivateKey::random(&mut context))
                .collect();
            let peers: Vec<PublicKey> = keys.iter().map(|k| k.public_key()).collect();
            let committee = Set::try_from(peers.clone()).unwrap();

            let (network, oracle) = Network::new_with_peers(
                context.child("net"),
                NetConfig {
                    max_size: 1 << 20,
                    disconnect_on_block: true,
                    tracked_peer_sets: NonZeroUsize::new(1).unwrap(),
                },
                peers.clone(),
            )
            .await;
            network.start();

            let quota = Quota::per_second(NonZeroU32::MAX);
            let mut handles = Vec::new();
            for me in &peers {
                let (barrier_tx, barrier_rx) = oracle
                    .control(me.clone())
                    .register(BARRIER_CHANNEL, quota)
                    .await
                    .unwrap();
                let (mut deal_tx, mut deal_rx) = oracle
                    .control(me.clone())
                    .register(DEAL_CHANNEL, quota)
                    .await
                    .unwrap();
                let me = me.clone();
                let committee = committee.clone();
                handles.push(context.child("node").spawn(move |context| async move {
                    await_mesh_ready(
                        barrier_tx,
                        barrier_rx,
                        context.child("barrier"),
                        me,
                        committee,
                        Duration::from_millis(500),
                        Duration::from_secs(120),
                    )
                    .await
                    .expect("mesh should converge");

                    deal_tx.send(Recipients::All, Bytes::from_static(b"deal"), true);

                    let deadline = context.sleep(Duration::from_secs(30)).fuse();
                    futures::pin_mut!(deadline);
                    let mut seen: HashSet<PublicKey> = HashSet::new();
                    while seen.len() < n - 1 {
                        futures::select! {
                            _ = deadline => break,
                            m = deal_rx.recv().fuse() => match m {
                                Ok((from, _)) => { seen.insert(from); }
                                Err(_) => break,
                            },
                        }
                    }
                    seen.len()
                }));
            }

            let linker = {
                let oracle = oracle.clone();
                let peers = peers.clone();
                context.child("linker").spawn(move |context| async move {
                    context.sleep(Duration::from_millis(200)).await;
                    // Everything except node 0 → node 2.
                    for a in &peers {
                        for b in &peers {
                            if a != b && !(*a == peers[0] && *b == peers[2]) {
                                oracle.add_link(a.clone(), b.clone(), link()).await.unwrap();
                            }
                        }
                    }
                    context.sleep(Duration::from_secs(5)).await;
                    oracle
                        .add_link(peers[0].clone(), peers[2].clone(), link())
                        .await
                        .unwrap();
                })
            };
            linker.await.unwrap();

            for handle in handles {
                let received = handle.await.unwrap();
                assert_eq!(
                    received,
                    n - 1,
                    "every peer's first broadcast must be delivered"
                );
            }
        });
    }
}
