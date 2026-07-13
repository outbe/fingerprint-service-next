//! Co-located gateway (gRPC → gateway DIRECT in-process; gateway → nodes p2p).

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ark_bn254::Fr;
use bytes::Bytes;
use commonware_cryptography::ed25519::PublicKey;
use commonware_p2p::{Receiver, Sender};
use commonware_runtime::{Clock, Spawner};
use futures::channel::mpsc;
use futures::{FutureExt, StreamExt};
use rand::rngs::OsRng;

use fp_core::{FpSuite, GroupKey, Point, Sharing};

use crate::frame::{peek_tag_rid, TAG_SHARDS};
use crate::gateway::{gather, Membership};
use crate::oprf::{blind_batch, unblind_finalize};
use crate::{OprfBackend, OprfError, Suite, Var};

/// The [`reader_loop`]'s private protocol — the reader is the **sole owner** of both the
/// `rid → inbox` routing map *and* the generation-view map (no lock anywhere; the house
/// actor rule). Callers use the [`LocalGateway`] / [`GatewayInstaller`] methods.
enum ReaderMsg {
    /// Begin a combine round: register `(rid → inbox)` and reply with the LATEST
    /// generation's view to pin — one message, so registration and pinning cost a single
    /// mailbox hop on the hot path.
    Begin {
        rid: u64,
        inbox: mpsc::UnboundedSender<(PublicKey, Bytes)>,
        view: futures::channel::oneshot::Sender<(u32, Arc<Sharing<Var>>, Arc<Membership>)>,
    },
    /// Publish a freshly-resharded generation's view (from the reshare driver), keeping
    /// only the newest `active_generations`.
    Install { generation: u32, view: GenView },
}

/// Owns the co-located gateway's node-facing `receiver` **and** the `rid → inbox`
/// routing map — exclusively, **no lock**. It [`select_biased!`](futures::select_biased)s
/// two inputs: round registrations from `combine` (preferred), and node `"S"` shard
/// replies, which it demultiplexes to the matching round's inbox by `rid` (the same
/// routing [`gateway_serve`](crate::gateway_serve) does). Because a round registers
/// *before* it fans out `"Q"`, its registration is always enqueued before its own `"S"`
/// replies can arrive, and biasing the select toward registrations drains them first — so
/// a reply is never dropped for a not-yet-registered round. Cleanup is drop-based: a
/// finished/cancelled round drops its inbox, closing the `tx` held here, reaped on the
/// next registration sweep or a failed forward. Runs until either channel closes.
async fn reader_loop<R>(
    mut receiver: R,
    mut control: mpsc::UnboundedReceiver<ReaderMsg>,
    mut views: BTreeMap<u32, GenView>,
    active_generations: usize,
) where
    R: Receiver<PublicKey = PublicKey>,
{
    let mut pending: HashMap<u64, mpsc::UnboundedSender<(PublicKey, Bytes)>> = HashMap::new();
    loop {
        futures::select_biased! {
            // Control first: guarantees a round is registered before its replies, and a
            // just-installed generation is visible to the next Begin.
            msg = control.next().fuse() => {
                match msg {
                    None => break, // gateway + installer dropped → done
                    Some(ReaderMsg::Begin { rid, inbox, view }) => {
                        pending.retain(|_, tx| !tx.is_closed()); // reap finished rounds
                        pending.insert(rid, inbox);
                        // Pin the LATEST generation for this round (gen 0 always seeded;
                        // pruning keeps the newest, so the map is never empty).
                        let (&g, v) = views.iter().next_back().expect("generation 0 always seeded");
                        let _ = view.send((g, v.sharing.clone(), v.membership.clone()));
                    }
                    Some(ReaderMsg::Install { generation, view }) => {
                        views.insert(generation, view);
                        if let Some(&newest) = views.keys().next_back() {
                            let floor = newest.saturating_sub(active_generations as u32 - 1);
                            views.retain(|&g, _| g >= floor);
                        }
                    }
                }
            }
            msg = receiver.recv().fuse() => {
                let Ok((from, buf)) = msg else { break }; // p2p channel closed
                let bytes = Bytes::copy_from_slice(buf.as_ref());
                // Route the shard frame to its round by rid, WITHOUT decoding its points.
                let Some((TAG_SHARDS, rid)) = peek_tag_rid(bytes.as_ref()) else { continue };
                if let Some(tx) = pending.get(&rid) {
                    // Forward the full frame; `gather` re-parses + per-shard verifies.
                    // A closed inbox (round finished/cancelled) → reap the entry.
                    if tx.unbounded_send((from, bytes.clone())).is_err() {
                        pending.remove(&rid);
                    }
                }
            }
        }
    }
}

/// One reshare generation's public view: its `sharing` (`PK_e` + each `Y_{e,i}`) and the
/// committee's authenticated `membership` (share index + endpoint per node PK).
struct GenView {
    sharing: Arc<Sharing<Var>>,
    membership: Arc<Membership>,
}

/// A gateway invoked by a **direct in-process call** (no `"C"`/`"R"` frames) that
/// still reaches the committee **nodes over p2p** (`"Q"`/`"S"`). For when the
/// gateway is co-located with its caller (the gRPC front door) but the nodes are
/// real p2p peers. A background [`reader_loop`] owns the node-facing receiver and
/// demultiplexes shard replies by `rid`, so **concurrent `combine` rounds run in
/// parallel** (each gathers into its own inbox); the per-node ceiling is then CPU
/// (the BLS scalar-mults), not a channel lock.
pub struct LocalGateway<S, E> {
    sender: S,
    need: usize,
    timeout: Duration,
    clock: E,
    /// The [`reader_loop`]'s mailbox — the reader is the **sole owner** of the `rid → inbox`
    /// routing map *and* the `generation → view` map (no lock). `unbounded_send` never blocks.
    to_reader: mpsc::UnboundedSender<ReaderMsg>,
    rid: AtomicU64,
}

impl<S, E> LocalGateway<S, E>
where
    S: Sender<PublicKey = PublicKey>,
    E: Spawner + Clock,
{
    /// A gateway over the node-facing `(sender, receiver)` for a committee whose public
    /// `sharing` + `members` (`(node PK, share index)`) it knows for generation 0; `need` =
    /// `t` verified shards; `timeout` bounds each round; `active_generations` = how many
    /// reshare generations' views to keep. Spawns the demux [`reader_loop`] that owns
    /// `receiver` + the generation views (detached — runs until the channel closes).
    #[allow(clippy::too_many_arguments)]
    pub fn new<R>(
        clock: E,
        sender: S,
        receiver: R,
        sharing: Sharing<Var>,
        members: Vec<(PublicKey, u32)>,
        need: usize,
        timeout: Duration,
        active_generations: usize,
    ) -> Self
    where
        R: Receiver<PublicKey = PublicKey>,
    {
        let view = GenView {
            membership: Arc::new(Membership::new(&sharing, &members)),
            sharing: Arc::new(sharing),
        };
        let views = BTreeMap::from([(0u32, view)]);
        let (to_reader, control_rx) = mpsc::unbounded();
        // Detach the reader: `Handle` has no `Drop` (dropping it doesn't abort), so the
        // task runs until a channel closes. `drop` (not `let _`) to state intent.
        drop(
            clock
                .child("gw_reader")
                .spawn(move |_| reader_loop(receiver, control_rx, views, active_generations.max(1))),
        );
        Self { sender, need, timeout, clock, to_reader, rid: AtomicU64::new(1) }
    }

    /// Publish a freshly-resharded generation's view (fed by the reshare driver). Keeps the
    /// last `active_generations` views so an in-flight round pinned to a prior generation
    /// still resolves; older views are dropped. Delegates to a [`GatewayInstaller`] so the
    /// reshare driver (which doesn't own the moved-away gateway) can roll the pinned
    /// generation through the identical path — see [`LocalGateway::installer`].
    pub fn install_generation(&self, generation: u32, sharing: Sharing<Var>, members: Vec<(PublicKey, u32)>) {
        self.installer().install_generation(generation, sharing, members);
    }

    /// A cloneable handle that publishes new reshare generations into this **running**
    /// gateway. The gateway itself is moved into the gRPC backend (`DirectGateway` →
    /// `FingerprintService`), so the proactive-reshare driver — which must roll the pinned
    /// generation to `g+1` once ≥ `t` nodes hold the new share — reaches it through this
    /// handle instead. It feeds the reader's view map, so a roll here is seen by the next
    /// `combine` round immediately (no restart).
    pub fn installer(&self) -> GatewayInstaller {
        GatewayInstaller { to_reader: self.to_reader.clone() }
    }

    /// Fan `blinded` out to the nodes (for `epoch`), gather `t` verified shards of the
    /// LATEST reshare generation, and Lagrange-combine to `[k_e]B_j`. **Concurrent-safe**:
    /// one `Begin` message registers this round's inbox under a fresh `rid` AND pins the
    /// latest generation (before fanning out, so no reply can be missed), then gathers from
    /// that private inbox while the reader routes shards by `rid`.
    pub async fn combine(&self, epoch: u32, blinded: &[Point<Suite>]) -> Result<Vec<Point<Suite>>, OprfError> {
        let rid = self.rid.fetch_add(1, Ordering::Relaxed);
        let (tx, mut inbox) = mpsc::unbounded();
        let (view_tx, view_rx) = futures::channel::oneshot::channel();
        // Begin the round BEFORE gather fans out "Q": the reader registers the inbox (so
        // shard replies are routable on arrival) and replies with the pinned view.
        self.to_reader
            .unbounded_send(ReaderMsg::Begin { rid, inbox: tx, view: view_tx })
            .map_err(|_| OprfError::Transport("gateway reader closed".into()))?;
        let (generation, sharing, membership) =
            view_rx.await.map_err(|_| OprfError::Transport("gateway reader closed".into()))?;
        let mut sender = self.sender.clone();
        gather(
            &mut sender, &mut inbox, &membership, &sharing, self.need, &self.clock, self.timeout, rid, epoch,
            generation, blinded,
        )
        .await
    }
}

/// A cloneable handle that publishes new reshare generations into a running [`LocalGateway`],
/// obtained via [`LocalGateway::installer`]. It feeds the gateway's [`reader_loop`] — the sole
/// owner of the generation-view map — so the proactive-reshare driver can roll the pinned
/// generation to `g+1` (once ≥ `t` nodes hold the new share) even though the gateway is owned
/// by the gRPC backend. No lock anywhere: the roll is a mailbox message.
#[derive(Clone)]
pub struct GatewayInstaller {
    to_reader: mpsc::UnboundedSender<ReaderMsg>,
}

impl GatewayInstaller {
    /// Publish a freshly-resharded generation's view; the reader keeps the last
    /// `active_generations` (so an in-flight round pinned to a prior generation still
    /// resolves during the crossover) and drops older views. Identical to
    /// [`LocalGateway::install_generation`], which delegates here. Fire-and-forget: if the
    /// reader is gone the gateway is dead anyway (every round then fails loudly).
    pub fn install_generation(&self, generation: u32, sharing: Sharing<Var>, members: Vec<(PublicKey, u32)>) {
        let view = GenView {
            membership: Arc::new(Membership::new(&sharing, &members)),
            sharing: Arc::new(sharing),
        };
        let _ = self.to_reader.unbounded_send(ReaderMsg::Install { generation, view });
    }
}

/// The gRPC front door's OPRF backend for the **co-located** topology: blind →
/// [`LocalGateway::combine`] (p2p to nodes) → **verify σ vs `PK_e`** → unblind →
/// finalize. Implements [`OprfBackend`], so the gRPC service is identical to the
/// in-process and through-a-gateway paths.
pub struct DirectGateway<S, E> {
    epoch: u32,
    pk_e: GroupKey<Suite>,
    gateway: LocalGateway<S, E>,
}

impl<S, E> DirectGateway<S, E>
where
    S: Sender<PublicKey = PublicKey>,
    E: Spawner + Clock,
{
    /// Build the backend for `epoch`, verifying combined points against `pk_e`,
    /// over a `gateway` that fans out to the committee nodes.
    pub fn new(epoch: u32, pk_e: GroupKey<Suite>, gateway: LocalGateway<S, E>) -> Self {
        Self { epoch, pk_e, gateway }
    }
}

impl<S, E> OprfBackend for DirectGateway<S, E>
where
    // `S: Sender` already implies `Clone + Send + Sync + 'static` (LimitedSender), so
    // the gateway is `Sync` (concurrent rounds share `&self`) with no channel Mutex.
    S: Sender<PublicKey = PublicKey>,
    E: Spawner + Clock + Send + Sync + 'static,
{
    async fn fingerprint_batch(&self, epoch: u32, preimages: Vec<Vec<u8>>) -> Result<Vec<Fr>, OprfError> {
        if epoch != self.epoch {
            return Err(OprfError::UnknownEpoch(epoch));
        }
        let batch_start = Instant::now();
        let (blinded, rhos) = blind_batch(&preimages);
        let blind_ms = batch_start.elapsed().as_millis() as u64;
        // The gather round (fan-out + collect `t` verified shards + Lagrange) — its own detailed
        // breakdown is logged inside `gather`; here we bound the whole combine step.
        let combine_t0 = Instant::now();
        let combined = self.gateway.combine(epoch, &blinded).await?;
        let combine_ms = combine_t0.elapsed().as_millis() as u64;
        // Trust anchor: every σ_j MUST verify e(σ_j,g₂)==e(B_j,PK_e) — batched into one
        // pairing. Preserved even though the gateway is co-located, so the model still holds
        // if it is split. Offloaded to the runtime's blocking pool via `.shared(true)` (a
        // CPU-bound MSM must not starve the Simplex timers / gRPC handler on a cooperative
        // worker); the verify LOGIC is unchanged. A spawn failure is treated as verify-fail
        // (reject) — the safe default.
        let pk_e = self.pk_e;
        let verify_t0 = Instant::now();
        let (verified, combined) = self
            .gateway
            .clock
            .child("combine_verify")
            .shared(true)
            .spawn(move |_| async move {
                let ok = Suite::verify_combined_batch(&pk_e, &blinded, &combined, &mut OsRng);
                (ok, combined)
            })
            .await
            .unwrap_or((false, Vec::new()));
        let verify_ms = verify_t0.elapsed().as_millis() as u64;
        if !verified {
            return Err(OprfError::VerificationFailed);
        }
        let out = unblind_finalize(&combined, &rhos);
        // The client-side OPRF cost split for one epoch's fan-out: blind + gather(=combine) +
        // the final combined-σ MSM verify. `combine_ms` here should ≈ the `gather` round's
        // `total_ms`; the gap is p2p/scheduling around the gather.
        tracing::info!(
            epoch, points = preimages.len(), blind_ms, combine_ms, verify_ms,
            total_ms = batch_start.elapsed().as_millis() as u64,
            "DirectGateway fingerprint_batch complete"
        );
        out
    }
}
