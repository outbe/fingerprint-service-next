//! [`L2AttesterRegistry`] — the attester set, read from L2 and answered from a snapshot.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwapOption;
use tokio::sync::Notify;
use tracing::{debug, info, warn};

use fp_grpc::AttesterRegistry;

use crate::rpc::{AttesterSnapshot, JsonRpcClient};
use crate::{L2Error, L2Options};

/// How often a fail-closed refusal (no snapshot / a stale one) may say so at `warn`.
///
/// The refusal is per SEAL, so an unrate-limited line would turn one stuck poller into a
/// log flood exactly when an operator needs to read the log. One line every 30 s names the
/// stuck height and the age, which is all a diagnosis needs.
const WARN_EVERY: Duration = Duration::from_secs(30);

/// The longest a single `attesters_snapshot` request may take, whatever the poll cadence:
/// a request that outlives its own poll interval only stacks up behind the next one.
const MAX_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// One read of L2's finalized attester registry, and when this node took it.
#[derive(Debug)]
struct Snapshot {
    /// The L2 height the read was finalized at — the number an operator matches against
    /// the L2 node's own head when a registry looks stuck.
    finalized_height: u64,
    /// When the poller installed it (monotonic — never the wall clock, which a step or an
    /// NTP correction would move under the staleness rule).
    fetched_at: Instant,
    /// The addresses that may seal here.
    active: HashSet<[u8; 20]>,
}

/// The attester set, read from the co-located L2 node's `attesters_snapshot` and answered
/// from a background-refreshed snapshot.
///
/// ## Why a snapshot, and not a call per seal
///
/// [`AttesterRegistry`] is a synchronous predicate ([`fp_grpc::attester`] explains why),
/// so the read cannot happen on the seal path. It does not want to either: a per-seal
/// round trip would put the front door's latency and its error surface behind the L2
/// node's availability, and an admission check that fails because a JSON-RPC call timed
/// out is indistinguishable, to the caller, from a refusal.
///
/// ## Fail closed, twice
///
/// `is_active` answers `false` when there is **no snapshot** (the poller has not landed
/// one yet, or every poll since boot failed) and when the snapshot is **older than
/// `max_stale`**. Both are refusals, not errors — the trait has no error — and both are
/// logged, rate-limited, with the stuck height and the age. The rule is deliberately not
/// "answer from whatever we last saw": a registry that keeps admitting an attester L2
/// revoked an hour ago is worse than one that admits nobody, because the revocation is the
/// urgent half of the set.
///
/// ## Per-node skew is acceptable, because this is admission and not consensus
///
/// Two FS nodes may poll at different instants and briefly disagree about one address.
/// Nothing is decided by majority here: each node decides, alone, whether to accept the
/// request in its hands. The seal that follows is what consensus replicates, and it
/// carries the attester address the *admitting* node verified. A registry change is
/// therefore visible within one `poll_secs` on every node, and a node lagging is a node
/// that refuses (fail closed) or a node that admits a seal a peer would also have admitted
/// a moment earlier — never a fork.
#[derive(Debug)]
pub struct L2AttesterRegistry {
    /// The endpoint, redacted for logs — for the boot line and the fail-closed warnings.
    rpc_url: String,
    /// Refuse a snapshot older than this.
    max_stale: Duration,
    /// The current snapshot. One writer (the poller), many lock-free readers (every seal).
    snapshot: ArcSwapOption<Snapshot>,
    /// Woken on every installed snapshot — what [`Self::wait_for_snapshot`] waits on.
    updated: Notify,
    /// The origin the rate limiter measures against (a monotonic base, so the limiter is
    /// two atomics rather than a mutex around an `Instant`).
    since: Instant,
    /// Milliseconds since [`Self::since`] of the last fail-closed warning; `0` = never.
    last_warn_ms: AtomicU64,
}

impl L2AttesterRegistry {
    /// Build the registry and its poller, returning both. **Nothing is polled until
    /// [`L2Poller::run`] is spawned**, and the registry refuses every address until the
    /// first snapshot lands — so a caller that forgets the poller fails closed.
    ///
    /// Errors only on an unusable `rpc_url` or an unbuildable HTTP client; both are config
    /// faults and both are already refused at config load (`fp_config::L2Config::validate`).
    pub fn start(options: &L2Options) -> Result<(Arc<Self>, L2Poller), L2Error> {
        let client = JsonRpcClient::new(&options.rpc_url, options.poll.min(MAX_REQUEST_TIMEOUT))?;
        let registry = Arc::new(Self {
            rpc_url: client.display_url().to_string(),
            max_stale: options.max_stale,
            snapshot: ArcSwapOption::empty(),
            updated: Notify::new(),
            since: Instant::now(),
            last_warn_ms: AtomicU64::new(0),
        });
        let poller = L2Poller {
            registry: registry.clone(),
            client,
            poll: options.poll,
            consecutive_failures: 0,
        };
        Ok((registry, poller))
    }

    /// The endpoint this registry reads, as it may be logged (no userinfo).
    pub fn rpc_url(&self) -> &str {
        &self.rpc_url
    }

    /// The finalized height of the installed snapshot, if there is one — the boot log's
    /// field and the operator's "which read is this node answering from".
    pub fn finalized_height(&self) -> Option<u64> {
        self.snapshot.load_full().map(|s| s.finalized_height)
    }

    /// How many attesters are active in the installed snapshot (`None` = no snapshot).
    pub fn active_count(&self) -> Option<usize> {
        self.snapshot.load_full().map(|s| s.active.len())
    }

    /// Wait up to `timeout` for the first snapshot; the finalized height of it, or `None`
    /// if none landed in time.
    ///
    /// The boot gate: a sealing node that starts without a registry would serve
    /// `PERMISSION_DENIED` to every seal until L2 answered, which is a node that looks
    /// healthy and rejects production traffic. Refusing to start says it once, at boot,
    /// where a supervisor and an operator both see it.
    pub async fn wait_for_snapshot(&self, timeout: Duration) -> Option<u64> {
        let deadline = Instant::now() + timeout;
        loop {
            // Register BEFORE the check: an install that lands between the two is then a
            // pending notification rather than a missed one.
            let updated = self.updated.notified();
            if let Some(height) = self.finalized_height() {
                return Some(height);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return None;
            }
            let _ = tokio::time::timeout(remaining, updated).await;
        }
    }

    /// Swap in a fresh snapshot, logging what changed.
    fn install(&self, fresh: AttesterSnapshot) {
        let previous = self.snapshot.load_full();
        let AttesterSnapshot {
            finalized_height,
            active,
            listed,
        } = fresh;
        match previous.as_deref() {
            // First snapshot of this process: say what the node will admit, once.
            None => info!(
                rpc_url = %self.rpc_url,
                finalized_height,
                active = active.len(),
                listed,
                "L2 attester registry: first snapshot installed"
            ),
            Some(old) if old.active != active => {
                let added = format_addresses(active.difference(&old.active));
                let removed = format_addresses(old.active.difference(&active));
                info!(
                    rpc_url = %self.rpc_url,
                    finalized_height,
                    active = active.len(),
                    listed,
                    %added,
                    %removed,
                    "L2 attester registry: the active attester set changed"
                );
            }
            // A snapshot that had aged out and is current again is a state change an
            // operator is owed a line about — the seals in between were refused.
            Some(old) if old.fetched_at.elapsed() > self.max_stale => info!(
                rpc_url = %self.rpc_url,
                finalized_height,
                active = active.len(),
                stale_secs = old.fetched_at.elapsed().as_secs(),
                "L2 attester registry: a stale snapshot was refreshed — seals are admitted again"
            ),
            // Only the height moved. That happens every poll for the life of the process,
            // so it is `debug` and not `info`: an `info` line every `poll_secs` forever
            // would bury the two lines above, which are the ones that matter.
            Some(old) => debug!(
                rpc_url = %self.rpc_url,
                finalized_height,
                previous_height = old.finalized_height,
                active = active.len(),
                "L2 attester registry: snapshot refreshed"
            ),
        }
        self.snapshot.store(Some(Arc::new(Snapshot {
            finalized_height,
            fetched_at: Instant::now(),
            active,
        })));
        // `notify_waiters` (not `notify_one`): the boot wait is the only waiter and it has
        // already registered, and a stored permit would outlive the boot it belongs to.
        self.updated.notify_waiters();
    }

    /// Run `emit` at most once per [`WARN_EVERY`].
    fn warn_rate_limited(&self, emit: impl FnOnce()) {
        let now = self.since.elapsed().as_millis() as u64;
        let last = self.last_warn_ms.load(Ordering::Relaxed);
        if last != 0 && now.saturating_sub(last) < WARN_EVERY.as_millis() as u64 {
            return;
        }
        // A lost race means another thread is emitting this same line right now, so
        // dropping ours is exactly right.
        if self
            .last_warn_ms
            .compare_exchange(last, now.max(1), Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            emit();
        }
    }
}

impl AttesterRegistry for L2AttesterRegistry {
    fn is_active(&self, address: &[u8; 20]) -> bool {
        let Some(snapshot) = self.snapshot.load_full() else {
            self.warn_rate_limited(|| {
                warn!(
                    rpc_url = %self.rpc_url,
                    "seal refused: no L2 attester snapshot yet — every SealBatch is \
                     PERMISSION_DENIED until one lands"
                );
            });
            return false;
        };
        let age = snapshot.fetched_at.elapsed();
        if age > self.max_stale {
            self.warn_rate_limited(|| {
                warn!(
                    rpc_url = %self.rpc_url,
                    finalized_height = snapshot.finalized_height,
                    age_secs = age.as_secs(),
                    max_stale_secs = self.max_stale.as_secs(),
                    "seal refused: the L2 attester snapshot is stale — the poller has not \
                     advanced past this height, so this node admits nobody"
                );
            });
            return false;
        }
        snapshot.active.contains(address)
    }
}

/// The background poller: one `attesters_snapshot` every `poll`, forever.
///
/// Owns its client and an `Arc` of the registry, so the caller spawns it and forgets it
/// (`ctx.child("l2_attesters").spawn(move |_| poller.run())`). It never returns: there is
/// no failure it could report that keeping the previous snapshot and letting it age does
/// not already express.
#[derive(Debug)]
pub struct L2Poller {
    registry: Arc<L2AttesterRegistry>,
    client: JsonRpcClient,
    poll: Duration,
    /// Failed polls since the last good one — the log's noise valve (see [`Self::tick`]).
    consecutive_failures: u32,
}

impl L2Poller {
    /// Poll until the task is dropped.
    pub async fn run(mut self) {
        loop {
            self.tick().await;
            tokio::time::sleep(self.poll).await;
        }
    }

    /// One poll. A failure keeps the installed snapshot — a transient RPC error must not
    /// revoke every attester — and the staleness rule turns a *persistent* failure into
    /// refusals on its own, without this loop deciding anything.
    async fn tick(&mut self) {
        match self.client.attesters_snapshot().await {
            Ok(snapshot) => {
                self.consecutive_failures = 0;
                self.registry.install(snapshot);
            }
            Err(e) => {
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                // The FIRST failure after a good poll is the interesting one; the rest are
                // the same fact repeated every `poll_secs` (the node's `not ready` at boot
                // is exactly this), so they go to `debug` and the staleness warning in
                // `is_active` carries the operator-facing signal from there.
                if self.consecutive_failures == 1 {
                    warn!(
                        rpc_url = %self.client.display_url(),
                        error = %e,
                        "L2 attester snapshot poll failed — keeping the installed snapshot \
                         until it goes stale"
                    );
                } else {
                    debug!(
                        rpc_url = %self.client.display_url(),
                        error = %e,
                        consecutive_failures = self.consecutive_failures,
                        "L2 attester snapshot poll failed"
                    );
                }
            }
        }
    }
}

/// A `0x`-prefixed, comma-separated address list for a log line, or `-` when empty.
///
/// Attester addresses are public identities (L2 lists them): no key material, no user
/// data — and printing them is what makes a registry change diagnosable at all.
fn format_addresses<'a>(addresses: impl Iterator<Item = &'a [u8; 20]>) -> String {
    let list: Vec<String> = addresses.map(|a| format!("0x{}", hex::encode(a))).collect();
    if list.is_empty() {
        "-".to_string()
    } else {
        list.join(",")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: [u8; 20] = [0xA7; 20];
    const B: [u8; 20] = [0xB0; 20];

    fn registry(max_stale: Duration) -> L2AttesterRegistry {
        L2AttesterRegistry {
            rpc_url: "http://127.0.0.1:8546/".into(),
            max_stale,
            snapshot: ArcSwapOption::empty(),
            updated: Notify::new(),
            since: Instant::now(),
            last_warn_ms: AtomicU64::new(0),
        }
    }

    fn snapshot(height: u64, active: impl IntoIterator<Item = [u8; 20]>) -> AttesterSnapshot {
        let active: HashSet<[u8; 20]> = active.into_iter().collect();
        AttesterSnapshot {
            finalized_height: height,
            listed: active.len(),
            active,
        }
    }

    /// No snapshot ⇒ nobody may seal. The registry is useless before its first poll, and
    /// says so, rather than being permissive for a boot's worth of requests.
    #[test]
    fn without_a_snapshot_nobody_is_active() {
        let reg = registry(Duration::from_secs(600));
        assert!(!reg.is_active(&A));
        assert_eq!(reg.finalized_height(), None);
        assert_eq!(reg.active_count(), None);
    }

    /// The installed snapshot decides: listed-and-active passes, everything else does not.
    #[test]
    fn the_installed_snapshot_decides() {
        let reg = registry(Duration::from_secs(600));
        reg.install(snapshot(10, [A]));
        assert!(reg.is_active(&A));
        assert!(
            !reg.is_active(&B),
            "an address the snapshot does not list is not an attester"
        );
        assert_eq!(reg.finalized_height(), Some(10));
        assert_eq!(reg.active_count(), Some(1));
    }

    /// A revocation takes effect on the next poll — the whole point of the L2 source.
    #[test]
    fn a_revocation_takes_effect_on_the_next_snapshot() {
        let reg = registry(Duration::from_secs(600));
        reg.install(snapshot(10, [A, B]));
        assert!(reg.is_active(&A) && reg.is_active(&B));
        reg.install(snapshot(11, [B]));
        assert!(!reg.is_active(&A), "revoked at height 11");
        assert!(reg.is_active(&B));
    }

    /// A snapshot older than `max_stale` admits nobody — including addresses it lists.
    #[test]
    fn a_stale_snapshot_admits_nobody() {
        // Zero tolerance: any measurable age is stale, which is this rule at its limit.
        let reg = registry(Duration::ZERO);
        reg.install(snapshot(10, [A]));
        std::thread::sleep(Duration::from_millis(5));
        assert!(
            !reg.is_active(&A),
            "the address is listed, but the read is too old to trust"
        );
        assert_eq!(
            reg.finalized_height(),
            Some(10),
            "the stale snapshot is still readable"
        );
    }

    /// The fail-closed warning is rate-limited: a stuck poller cannot flood the log, one
    /// refused seal per client retry.
    #[test]
    fn the_fail_closed_warning_is_rate_limited() {
        let reg = registry(Duration::from_secs(600));
        let mut emitted = 0;
        for _ in 0..1_000 {
            reg.warn_rate_limited(|| emitted += 1);
        }
        assert_eq!(
            emitted, 1,
            "one line per {WARN_EVERY:?} window, not one per seal"
        );
    }

    /// The boot wait returns as soon as a snapshot lands, and gives up at the deadline.
    #[tokio::test]
    async fn the_boot_wait_ends_on_the_first_snapshot_or_the_deadline() {
        let reg = Arc::new(registry(Duration::from_secs(600)));
        assert_eq!(
            reg.wait_for_snapshot(Duration::from_millis(50)).await,
            None,
            "no poller ⇒ no snapshot ⇒ the boot gate fails"
        );
        let installer = reg.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            installer.install(snapshot(42, [A]));
        });
        assert_eq!(
            reg.wait_for_snapshot(Duration::from_secs(5)).await,
            Some(42)
        );
    }

    /// The log helper prints public addresses, and an empty difference as `-`.
    #[test]
    fn address_lists_render_for_the_log() {
        assert_eq!(format_addresses([].iter()), "-");
        assert_eq!(
            format_addresses([A].iter()),
            format!("0x{}", hex::encode(A))
        );
    }
}
