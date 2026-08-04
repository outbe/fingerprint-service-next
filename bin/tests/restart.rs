//! Multi-process e2e for **share durability**: a `node-full` that restarts against its own durable
//! state rejoins its committee instead of dragging it through a fresh DKG — and a share whose epoch
//! has expired is gone from DISK.
//!
//! Every assertion here is against the real thing (the filesystem, another node's gRPC answer, the
//! child's exit status), never against an in-memory structure this process built. That distinction is
//! the point: the in-memory `forget_epoch` erase already worked before this change, so a keyring
//! assertion would pass on a broken implementation; and a test that loads a share file and asserts
//! its own fields proves nothing about whether the node can serve with it.
//!
//! The one capability that makes any of this possible is `FP_STORAGE_DIR` on the child
//! (`common::spawn_cluster_in`): without it a node's storage directory is a per-process random temp
//! dir, so every boot is the fresh-network case.
//!
//! The D5 boot keys the WHOLE in-window epoch set — at genesis day 20354 that is epochs
//! 2904..=2907, so a first boot runs FOUR gen-0 ceremonies and persists four share files per node,
//! and a restart rejoins all four.
//!
//! Heavy (each test spawns 4 binaries + p2p warmup + live DKGs), so `#[ignore]`d — run with
//! `cargo test -p fp-bin --test restart --release -- --ignored --test-threads=1` (the clusters
//! assume the box to themselves; budgets are sized for a serialized, contended CI runner).

mod common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use pilota::{Bytes, FastStr};

use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v1 as pb;
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v1::FingerprintServiceClient;
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v2 as pbv2;
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v2::FingerprintServiceClient as FingerprintServiceClientV2;

use common::ClusterOpts;

const N: usize = 4;
/// A settlement instant that lands mid-day on absolute day 20354.
const SECS: u64 = 1_758_628_800;
/// Epoch 2907's canonical window is days [20349, 20376] — day 20354 is inside it, so the epoch is
/// `Live` from the first finalized height. It is also `node.epoch`, which `Config::load`'s
/// `validate_epoch_window` requires to contain the genesis day.
const EPOCH_LIVE: u32 = 2907;
/// The whole in-window boot set at genesis day 20354 (`in_window_epochs`): the D5 cold boot runs
/// one gen-0 ceremony per epoch, so a fresh store ends up with one `share-e{e}-g0.bin` per entry.
const EPOCHS: [u32; 4] = [2904, 2905, 2906, 2907];
/// Epoch 2904's window ends on day 20355 — the FIRST epoch the S4 test's compressed consensus
/// clock expires. (Booting directly on a pre-expired epoch is no longer possible:
/// `validate_epoch_window` rejects such a config, so the S4 e2e expires this epoch DURING the
/// run instead.)
const EPOCH_EXPIRING: u32 = 2904;

/// The base shape; each test overrides its ports and (for the S4 gate) the consensus clock.
///
/// `log_to_files` is required: the boot decision is observed through the node's own log. The
/// `RUST_LOG` filter is deliberately narrow — a blanket `info` turns on `commonware_runtime`'s
/// per-blob-write span timings (`FmtSpan::CLOSE`), which on a four-process loopback cluster is
/// ~10 MB of log per node per minute and enough extra I/O to blow the DKG phase deadlines.
/// These three targets carry every line these tests match.
const BASE: ClusterOpts = ClusterOpts {
    n: N,
    light_nodes: 0,
    seed: 41,
    epoch: EPOCH_LIVE,
    genesis_secs: SECS,
    base_port: 0,
    grpc_base: 0,
    combine_timeout_ms: 5000,
    log_level: "warn",
    reshare_interval_blocks: None,
    active_generations: Some(3),
    block_interval_secs: None,
    // Kill switch: genesis day 20354 == opens_day(2908) − 2, so the DEFAULT 2-day lead would
    // roll a fifth epoch in mid-test and skew every "exactly four ceremonies / four share
    // files" count below. Rollover has its own gate (`multiprocess_epoch_rollover`).
    rollover_lead_days: Some(0),
    log_to_files: true,
    rust_log: Some("warn,node_full=info,fp_bin=info,fp_consensus=info"),
    client_name: "fp-restart",
};

/// A per-test pair of directories: `cfg` holds the configs + logs, `storage` is `FP_STORAGE_DIR`.
struct Scratch {
    cfg: PathBuf,
    storage: PathBuf,
}

impl Scratch {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("fp-restart-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let cfg = root.join("cfg");
        let storage = root.join("storage");
        std::fs::create_dir_all(&cfg).unwrap();
        std::fs::create_dir_all(&storage).unwrap();
        Self { cfg, storage }
    }

    /// Node `i`'s storage directory — the binary's own `$FP_STORAGE_DIR/node{index}` derivation.
    fn node_dir(&self, i: usize) -> PathBuf {
        self.storage.join(format!("node{i}"))
    }

    /// The share files node `i` currently holds for `epoch`, ascending — read straight off DISK.
    fn share_files(&self, i: usize, epoch: u32) -> Vec<PathBuf> {
        let dir = self.node_dir(i);
        let Ok(entries) = std::fs::read_dir(&dir) else { return Vec::new() };
        let mut found: Vec<PathBuf> = entries
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(&format!("share-e{epoch}-g")) && n.ends_with(".bin"))
            })
            .collect();
        found.sort();
        found
    }

    /// Wait until node `i` holds exactly one persisted share file per in-window epoch — the
    /// durable image of a completed D5 boot. Killing a node before this point can leave it a
    /// directory record (its peers finalized the epoch) without a share file, which the boot
    /// decision would rightly HALT on — that is a fixture race, not the scenario under test.
    async fn all_epochs_persisted(&self, i: usize, secs: u64) {
        for _ in 0..(secs * 5) {
            if EPOCHS.iter().all(|&e| self.share_files(i, e).len() == 1) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let held: Vec<(u32, usize)> =
            EPOCHS.iter().map(|&e| (e, self.share_files(i, e).len())).collect();
        panic!("node {i} never persisted every in-window epoch's share within {secs}s: {held:?}");
    }
}

// ----- gRPC helpers (the same shapes `multiprocess.rs` uses) -----

fn fp_data(units: u64) -> pb::TransactionFingerprintData {
    common::tx_data(units, 340_000_000_000_000_000, SECS)
}

fn fp_data_v2(units: u64) -> pbv2::TransactionFingerprintData {
    common::tx_data_v2(units, 340_000_000_000_000_000, SECS)
}

/// One compute-only fingerprint; `None` if the node is not answering yet.
async fn try_fp(client: &FingerprintServiceClient, units: u64) -> Option<Vec<u8>> {
    let req = pb::ComputeSingleFingerprintRequest {
        transaction_data: Some(fp_data(units)),
        _unknown_fields: Default::default(),
    };
    let resp = tokio::time::timeout(Duration::from_secs(15), client.compute_single_fingerprint(req))
        .await
        .ok()?
        .ok()?;
    Some(resp.into_inner().fingerprint?.fingerprint.to_vec())
}

/// Poll node `i`'s front door until it answers, for up to `secs`.
async fn fp_until(opts: &ClusterOpts, i: usize, units: u64, secs: u64, label: &str) -> Vec<u8> {
    let client = opts.client(i);
    for _ in 0..(secs * 5) {
        if let Some(f) = try_fp(&client, units).await {
            return f;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("{label}: node {i} never answered a compute within {secs}s");
}

/// Compute + claim a one-item batch under `ctx` (the v2 dedup path).
async fn try_claim(
    client: &FingerprintServiceClientV2,
    units: u64,
    ctx: [u8; 32],
) -> Option<(Vec<u8>, pbv2::DedupStatus, Vec<u8>)> {
    let req = pbv2::ComputeBatchFingerprintRequest {
        transaction_batch: vec![pbv2::compute_batch_fingerprint_request::Item {
            item_id: FastStr::new("x"),
            transaction_data: Some(fp_data_v2(units)),
        }],
        loader_context: Bytes::copy_from_slice(&ctx),
        bdp_sig: Bytes::new(),
        page_sig: Bytes::new(),
        _unknown_fields: Default::default(),
    };
    let resp = tokio::time::timeout(Duration::from_secs(25), client.compute_batch_fingerprint(req))
        .await
        .ok()?
        .ok()?;
    let item = resp.into_inner().results.into_iter().next()?;
    Some((item.fingerprint?.fingerprint.to_vec(), item.dedup_status, item.winning_context.to_vec()))
}

async fn claim_until(
    opts: &ClusterOpts,
    i: usize,
    units: u64,
    ctx: [u8; 32],
    label: &str,
) -> (Vec<u8>, pbv2::DedupStatus, Vec<u8>) {
    let client = opts.client_v2(i);
    for _ in 0..40 {
        if let Some(r) = try_claim(&client, units, ctx).await {
            return r;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    panic!("{label}: dedup claim never finalized on node {i}");
}

// ----- log helpers -----

/// Wait until node `i`'s log contains `needle` at least `at_least` times, returning the whole
/// log. Panics with the tail of the log on timeout, so a failure says what the node actually did.
async fn log_until_count(dir: &Path, i: usize, needle: &str, at_least: usize, secs: u64) -> String {
    for _ in 0..(secs * 5) {
        let log = common::read_log(dir, &format!("node{i}"));
        if count(&log, needle) >= at_least {
            return log;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let log = common::read_log(dir, &format!("node{i}"));
    let tail: String = log.lines().rev().take(25).collect::<Vec<_>>().join("\n");
    panic!(
        "node {i} never logged {needle:?} ×{at_least} within {secs}s (saw {}); last lines:\n{tail}",
        count(&log, needle)
    );
}

/// [`log_until_count`] for one occurrence — the common case.
async fn log_until(dir: &Path, i: usize, needle: &str, secs: u64) -> String {
    log_until_count(dir, i, needle, 1, secs).await
}

fn count(log: &str, needle: &str) -> usize {
    log.matches(needle).count()
}

/// `fs apply_block (commands)` is logged AFTER `FsState::sync`, so one more of them on node `i`
/// means that node has made every command block up to and including that one **durable**.
const APPLIED_COMMANDS: &str = "fs apply_block (commands)";

/// Wait until node `i` has applied-and-synced at least one command block beyond `before`.
///
/// This is the settle a restart test must do before killing a node that has just claimed.
/// The dedup store's recovery deliberately HALTS when a bucket holds freezer bytes that no
/// checkpoint vouches for at a non-zero resume height, because that is indistinguishable from a
/// lost checkpoint partition — and a crash landing between a brand-new claim bucket's first
/// freezer write and that block's `sync` produces exactly that shape. It is a documented,
/// pre-existing false halt (`DedupState::reset_bucket_partitions`), not something share durability
/// introduces; waiting for the claim block's own sync closes the window instead of papering over
/// it.
async fn settled_past(dir: &Path, i: usize, before: usize, secs: u64) {
    for _ in 0..(secs * 5) {
        if count(&common::read_log(dir, &format!("node{i}")), APPLIED_COMMANDS) > before {
            return;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("node {i} never applied+synced a command block within {secs}s");
}

/// One line per COMPLETED gen-0 boot ceremony (the keyring driver's) — four on a fresh store,
/// and none on a rejoin boot: its absence on a second boot is the whole claim of a rejoin.
const BOOT_ROUND_LINE: &str = "gen-0 boot round complete";
/// The engine's ONE aggregate rejoin line per boot (it names every rejoined epoch in one line,
/// so it counts once per boot, not once per epoch).
const REJOIN_LINE: &str = "REJOINED on the durable DKG share";
/// One line per persisted round (`CeremonyRound`) — four on a fresh store's first boot.
const PERSIST_LINE: &str = "persisted this host's DKG share";
/// The S4 disk erase (`Expiry::expiry_action`).
const ERASE_LINE: &str = "erased this host's persisted DKG shares from DISK";
/// The driver's directory-recovered-but-no-chain warning. A rejoined epoch must NOT trip it —
/// that is exactly the pre-P2 behavior this feature removes for persisted epochs.
const RESTART_GAP_LINE: &str = "RESTART GAP";
/// The engine dating a restart's boot decision off the first finalized height.
const RESTART_WAIT_LINE: &str = "restart detected (recovered directory)";

// =====================================================================================
// 1. RESTART REJOIN, end to end.
// =====================================================================================

/// **Restart one node of a LIVE committee mid-run; it rejoins and serves.**
///
/// The committee keeps running while node 1 is down (`n = 4`, `t = 3`, so the remaining three are
/// exactly a quorum). Node 1 comes back against the same `FP_STORAGE_DIR` and must:
///
/// * NOT run a second DKG — asserted on the gen-0 ceremony count staying at four (the first
///   boot's) across both boots, on the presence of exactly one rejoin line, and on the RESTART
///   GAP warning never firing;
/// * answer with the SAME `F` for the same transaction, which can only happen if it restored the
///   same `PK_e` **and** a share of the same `k_e`, for an epoch that was finalized BEFORE it
///   restarted (it submits no `Finalize` of its own);
/// * still see a fingerprint claimed before it went down as a duplicate — the dedup half survived
///   too, so the management restore did not come at the cost of the data half.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "heavy multi-process e2e: spawns N node-full processes twice; run with --ignored"]
async fn a_restarted_node_rejoins_a_live_committee_and_serves() {
    let s = Scratch::new("rejoin");
    let opts = ClusterOpts { base_port: 29_100, grpc_base: 53_100, ..BASE };
    let mut cluster = common::spawn_cluster_in(&s.cfg, &opts, Some(&s.storage));

    // Boot: 4 processes find each other and complete the four in-window gen-0 ceremonies.
    // Budget: 4 serialized driver rounds (~12 s each on a healthy box) + p2p warmup, sized for
    // a contended CI runner (the poll exits on first success).
    let f_before = fp_until(&opts, 0, 12, 300, "first boot").await;
    assert_eq!(f_before.len(), 32, "F is a 32-byte field element");
    cluster.assert_all_running("first boot");

    // Every node persisted exactly generation 0 of every in-window epoch, owner-only.
    for i in 0..N {
        s.all_epochs_persisted(i, 120).await;
        for e in EPOCHS {
            let files = s.share_files(i, e);
            assert_eq!(files.len(), 1, "node {i} must persist exactly generation 0 of {e}, got {files:?}");
            assert!(files[0].ends_with(format!("share-e{e}-g0.bin")), "{files:?}");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let mode = std::fs::metadata(&files[0]).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "node {i}'s share file must be owner-only, got {mode:04o}");
            }
        }
    }

    // Claim F under ctx_a on node 0 — the state the restarted node must still see.
    let ctx_a = [0xA1_u8; 32];
    let ctx_b = [0xB2_u8; 32];
    let applied_before = count(&common::read_log(&s.cfg, "node1"), APPLIED_COMMANDS);
    let (f_claimed, status_a, _) = claim_until(&opts, 0, 12, ctx_a, "first claim").await;
    assert_eq!(f_claimed, f_before, "the claimed F is the computed F");
    assert!(
        matches!(status_a, pbv2::DedupStatus::DEDUP_STATUS_FIRST | pbv2::DedupStatus::DEDUP_STATUS_IDEMPOTENT),
        "ctx_a must hold F, got {status_a:?}"
    );
    // The claim opened a brand-new freezer bucket on node 1 too; let its checkpoint commit before
    // pulling the plug (see `settled_past`).
    settled_past(&s.cfg, 1, applied_before, 60).await;

    // ---- node 1 goes down; the remaining three are exactly a quorum and keep serving. ----
    // (Settle on node 1's own ceremony-complete lines first: the file lands before the driver
    // logs the round complete, and the ==4 count after the restart needs all four on record.)
    log_until_count(&s.cfg, 1, BOOT_ROUND_LINE, EPOCHS.len(), 60).await;
    cluster.kill_one(1);
    let f_degraded = fp_until(&opts, 0, 12, 60, "degraded committee").await;
    assert_eq!(f_degraded, f_before, "F must be stable while one member is down");

    // ---- node 1 comes back against the SAME storage directory. ----
    let child = common::respawn_full_node(&s.cfg, &opts, 1, Some(&s.storage));
    cluster.replace(1, child);

    let log = log_until(&s.cfg, 1, REJOIN_LINE, 240).await;
    assert_eq!(
        count(&log, BOOT_ROUND_LINE),
        EPOCHS.len(),
        "node 1 ran a gen-0 ceremony on its SECOND boot: the whole point is that it does not.\n\
         Its log holds {} rejoin line(s) and {} completed-ceremony line(s) across both boots.",
        count(&log, REJOIN_LINE),
        count(&log, BOOT_ROUND_LINE),
    );
    assert_eq!(count(&log, REJOIN_LINE), 1, "exactly one aggregate rejoin line, on the second boot");
    assert_eq!(
        count(&log, PERSIST_LINE),
        EPOCHS.len(),
        "all four persists happened on the first boot; a rejoin writes nothing"
    );
    assert_eq!(count(&log, RESTART_GAP_LINE), 0, "a persisted epoch must never be a RESTART GAP");
    assert!(
        log.contains(RESTART_WAIT_LINE),
        "the second boot must date its decision off the first finalized height"
    );
    cluster.assert_all_running("after the restart");

    // It SERVES: the same F, for an epoch finalized before it restarted. This is what a
    // load-a-file-and-check-its-fields test cannot show.
    let f_after = fp_until(&opts, 1, 12, 180, "restarted node").await;
    assert_eq!(
        f_after, f_before,
        "the restarted node computes a DIFFERENT F — it did not restore the same PK_e/k_e"
    );
    // …and a different transaction still differs, so it is a real OPRF and not a cached answer.
    let f_other = fp_until(&opts, 1, 99, 60, "restarted node, other tx").await;
    assert_ne!(f_other, f_after, "different tx ⇒ different F");

    // The dedup half survived the restart too: the fingerprint claimed before the restart is still
    // a duplicate, resolved to the original cursor, as seen through the RESTARTED node.
    let (f_dup, status_b, winner) = claim_until(&opts, 1, 12, ctx_b, "duplicate after restart").await;
    assert_eq!(f_dup, f_before, "same tx ⇒ same F on the restarted node");
    assert_eq!(
        status_b,
        pbv2::DedupStatus::DEDUP_STATUS_DUPLICATE,
        "a fingerprint claimed BEFORE the restart must still be a duplicate afterwards"
    );
    assert_eq!(winner.as_slice(), &ctx_a[..], "the winning cursor is the pre-restart claim");

    drop(cluster);
    let _ = std::fs::remove_dir_all(s.cfg.parent().unwrap());
}

// =====================================================================================
// 2. WHOLE-CLUSTER RESTART — the scenario memory-only shares could never survive.
// =====================================================================================

/// **Kill ALL N nodes, respawn ALL N against their storage: the cluster serves again from disk.**
///
/// With memory-only shares this is unrecoverable by construction: no member holds a share, no
/// quorum can serve, and re-running the DKG would draw a fresh `k_e` that contradicts the
/// finalized `PK_e` (the SplitBrain rejection). With durable shares every member rejoins: each
/// restarted engine resumes consensus first, dates its boot decision off the first finalized
/// height the reformed quorum produces, and installs its ring from its own files — no ceremony,
/// no `Finalize`, the same `F`.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "heavy multi-process e2e: spawns N node-full processes twice; run with --ignored"]
async fn the_whole_cluster_restarts_from_its_share_files_and_serves() {
    let s = Scratch::new("quorum");
    let opts = ClusterOpts { base_port: 29_180, grpc_base: 53_180, ..BASE };
    let mut cluster = common::spawn_cluster_in(&s.cfg, &opts, Some(&s.storage));

    let f_before = fp_until(&opts, 0, 12, 300, "first boot").await;
    // Deliberately compute-only before the kill: nothing here opens a dedup claim bucket, so the
    // whole-cluster kill cannot land in the documented claim-bucket recovery window (test 1
    // covers claims across a restart, with the settle that scenario needs).
    for i in 0..N {
        s.all_epochs_persisted(i, 120).await;
        // The share files land BEFORE the driver logs the round complete (persist-before-serve,
        // with the Finalize submit in between), so settle on the log too — otherwise the
        // kill races the LAST epoch's completion line and the ==4 counts below misread a
        // completed first boot as a partial one.
        log_until_count(&s.cfg, i, BOOT_ROUND_LINE, EPOCHS.len(), 60).await;
    }
    cluster.assert_all_running("first boot");

    // ---- the whole committee goes down at once, then comes back from disk. ----
    cluster.kill_all();
    for i in 0..N {
        let child = common::respawn_full_node(&s.cfg, &opts, i, Some(&s.storage));
        cluster.replace(i, child);
    }

    for i in 0..N {
        let log = log_until(&s.cfg, i, REJOIN_LINE, 300).await;
        assert!(
            log.contains(RESTART_WAIT_LINE),
            "node {i}'s second boot must wait for the reformed quorum's first finalized height"
        );
        assert_eq!(
            count(&log, BOOT_ROUND_LINE),
            EPOCHS.len(),
            "node {i} re-ran a gen-0 ceremony after the whole-cluster restart"
        );
        assert_eq!(count(&log, REJOIN_LINE), 1, "node {i}: one aggregate rejoin line");
        assert_eq!(count(&log, RESTART_GAP_LINE), 0, "node {i}: rejoined epochs are not a gap");
    }
    cluster.assert_all_running("after the whole-cluster restart");

    // EVERY member serves the same F it served before the outage — key identity, cluster-wide.
    for i in 0..N {
        let f_after = fp_until(&opts, i, 12, 240, "restarted cluster").await;
        assert_eq!(
            f_after, f_before,
            "node {i} computes a DIFFERENT F after the whole-cluster restart"
        );
    }

    drop(cluster);
    let _ = std::fs::remove_dir_all(s.cfg.parent().unwrap());
}

// =====================================================================================
// 3. FORWARD SECRECY (S4), asserted against the filesystem.
// =====================================================================================

/// Compressed consensus time for the S4 gate: 18 min of "day math" per block → 80 blocks per
/// day (the `multiprocess_epoch_rollover` compression). Genesis sits mid-day 20354, so epoch
/// 2904's expiry boundary (day 20356 = `expires_day(2904) + 1`) arrives at height 120 — ~2 min
/// of real block production — while the four boot ceremonies (~40–60 s) still fit WELL inside
/// the remaining 1.5 in-window days. Block PRODUCTION stays at its real ~1 s cadence; only the
/// height→day mapping is compressed.
const S4_BLOCK_INTERVAL: u64 = 1_080;

/// **After the epoch expires, the persisted share is GONE FROM DISK.**
///
/// A config whose epoch is already expired at genesis is rejected at `Config::load`, so the
/// expiry has to happen live: the committee boots the whole in-window set on a compressed
/// consensus clock, and epoch 2904 — persisted by the boot DKG like the rest — expires within a
/// couple of minutes of block production. The lifecycle verdict then erases its share file,
/// disk before memory.
///
/// The assertion is `read_dir` on the node's storage directory — not a keyring query. The
/// in-memory erase (`FpNode::forget_epoch`) already worked before shares were durable, so an
/// in-memory assertion would pass on an implementation that never deleted the file. The
/// `PERSIST_LINE` wait is what keeps the disk assertion from being vacuous: the file demonstrably
/// existed first. And the still-in-window epochs' files must SURVIVE the erase — the S4 delete is
/// per-epoch, not a wipe.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "heavy multi-process e2e: spawns N node-full processes; run with --ignored"]
async fn an_expired_epoch_erases_the_persisted_share_from_disk() {
    let s = Scratch::new("s4");
    let opts = ClusterOpts {
        base_port: 29_120,
        grpc_base: 53_120,
        block_interval_secs: Some(S4_BLOCK_INTERVAL),
        ..BASE
    };
    let mut cluster = common::spawn_cluster_in(&s.cfg, &opts, Some(&s.storage));

    for i in 0..N {
        // The boot DKGs complete and every epoch's share is persisted…
        let log = log_until_count(&s.cfg, i, PERSIST_LINE, EPOCHS.len(), 300).await;
        assert!(
            log.contains(BOOT_ROUND_LINE),
            "node {i} must have run the boot ceremonies on a fresh store"
        );
    }
    for i in 0..N {
        // …and then epoch 2904's expiry verdict (day 20356, height ~120) erases its share
        // FROM DISK.
        log_until(&s.cfg, i, ERASE_LINE, 300).await;
    }
    cluster.assert_all_running("after the expiry");

    for i in 0..N {
        let files = s.share_files(i, EPOCH_EXPIRING);
        assert!(
            files.is_empty(),
            "S4 VIOLATED: node {i} still holds a persisted share for the EXPIRED epoch \
             {EPOCH_EXPIRING} on disk: {files:?}"
        );
        // Nothing of the expired epoch was left behind under another name either — the erase is
        // a whole-epoch glob.
        let stray: Vec<_> = std::fs::read_dir(s.node_dir(i))
            .expect("node storage dir")
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(&format!("share-e{EPOCH_EXPIRING}-")))
            .collect();
        assert!(stray.is_empty(), "node {i} left expired share material on disk: {stray:?}");
        // The control that makes the deletes meaningful: the erase is PER-EPOCH. Every epoch
        // still in-window at the boundary keeps its share file.
        for e in EPOCHS.iter().copied().filter(|&e| e != EPOCH_EXPIRING) {
            assert_eq!(
                s.share_files(i, e).len(),
                1,
                "node {i} lost the share of the still-live epoch {e} — the S4 erase over-deleted"
            );
        }
    }

    drop(cluster);
    let _ = std::fs::remove_dir_all(s.cfg.parent().unwrap());
}

// =====================================================================================
// 4 + 5. THE MISMATCH HALTS.
// =====================================================================================

/// **A restart with the management directory but no share HALTS, naming both artifacts.**
///
/// This is also the migration case for any node that ran before shares were durable. Booting on
/// would re-run the DKG and submit a `Finalize` whose `PK_e` contradicts the finalized one — a
/// permanent split brain — so the node must refuse rather than guess.
///
/// The whole cluster is respawned (not just the broken node): a restarted node dates its boot
/// decision off the first finalized height, so it needs a live quorum to reach the decision at
/// all. Nodes 1..3 rejoin normally and carry the quorum; node 0 — whose `EPOCH_LIVE` share file
/// was deleted while its directory record survived — must refuse to boot.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "heavy multi-process e2e: spawns N node-full processes twice; run with --ignored"]
async fn a_restart_without_the_share_files_halts_naming_both() {
    let s = Scratch::new("no-share");
    let opts = ClusterOpts { base_port: 29_140, grpc_base: 53_140, ..BASE };
    let mut cluster = common::spawn_cluster_in(&s.cfg, &opts, Some(&s.storage));
    fp_until(&opts, 0, 12, 300, "first boot").await;
    for i in 0..N {
        s.all_epochs_persisted(i, 120).await;
    }
    cluster.kill_all();

    // Delete ONLY node 0's share file for EPOCH_LIVE, leaving the FS store (and its management
    // snapshot) intact — and the other epochs' shares in place, so the halt is provably about
    // the one epoch whose pair is broken.
    let removed = s.share_files(0, EPOCH_LIVE);
    assert_eq!(removed.len(), 1, "the fixture needs a share file to delete");
    for p in &removed {
        std::fs::remove_file(p).expect("delete the share file");
    }

    for i in 0..N {
        let child = common::respawn_full_node(&s.cfg, &opts, i, Some(&s.storage));
        cluster.replace(i, child);
    }
    let log = log_until(&s.cfg, 0, "HALT", 240).await;
    assert!(log.contains("holds NO DKG SHARE"), "the halt must say the SHARE is what is missing");
    assert!(log.contains(&format!("share-e{EPOCH_LIVE}-g*.bin")), "must name the share files:\n{log}");
    assert!(log.contains("fs-st-0_ckpt"), "must name the FS store partition:\n{log}");
    assert!(log.contains("MIGRATION"), "must give the migration remedy:\n{log}");
    // It really refused to boot, rather than logging and carrying on.
    for _ in 0..100 {
        if cluster.exited(0).is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let status = cluster.exited(0).expect("a halted node must EXIT, not keep serving");
    assert!(!status.success(), "the halt must be a failure exit, got {status}");
    // …and the halt is node 0's alone: the intact members rejoined and stayed up.
    for i in 1..N {
        assert!(cluster.exited(i).is_none(), "node {i} must survive node 0's halt");
    }

    drop(cluster);
    let _ = std::fs::remove_dir_all(s.cfg.parent().unwrap());
}

/// **A restart with the share but no management directory HALTS, naming both artifacts.**
///
/// The mirror image: proceeding would come up with a share it has no finalized record to serve
/// under. The message must be distinguishable at a glance from the one above.
///
/// Only node 0 is respawned here: with its FS store wiped, its recovered directory is EMPTY, so
/// the boot decision runs on the genesis day without waiting for a finalized height (the
/// fresh-network dating path) — no quorum needed to reach the refusal. The decision walks the
/// boot set ascending, so the halt names the FIRST in-window epoch (2904).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "heavy multi-process e2e: spawns N node-full processes; run with --ignored"]
async fn a_restart_without_the_fs_store_halts_naming_both() {
    let s = Scratch::new("no-store");
    let opts = ClusterOpts { base_port: 29_160, grpc_base: 53_160, ..BASE };
    let mut cluster = common::spawn_cluster_in(&s.cfg, &opts, Some(&s.storage));
    fp_until(&opts, 0, 12, 300, "first boot").await;
    for i in 0..N {
        s.all_epochs_persisted(i, 120).await;
    }
    cluster.kill_all();

    // Wipe ONLY the FS store partitions, leaving this host's share files in place.
    let node0 = s.node_dir(0);
    let mut wiped = 0usize;
    for entry in std::fs::read_dir(&node0).expect("node storage dir") {
        let entry = entry.expect("dir entry");
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("fs-") {
            std::fs::remove_dir_all(entry.path()).expect("wipe an fs-* partition");
            wiped += 1;
        }
    }
    assert!(wiped > 0, "the fixture needs fs-* partitions to wipe");
    assert_eq!(s.share_files(0, EPOCH_LIVE).len(), 1, "the share files must survive the wipe");

    let child = common::respawn_full_node(&s.cfg, &opts, 0, Some(&s.storage));
    cluster.replace(0, child);
    let log = log_until(&s.cfg, 0, "HALT", 240).await;
    assert!(
        log.contains("holds a DKG SHARE but the management directory has no matching record"),
        "the halt must say the DIRECTORY is what is missing:\n{log}"
    );
    // The first epoch decided is the oldest in-window one — the halt names ITS share file.
    assert!(
        log.contains(&format!("share-e{}-g0.bin", EPOCHS[0])),
        "must name the share file found:\n{log}"
    );
    assert!(log.contains("fs-st-0_ckpt"), "must name the FS store partition:\n{log}");
    assert!(!log.contains("holds NO DKG SHARE"), "the two halts must not be confusable:\n{log}");
    for _ in 0..100 {
        if cluster.exited(0).is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let status = cluster.exited(0).expect("a halted node must EXIT, not keep serving");
    assert!(!status.success(), "the halt must be a failure exit, got {status}");

    drop(cluster);
    let _ = std::fs::remove_dir_all(s.cfg.parent().unwrap());
}

// =====================================================================================
// 6. RESHARE, THEN RESTART — deliberately NOT here.
// =====================================================================================
//
// The remaining property ("reshare then restart: the restarted node installs a generation the
// committee still serves") is covered deterministically in `bin/tests/rejoin_after_reshare.rs`,
// not by another process cluster here — because a proactive reshare does not currently COMPLETE
// over the real multi-process network on this box, independently of share durability. A 4-node
// `node-full` cluster with `reshare_interval_blocks = 40` fails its first reshare round inside
// `dkg_run` with `player finalize: DkgFailed`, and every retry then fails with
// `dkg agreement: could not fetch 4 agreed dealer log(s) before the deadline` (the round number is
// the generation, so the retry inherits the FIRST attempt's already-agreed qualified set, whose
// dealer logs no longer exist anywhere). That reproduces identically with no share-durability
// code in the loop, so it is a pre-existing defect in the real-network reshare path rather than
// something this change can fix or work around. An e2e here would be a test that can never pass.
//
// `rejoin_after_reshare.rs` covers what this change is actually responsible for, and covers it
// through the real code: the reshare driver's own `ShareStore` writes generations 0 and 1, the
// files are read back off disk, the real `BootPlan::decide` picks the generation the directory
// still records, and a committee rebuilt FROM THOSE FILES serves it.
