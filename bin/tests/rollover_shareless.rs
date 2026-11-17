//! **A rolled-in epoch this host holds no share for must RELAY, never claim to serve.**
//!
//! `multiprocess_epoch_rollover` covers the happy roll: epoch 1 arrives at its boundary and
//! every node serves it. It cannot cover the failure this gate exists for, because in that
//! test the rollover always produces share material, so no node is ever in the state the
//! production incident hit — a directory that records epoch 1 on a host whose share for it
//! is gone.
//!
//! That state is reachable in the field: the record is replicated consensus state and
//! survives anything, while the share is per-host disk material that a restore, a wiped
//! volume, or a host that simply missed the ceremony does not have. The node then knows the
//! epoch exists, is asked for it, and cannot answer.
//!
//! The lifecycle bridge answers that with [`EpochServing::RelayOnly`]: install the view so
//! the host still gathers and relays for the committee, but never advertise it as served.
//! Before the fix this gate guards, the relay-only set was seeded ONCE from the boot
//! decision — which by construction only knows `boot_epochs` — so an epoch that opened
//! after boot could not be named by it, fell through to `Live`, and the host advertised a
//! committee it had no share for. Every request against it failed with
//! "no committee serving epoch N" while the node reported itself healthy.
//!
//! The gate induces exactly that: roll into epoch 1 for real, delete ONE node's epoch-1
//! share off disk, restart it, and require its own log to say `RelayOnly` for epoch 1 —
//! with the rest of the committee still serving epoch 1 throughout, so the assertion cannot
//! pass against a cluster that merely broke.

use std::path::{Path, PathBuf};
use std::time::Duration;

use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v1 as pb;
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v1::FingerprintServiceClient;

mod common;
use common::ClusterOpts;

const N: usize = 4;
/// Node index whose epoch-1 share is deleted. Any non-zero index: node 0 stays the probe
/// client, so the control assertion is read from a host this test never touches.
const SHARELESS: usize = 3;

/// The compressed calendar. 30-second days put epoch 1's boundary at 210 s and epoch 0's
/// expiry at day 27 ≈ 810 s, which leaves room for BOTH the first boot (~80 s) and the
/// restart's second boot to land inside the window where epoch 0 and epoch 1 are live
/// together — the window this gate asserts in. `multiprocess_epoch_rollover`'s 12-second
/// days are too tight for a restart to fit before epoch 0 retires.
const RO_DAY: u64 = 30;
const RO_EPOCH_LEN: u64 = fp_canonical::EPOCH_LEN_DAYS as u64 * RO_DAY;

const BASE: ClusterOpts = ClusterOpts {
    n: N,
    seed: 61,        // its own committee + storage partitions
    genesis_secs: 0, // set to the spawn instant below
    base_port: 29_600,
    grpc_base: 53_600,
    combine_timeout_ms: 5000,
    log_level: "warn",
    reshare_interval_blocks: None, // reshare off: this gate isolates rollover + share loss
    active_generations: None,
    epoch_len_secs: Some(RO_EPOCH_LEN),
    rollover_lead_days: None, // the binary's default lead — epoch 1 rolls on its own
    log_to_files: true,       // the serving state is observed through the node's own log
    rust_log: Some("warn,node_full=info,fp_bin=info,fp_consensus=info"),
    client_name: "fp-ro-shareless",
    l2_rpc_port: None,
    metrics_base: None,
};

struct Scratch {
    cfg: PathBuf,
    storage: PathBuf,
}

impl Scratch {
    /// `tag` keeps the two gates in this binary (one process, run in parallel) apart.
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("fp-ro-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (cfg, storage) = (root.join("cfg"), root.join("storage"));
        std::fs::create_dir_all(&cfg).unwrap();
        std::fs::create_dir_all(&storage).unwrap();
        Self { cfg, storage }
    }

    fn node_dir(&self, i: usize) -> PathBuf {
        self.storage.join(format!("node{i}"))
    }

    /// Node `i`'s share files for `epoch`, read straight off disk.
    fn share_files(&self, i: usize, epoch: u32) -> Vec<PathBuf> {
        let Ok(entries) = std::fs::read_dir(self.node_dir(i)) else {
            return Vec::new();
        };
        entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                    n.starts_with(&format!("share-e{epoch}-g")) && n.ends_with(".bin")
                })
            })
            .collect()
    }
}

/// One compute-only fingerprint of a tx settled at `settle`; `None` while the node is not
/// answering for that settlement's epoch.
async fn try_fp(client: &FingerprintServiceClient, settle: u64) -> Option<Vec<u8>> {
    let req = pb::ComputeSingleFingerprintRequest {
        transaction_data: Some(common::tx_data(12, 340_000_000_000_000_000, settle)),
        _unknown_fields: Default::default(),
    };
    let resp = tokio::time::timeout(
        Duration::from_secs(15),
        client.compute_single_fingerprint(req),
    )
    .await
    .ok()?
    .ok()?;
    Some(resp.into_inner().fingerprint?.fingerprint.to_vec())
}

/// Poll node 0 until `settlement`'s epoch answers, or give up. Exits on first success, so a
/// healthy cluster pays only what it needs.
async fn fp_until(opts: &ClusterOpts, settlement: u64, tries: usize) -> Option<Vec<u8>> {
    fp_until_on(opts, 0, settlement, tries).await
}

/// [`fp_until`] through node `i`'s own front door — the restarted node's, when the question
/// is whether THAT node can drive a compute for the epoch.
async fn fp_until_on(
    opts: &ClusterOpts,
    i: usize,
    settlement: u64,
    tries: usize,
) -> Option<Vec<u8>> {
    let client = opts.client(i);
    for _ in 0..tries {
        if let Some(f) = try_fp(&client, settlement).await {
            return Some(f);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    None
}

/// Wait for `needle` in the part of node `i`'s log written from byte `from` on.
///
/// The offset is load-bearing: a respawn APPENDS to the same file, so the first boot's
/// lines are still there — and during that boot this node legitimately held epoch 1 `Live`.
/// Scanning the whole file would read the pre-restart state as the post-restart one.
async fn log_contains_within(
    dir: &Path,
    i: usize,
    from: usize,
    needle: &str,
    tries: usize,
) -> bool {
    for _ in 0..tries {
        if log_since(dir, i, from).contains(needle) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    false
}

/// Node `i`'s log from byte `from` on — everything the CURRENT boot wrote.
fn log_since(dir: &Path, i: usize, from: usize) -> String {
    let log = common::read_log(dir, &format!("node{i}"));
    log.get(from..).unwrap_or("").to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "heavy multi-process e2e: spawns N node-full processes and rides a real epoch \
            boundary; run with --ignored"]
async fn a_rolled_epoch_without_a_local_share_relays_instead_of_serving() {
    let s = Scratch::new("shareless");
    let genesis = common::now_secs();
    let opts = ClusterOpts {
        genesis_secs: genesis,
        ..BASE
    };
    let mut cluster = common::spawn_cluster_in(&s.cfg, &opts, Some(&s.storage));

    let settle_cur = genesis; // epoch 0
    let settle_next = genesis + RO_EPOCH_LEN; // epoch 1 — the rollover target
    let cal = fp_canonical::Calendar::new(genesis, RO_DAY);
    assert_eq!(cal.epoch_of(settle_cur), 0);
    assert_eq!(cal.epoch_of(settle_next), 1);

    // Boot: the gen-0 ceremony keys epoch 0 and it serves.
    let f_cur = fp_until(&opts, settle_cur, 2400)
        .await
        .expect("cluster never booted (gen-0 DKG)");
    cluster.assert_all_running("first boot");

    // The roll: epoch 1 arrives at its own boundary, no restart and no config change.
    let f_next = fp_until(&opts, settle_next, 1200)
        .await
        .expect("epoch 1 never rolled in");
    assert_ne!(f_next, f_cur, "the rolled-in epoch must have a fresh key");

    // The roll really did leave share material on the node this gate is about — otherwise
    // "no share after the restart" would prove nothing.
    let before = s.share_files(SHARELESS, 1);
    assert!(
        !before.is_empty(),
        "node {SHARELESS} must hold an epoch-1 share after the roll"
    );

    // Induce the production state: the consensus record for epoch 1 survives (it is
    // replicated), this host's share for it does not.
    // Everything past this offset is the SECOND boot — the log is appended, and before the
    // kill this node held epoch 1 Live for real.
    let log_mark = common::read_log(&s.cfg, &format!("node{SHARELESS}")).len();
    cluster.kill_one(SHARELESS);
    for f in &before {
        std::fs::remove_file(f).unwrap_or_else(|e| panic!("removing {}: {e}", f.display()));
    }
    assert!(
        s.share_files(SHARELESS, 1).is_empty(),
        "the epoch-1 share must be gone"
    );
    assert!(
        !s.share_files(SHARELESS, 0).is_empty(),
        "epoch 0's share must survive — the restart must not look like a wiped node"
    );
    let child = common::respawn_full_node(&s.cfg, &opts, SHARELESS, Some(&s.storage));
    cluster.replace(SHARELESS, child);

    // THE GATE. The restarted node recovers a directory that records epoch 1, holds no
    // share for it, and must say so. `boot_epochs` is `[0]`, so a relay-only set seeded
    // from the boot decision cannot name epoch 1 — this passes only when the set is derived
    // from share material on every verdict tick.
    assert!(
        log_contains_within(&s.cfg, SHARELESS, log_mark, "1: RelayOnly", 600).await,
        "node {SHARELESS} must hold epoch 1 RelayOnly after losing its share; its log never \
         said so — a Live verdict for an epoch with no share means the node advertises a \
         committee it cannot serve (\"no committee serving epoch 1\")"
    );
    assert!(
        !log_since(&s.cfg, SHARELESS, log_mark).contains("1: Live"),
        "node {SHARELESS} advertised epoch 1 as served AFTER losing its share — that is the \
         state that answers requests with \"no committee serving epoch 1\""
    );

    // Control: the committee still serves epoch 1 throughout — quorum is 3 of 4 and only
    // one host lost its share. Without this the assertions above pass just as happily
    // against a cluster that simply stopped working.
    let f_next2 = fp_until(&opts, settle_next, 300)
        .await
        .expect("epoch 1 must still serve");
    assert_eq!(
        f_next2, f_next,
        "epoch 1's fingerprint drifted across the restart"
    );
    // …and RelayOnly means what it says: the shareless node itself still drives the compute,
    // gathering from the members that hold shares. Without an installed view it answers
    // "no committee serving epoch 1" instead.
    let f_relayed = fp_until_on(&opts, SHARELESS, settle_next, 300)
        .await
        .expect("the shareless node must relay epoch 1 through the committee");
    assert_eq!(
        f_relayed, f_next,
        "a relayed compute must match the served one"
    );
    cluster.assert_all_running("after the shareless restart");

    let _ = std::fs::remove_dir_all(s.cfg.parent().unwrap());
}

/// The restart incident itself: a node restarted after a rollover, its epoch-1 share INTACT
/// on disk. The boot decision used to walk only the boot set (`[0]`), so the share was never
/// read back and epoch 1 got no view — the restarted node answered every epoch-1 compute
/// with "no committee serving epoch 1" until the epoch expired. It must rejoin epoch 1 from
/// disk and come back `Live`, serving it through its own front door.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "heavy multi-process e2e: spawns N node-full processes and rides a real epoch \
            boundary; run with --ignored"]
async fn a_restart_after_rollover_rejoins_the_rolled_epoch_from_disk() {
    let s = Scratch::new("rejoin");
    let genesis = common::now_secs();
    let opts = ClusterOpts {
        genesis_secs: genesis,
        seed: 62,
        base_port: 29_700,
        grpc_base: 53_700,
        client_name: "fp-ro-rejoin",
        ..BASE
    };
    let mut cluster = common::spawn_cluster_in(&s.cfg, &opts, Some(&s.storage));

    let settle_next = genesis + RO_EPOCH_LEN; // epoch 1 — the rollover target
    fp_until(&opts, genesis, 2400)
        .await
        .expect("cluster never booted (gen-0 DKG)");
    let f_next = fp_until(&opts, settle_next, 1200)
        .await
        .expect("epoch 1 never rolled in");
    assert!(
        !s.share_files(SHARELESS, 1).is_empty(),
        "node {SHARELESS} must hold an epoch-1 share after the roll"
    );

    // Restart with every share left in place.
    let log_mark = common::read_log(&s.cfg, &format!("node{SHARELESS}")).len();
    cluster.kill_one(SHARELESS);
    let child = common::respawn_full_node(&s.cfg, &opts, SHARELESS, Some(&s.storage));
    cluster.replace(SHARELESS, child);

    // THE GATE: epoch 1 is served by the restarted node, through its own front door.
    let f_after = fp_until_on(&opts, SHARELESS, settle_next, 600)
        .await
        .expect(
            "the restarted node must serve epoch 1 from its on-disk share — \
             \"no committee serving epoch 1\" is the incident this gate exists for",
        );
    assert_eq!(
        f_after, f_next,
        "epoch 1's fingerprint drifted across the restart"
    );
    assert!(
        log_contains_within(&s.cfg, SHARELESS, log_mark, "1: Live", 600).await,
        "node {SHARELESS} must hold epoch 1 Live after rejoining it from disk"
    );
    assert!(
        !log_since(&s.cfg, SHARELESS, log_mark).contains("1: RelayOnly"),
        "node {SHARELESS} held its epoch-1 share on disk, yet came back RelayOnly for it"
    );
    cluster.assert_all_running("after the rejoin restart");

    let _ = std::fs::remove_dir_all(s.cfg.parent().unwrap());
}
