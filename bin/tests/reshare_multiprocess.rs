//! Multi-process e2e for the **proactive reshare over the real network** — the scenario the
//! retired note at the end of `bin/tests/restart.rs` documented as impossible: a 4-node
//! `node-full` cluster with an aggressive `reshare_interval_blocks` used to fail its first
//! reshare round inside the ceremony (`player finalize: DkgFailed`, typically a dropped priv
//! frame — the p2p layer drops silently at a full inbound mailbox), and then EVERY retry failed
//! with `could not fetch N agreed dealer log(s)`: `AgreeQualifiedLogs` had pinned the round's
//! qualified set forever (S6), but the signed dealer logs behind those digests lived only in
//! the failed attempt's round memory and its serve-grace window — after the attempt returned
//! they existed nowhere, so the pinned round was poisoned for good.
//!
//! Two ceremony changes killed the defect, and this gate exercises both over real OS
//! processes and real p2p:
//!
//! * **first attempts got robust** — a dealer re-sends its `(pub, priv)` deal to each
//!   not-yet-acked player inside the ack window (dup-safe, byte-identical frames), so a
//!   single silently-dropped unicast no longer degrades a player to a reveal;
//! * **retries got completable** — the ceremony persists every proposable/pinned/fetched
//!   dealer log through its required `ShareStore` BEFORE the agreement can pin it, seeds a
//!   retry's gathered set from the durable transcripts, and serves peers' fetches from the
//!   store (memory first, then disk) — a pinned round no longer dies with round memory.
//!
//! Whichever way a given run goes (first attempt clean on a fast box, or failures healed by
//! retries on a loaded one), the assertion is the same: the reshare COMPLETES — every node
//! installs generation 1 (and then 2: the old defect poisoned the round for EVERY retry, so
//! continued generation progress is the sharpest liveness claim), `PK_e`/`F` are unchanged,
//! the dedup plane carries a pre-reshare claim across the reshare, and the durable artifacts
//! (share files AND round transcripts) are on every node's disk.
//!
//! What is deliberately NOT here:
//!
//! * the deterministic write→read→decide→serve rejoin chain stays in
//!   `bin/tests/rejoin_after_reshare.rs`;
//! * the pinned-retry mechanics in isolation (retry with the same store, retry with a wiped
//!   store fetching from a peer's store) are pinned deterministically by fp-p2p's
//!   `dkg_pinned_round_retry_completes_from_durable_transcripts`;
//! * a kill-mid-round restart (die between the agreement pin and finalize, respawn, complete)
//!   is NOT reachable end-to-end by design: the pinned logs record this node's ACKS, and an
//!   acked player's dealing (the priv share evaluation) is deliberately never persisted — a
//!   respawned process cannot recover it from broadcast material, and the ceremony refuses
//!   loudly (`MissingPlayerDealing`) rather than emit a share that contradicts the pinned
//!   commitments. The completable shapes (a player whose ACKS never arrived, recovered from
//!   the logs' reveals) are exactly what the fp-p2p sim covers.
//!
//! Heavy (spawns 4 binaries + p2p warmup + live boot DKGs + reshare waves), so `#[ignore]`d —
//! run with `cargo test -p fp-bin --test reshare_multiprocess --release -- --ignored
//! --test-threads=1` (the cluster assumes the box to itself; budgets are sized for a
//! serialized, contended CI runner and every wait exits on first success).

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
/// The epoch whose reshare chain this gate follows — `node.epoch`, the last of the four
/// in-window boot epochs, so by the time ITS generation-1 install line appears the whole
/// wave (chains are driven ascending: 2904 first) has completed.
const EPOCH: u32 = 0;
/// The reshare cadence, in blocks (~1 s each): the EXACT shape the retired restart.rs note
/// reproduced the defect with. Origin height 0, so generation `g` of every in-window epoch
/// is due at height `40 g`, advanced one generation at a time per epoch.
const RESHARE_BLOCKS: u64 = 40;

const OPTS: ClusterOpts = ClusterOpts {
    n: N,
    light_nodes: 0,
    seed: 43,
    genesis_secs: 0, // the gate sets the spawn instant (`common::now_secs`) per cluster
    base_port: 29_300,
    grpc_base: 53_300,
    combine_timeout_ms: 5000,
    log_level: "warn",
    reshare_interval_blocks: Some(RESHARE_BLOCKS),
    active_generations: Some(3),
    epoch_len_secs: None,
    // Kill switch: keep rollover inert so no rollover DKG interleaves into the reshare
    // waves under test. Rollover has its own gate.
    rollover_lead_days: Some(0),
    log_to_files: true,
    // The narrow filter restart.rs documents (a blanket `info` drowns the box in
    // commonware_runtime span timings), plus `fp_p2p=info`: the ceremony now owns the
    // persist and the resume seed, so its lines are the observability of both.
    rust_log: Some("warn,node_full=info,fp_bin=info,fp_consensus=info,fp_p2p=info"),
    client_name: "fp-reshare",
    // Authentication off (`enclaves { authenticate = false }`) — this gate is not about who
    // may claim or seal. The L2-authenticated path is exercised by `multiprocess.rs`.
    l2_rpc_port: None,
    metrics_base: None,
};

/// The driver's per-completed-reshare line (one per `(epoch, generation)` per node) — logged
/// only after the ceremony returned (share + transcripts durable), the `Finalize{g}` was
/// submitted through consensus, the share ring installed, and the pinned view rolled.
const INSTALL_LINE: &str = "reshare generation installed";
/// The driver's retry warning — the first-attempt failure the retry path must heal.
const RETRY_LINE: &str = "reshare round failed; retrying";
/// The ceremony's resume line: a retry seeded pinned dealer logs from the durable store.
const SEED_LINE: &str = "dkg resume: seeded pinned dealer log(s) from the durable store";

/// A per-test pair of directories: `cfg` holds the configs + logs, `storage` is
/// `FP_STORAGE_DIR` (each node derives its own `node{i}` subdirectory).
struct Scratch {
    cfg: PathBuf,
    storage: PathBuf,
}

impl Scratch {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("fp-reshare-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let cfg = root.join("cfg");
        let storage = root.join("storage");
        std::fs::create_dir_all(&cfg).unwrap();
        std::fs::create_dir_all(&storage).unwrap();
        Self { cfg, storage }
    }

    fn node_dir(&self, i: usize) -> PathBuf {
        self.storage.join(format!("node{i}"))
    }
}

// ----- gRPC helpers (the same shapes restart.rs / multiprocess.rs use) -----

fn fp_data(units: u64, settle: u64) -> pb::TransactionFingerprintData {
    common::tx_data(units, 340_000_000_000_000_000, settle)
}

fn fp_data_v2(units: u64, settle: u64) -> pbv2::TransactionFingerprintData {
    common::tx_data_v2(units, 340_000_000_000_000_000, settle)
}

async fn try_fp(client: &FingerprintServiceClient, units: u64, settle: u64) -> Option<Vec<u8>> {
    let req = pb::ComputeSingleFingerprintRequest {
        transaction_data: Some(fp_data(units, settle)),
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

/// Poll node `i` until it answers. The settlement is the cluster's genesis, so the
/// fingerprint is deterministic across the reshare waves.
async fn fp_until(opts: &ClusterOpts, i: usize, units: u64, secs: u64, label: &str) -> Vec<u8> {
    let client = opts.client(i);
    for _ in 0..(secs * 5) {
        if let Some(f) = try_fp(&client, units, opts.genesis_secs).await {
            return f;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("{label}: node {i} never answered a compute within {secs}s");
}

async fn try_claim(
    client: &FingerprintServiceClientV2,
    units: u64,
    settle: u64,
    ctx: [u8; 32],
) -> Option<(Vec<u8>, pbv2::DedupStatus, Vec<u8>)> {
    let req = pbv2::ComputeBatchFingerprintRequest {
        transaction_batch: vec![pbv2::compute_batch_fingerprint_request::Item {
            item_id: FastStr::new("x"),
            transaction_data: Some(fp_data_v2(units, settle)),
        }],
        loader_context: Bytes::copy_from_slice(&ctx),
        page_sig: Bytes::new(),
        attester: Bytes::new(),
        enclave_pk: Bytes::new(),
        _unknown_fields: Default::default(),
    };
    let resp = tokio::time::timeout(
        Duration::from_secs(25),
        client.compute_batch_fingerprint(req),
    )
    .await
    .ok()?
    .ok()?;
    let item = resp.into_inner().results.into_iter().next()?;
    Some((
        item.fingerprint?.fingerprint.to_vec(),
        item.dedup_status,
        item.winning_context.to_vec(),
    ))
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
        if let Some(r) = try_claim(&client, units, opts.genesis_secs, ctx).await {
            return r;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    panic!("{label}: dedup claim never finalized on node {i}");
}

// ----- log helpers -----

/// `true` iff `line` carries `key=value` for this exact `value` (a substring check on
/// `generation=1` would also match `generation=12`, so the digit run is parsed and compared).
fn has_field(line: &str, key: &str, value: u64) -> bool {
    let needle = format!("{key}=");
    let mut rest = line;
    while let Some(at) = rest.find(&needle) {
        let digits: String = rest[at + needle.len()..]
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if digits.parse::<u64>() == Ok(value) {
            return true;
        }
        rest = &rest[at + needle.len()..];
    }
    false
}

/// Wait until node `i`'s log holds a line containing `needle` with `epoch={epoch}` and
/// `generation={generation}`, panicking with the log tail on timeout.
async fn log_until_generation(
    dir: &Path,
    i: usize,
    needle: &str,
    epoch: u32,
    generation: u32,
    secs: u64,
) {
    for _ in 0..(secs * 5) {
        let log = common::read_log(dir, &format!("node{i}"));
        if log.lines().any(|l| {
            l.contains(needle)
                && has_field(l, "epoch", epoch as u64)
                && has_field(l, "generation", generation as u64)
        }) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let log = common::read_log(dir, &format!("node{i}"));
    let tail: String = log.lines().rev().take(30).collect::<Vec<_>>().join("\n");
    panic!(
        "node {i} never logged {needle:?} for (epoch {epoch}, generation {generation}) within \
         {secs}s; last lines:\n{tail}"
    );
}

fn count(log: &str, needle: &str) -> usize {
    log.matches(needle).count()
}

/// **A proactive reshare completes over the real multi-process network** — the acceptance
/// gate for the pinned-agreement durability work (see the module doc for the defect it
/// retires and the two mechanisms under test).
///
/// The chain of claims, in order:
///
/// 1. the committee boots and serves `F` (and a fingerprint is CLAIMED under `ctx_a` before
///    any reshare boundary passes — the dedup anchor the reshared committee must still honor);
/// 2. every node installs generation 1 of `EPOCH` — first attempt or healed retry alike —
///    and then generation 2, which the old defect made impossible (a poisoned pinned round
///    blocked its chain forever);
/// 3. the durable artifacts are on every node's disk: the generation-1 share file
///    (owner-only) and the round's dealer-log transcripts (at least a quorum's worth — the
///    finalize needed `t = 3` pinned logs and the ceremony persists every pinned log it
///    finalizes over);
/// 4. every node still serves the SAME `F` (a reshare refreshes shares, never `k_e`), and the
///    pre-reshare claim is still a duplicate cross-node, resolved to the original cursor.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "heavy multi-process e2e: spawns N node-full processes; run with --ignored"]
async fn a_proactive_reshare_completes_over_the_real_network() {
    let s = Scratch::new("complete");
    // Consensus days are leader-stamped real-clock timestamps, so genesis is the spawn
    // instant — the cluster boots at day 0.
    let opts = ClusterOpts {
        genesis_secs: common::now_secs(),
        ..OPTS
    };
    let mut cluster = common::spawn_cluster_in(&s.cfg, &opts, Some(&s.storage));

    // 1. Boot: 4 processes find each other and complete the four in-window gen-0 ceremonies.
    let f_before = fp_until(&opts, 0, 12, 300, "first boot").await;
    assert_eq!(f_before.len(), 32, "F is a 32-byte field element");
    cluster.assert_all_running("first boot");

    // Claim F under ctx_a BEFORE the reshare — the dedup-continuity anchor for step 4.
    let ctx_a = [0xA7_u8; 32];
    let ctx_b = [0xB8_u8; 32];
    let (f_claimed, status_a, _) = claim_until(&opts, 0, 12, ctx_a, "pre-reshare claim").await;
    assert_eq!(f_claimed, f_before, "the claimed F is the computed F");
    assert!(
        matches!(
            status_a,
            pbv2::DedupStatus::DEDUP_STATUS_FIRST | pbv2::DedupStatus::DEDUP_STATUS_IDEMPOTENT
        ),
        "ctx_a must hold F, got {status_a:?}"
    );

    // 2. THE assertion the retired restart.rs note said could never hold: generation 1 of
    //    EPOCH installs on EVERY node over the real network. Budget: the boot (4 serialized
    //    gen-0 rounds) plus wave 1 (4 serialized reshare rounds, 2904 first) plus any healed
    //    retries, on a contended CI runner.
    for i in 0..N {
        log_until_generation(&s.cfg, i, INSTALL_LINE, EPOCH, 1, 420).await;
    }
    cluster.assert_all_running("after the generation-1 wave");

    // 3. The durable artifacts, straight off DISK, per node.
    let round_g1 = fp_types::key_round(EPOCH, 1);
    for i in 0..N {
        let dir = s.node_dir(i);
        // The generation-1 share record exists and is owner-only (persisted by the ceremony
        // BEFORE the install line we just waited on could be logged).
        let share = dir.join(format!("share-e{EPOCH}-g1.bin"));
        assert!(
            share.exists(),
            "node {i} holds no persisted generation-1 share: {share:?}"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&share).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode, 0o600,
                "node {i}'s share file must be owner-only, got {mode:04o}"
            );
        }
        // The round's dealer-log transcripts: finalize needed the full pinned set (>= t = 3
        // of 4 qualified logs for a reshare), and the ceremony persisted every pinned log it
        // held before finalizing — so a completed round leaves at least a quorum's worth of
        // transcripts, permission-gated readable through the same loader the ceremony uses.
        let transcripts = fp_bin::sharefile::load_transcripts(&dir, round_g1);
        assert!(
            transcripts.len() >= 3,
            "node {i} holds only {} durable transcript(s) for the completed round \
             (epoch {EPOCH}, generation 1) — a pinned round must be completable from disk",
            transcripts.len()
        );
    }

    // 2b. Generation 2 installs too: the old defect poisoned a failed round for EVERY retry,
    //     so the chain advancing PAST generation 1 is the sharpest "not poisoned" claim.
    for i in 0..N {
        log_until_generation(&s.cfg, i, INSTALL_LINE, EPOCH, 2, 300).await;
    }
    cluster.assert_all_running("after the generation-2 wave");

    // 4. Every node serves the SAME F post-reshare (k_e refreshed shares, unchanged secret)…
    for i in 0..N {
        let f_after = fp_until(&opts, i, 12, 120, "post-reshare").await;
        assert_eq!(
            f_after, f_before,
            "node {i} computes a DIFFERENT F after the reshare"
        );
    }
    // …and a different transaction still differs (a real OPRF, not a cached answer).
    let f_other = fp_until(&opts, 0, 99, 60, "post-reshare, other tx").await;
    assert_ne!(f_other, f_before, "different tx ⇒ different F");

    // The dedup plane crossed the reshare intact: the pre-reshare claim is a duplicate on a
    // DIFFERENT node, resolved to the original cursor.
    let (f_dup, status_b, winner) = claim_until(&opts, 1, 12, ctx_b, "post-reshare dedup").await;
    assert_eq!(f_dup, f_before, "same tx ⇒ same F");
    assert_eq!(
        status_b,
        pbv2::DedupStatus::DEDUP_STATUS_DUPLICATE,
        "a fingerprint claimed BEFORE the reshare must still be a duplicate after it"
    );
    assert_eq!(
        winner.as_slice(),
        &ctx_a[..],
        "the winning cursor is the pre-reshare claim"
    );

    // Observability, not assertion: whether this run needed the healing path. A fast box may
    // complete every first attempt (the deal re-sends exist to make that likely); a loaded
    // one fails some and MUST heal them — the generation waits above already proved it did.
    for i in 0..N {
        let log = common::read_log(&s.cfg, &format!("node{i}"));
        eprintln!(
            "node {i}: {} reshare retry warning(s), {} durable-store seed line(s)",
            count(&log, RETRY_LINE),
            count(&log, SEED_LINE),
        );
    }

    drop(cluster);
    let _ = std::fs::remove_dir_all(s.cfg.parent().unwrap());
}
