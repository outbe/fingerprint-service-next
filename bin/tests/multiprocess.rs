//! Multi-process e2e: spawn N **separate** `node-full` OS processes (one committee
//! node each), let them run distributed DKG + the always-on dedup plane over the real
//! network, and drive them with a volo gRPC client. Because each process runs exactly
//! one dedup engine + one Evaluate plane, the OPRF is not starved (unlike the retired
//! all-in-one single-process server), so the full compute+dedup path runs end-to-end.
//!
//! The dedup assertion is **cross-process**: a fingerprint is claimed on node 0's process
//! and the duplicate is detected on node 1's process — proving the dedup store replicates
//! across real nodes via the finalized p2p log.
//!
//! Heavy (spawns N binaries + p2p mesh formation + live DKG + dedup finalization), so `#[ignore]`d —
//! run with `cargo test -p fp-bin -- --ignored`.
//!
//! All N processes complete the distributed DKG and the cross-process dedup assertion holds. This
//! became reliable once the **management plane got a real block-body relay**: previously the mgmt
//! plane disseminated only certificates (bodies lived only in the proposer's in-process `Shared`),
//! so a node that didn't propose the DKG-agreement block never applied it and the DKG `Ceremony` hung
//! (deterministically 2/4 over real inter-process networking; the retired all-in-one server masked
//! it by sharing one `Shared` Arc). The fix (`fp-consensus`): content-address `CmdBlock` over its
//! commands + `FpApp::broadcast` actually disseminates the block+commands over a body channel, with
//! a receiver task ingesting peer bodies — the same real-relay the dedup plane already used.

mod common;

use std::time::Duration;

use pilota::{Bytes, FastStr};

use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v1 as pb;
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v1::FingerprintServiceClient;
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v2 as pbv2;
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v2::FingerprintServiceClient as FingerprintServiceClientV2;

use common::ClusterOpts;
use fp_state::dedup::{BucketAccumulator, LoaderContext, SumAccumulator};
use fp_types::Suite;

const N: usize = 4;
const EPOCH: u32 = 2907;
const SECS: u64 = 1_758_628_800; // a settlement instant in epoch 2907
const SEED: u64 = 7;
const BASE_PORT: u16 = 29_000; // ONE identity per host: node i → +i (light slot i would be +N+i)
const GRPC_BASE: u16 = 53_000; // node i's gRPC → +i

const OPTS: ClusterOpts = ClusterOpts {
    n: N,
    light_nodes: 0,
    seed: SEED,
    epoch: EPOCH,
    genesis_secs: SECS,
    base_port: BASE_PORT,
    grpc_base: GRPC_BASE,
    combine_timeout_ms: 5000,
    log_level: "warn",
    reshare_interval_blocks: Some(32),
    active_generations: Some(3),
    block_interval_secs: None,
    // Kill switch: genesis day 20354 == opens_day(2908) − 2, so the DEFAULT 2-day lead
    // would roll mid-test; 0 keeps this gate exactly pre-rollover. The roll itself is
    // exercised by `multiprocess_epoch_rollover` below.
    rollover_lead_days: Some(0),
    // Enforce the fold binding from the first block: this gate is the one that seals, so it is
    // where check 4 is exercised against real consensus rather than a mock.
    fold_binding_from_height: Some(0),
    log_to_files: false,
    rust_log: None,
    client_name: "fp-mp",
};

fn fp_data(units: u64) -> pb::TransactionFingerprintData {
    common::tx_data(units, 340_000_000_000_000_000, SECS)
}

fn fp_data_v2(units: u64) -> pbv2::TransactionFingerprintData {
    common::tx_data_v2(units, 340_000_000_000_000_000, SECS)
}

/// Compute-only fingerprint; `None` if the node isn't answering yet.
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

/// Compute + claim a one-item batch under `ctx` (v2 dedup path): `(F, dedup_status,
/// winning_context)`.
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
    client: &FingerprintServiceClientV2,
    units: u64,
    ctx: [u8; 32],
    label: &str,
) -> (Vec<u8>, pbv2::DedupStatus, Vec<u8>) {
    for _ in 0..30 {
        if let Some(r) = try_claim(client, units, ctx).await {
            return r;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("{label}: dedup claim never finalized");
}

/// Seal a batch (v2), retrying until it finalizes; returns whether it sealed.
fn seal_req(ctx: [u8; 32], count: u64, f_fold: [u8; 32]) -> pbv2::SealBatchRequest {
    pbv2::SealBatchRequest {
        loader_context: Bytes::copy_from_slice(&ctx),
        count,
        f_fold: Bytes::copy_from_slice(&f_fold),
        attestation: Bytes::new(),
        bdp_sig: Bytes::new(),
        _unknown_fields: Default::default(),
    }
}

/// One `SealBatch` attempt: `Some(sealed)` if the call completed, `None` if it never answered.
/// A deterministic refusal (a failed binding) comes back as `Err` from the RPC, so it reads as
/// `Some(false)` — distinguishable from a call that simply did not land, which matters because a
/// timeout must not be mistaken for a correct refusal.
async fn seal_once(
    client: &FingerprintServiceClientV2,
    ctx: [u8; 32],
    count: u64,
    f_fold: [u8; 32],
) -> Option<bool> {
    match tokio::time::timeout(
        Duration::from_secs(25),
        client.seal_batch(seal_req(ctx, count, f_fold)),
    )
    .await
    {
        Ok(Ok(r)) => Some(r.into_inner().sealed),
        Ok(Err(_)) => Some(false),
        Err(_) => None,
    }
}

async fn seal_until(
    client: &FingerprintServiceClientV2,
    ctx: [u8; 32],
    count: u64,
    f_fold: [u8; 32],
    label: &str,
) -> bool {
    for _ in 0..30 {
        if let Ok(Ok(r)) = tokio::time::timeout(
            Duration::from_secs(25),
            client.seal_batch(seal_req(ctx, count, f_fold)),
        )
        .await
        {
            return r.into_inner().sealed;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("{label}: seal never finalized");
}

/// One GetSealedBatch read (v2).
async fn get_sealed_once(
    client: &FingerprintServiceClientV2,
    ctx: [u8; 32],
) -> Option<pbv2::GetSealedBatchResponse> {
    let req = pbv2::GetSealedBatchRequest {
        loader_context: Bytes::copy_from_slice(&ctx),
        _unknown_fields: Default::default(),
    };
    let resp = tokio::time::timeout(Duration::from_secs(25), client.get_sealed_batch(req)).await.ok()?.ok()?;
    Some(resp.into_inner())
}

/// GetSealedBatch, retrying until the cursor reads back as sealed.
async fn get_sealed_until(
    client: &FingerprintServiceClientV2,
    ctx: [u8; 32],
    label: &str,
) -> pbv2::GetSealedBatchResponse {
    for _ in 0..30 {
        if let Some(r) = get_sealed_once(client, ctx).await {
            if r.sealed {
                return r;
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("{label}: sealed batch never became readable");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "heavy multi-process e2e: spawns N node-full processes; run with --ignored"]
async fn multiprocess_dkg_and_cross_node_dedup() {
    let dir = std::env::temp_dir().join(format!("fp-mp-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let _cluster = common::spawn_cluster(&dir, &OPTS);

    let c0 = OPTS.client(0);

    // Boot: N separate processes must find each other + complete the distributed DKG.
    // Budget: the driver-owned boot is 4 serialized gen-0 rounds (~12 s each: pre-install
    // settle + phases + serve-linger), and this cluster's aggressive 32-block reshare
    // cadence interleaves ~2 reshare rounds into the boot (§6.1 boot/recurring alternation)
    // — ~80 s alone, more when `multiprocess_epoch_rollover`'s cluster shares the box.
    // Budget: 2400 tries ≈ 8 min ceiling, exiting on first success (~80 s on a healthy
    // box). 900 was measured exhausted on the 2-core CI runner once the boot gained
    // per-round transcript+share fsyncs and the interleaved reshare rounds (the same
    // margin the rollover gate already needed — 05cea41 lineage).
    let mut fp_a = None;
    for _ in 0..2400 {
        if let Some(v) = try_fp(&c0, 12).await {
            fp_a = Some(v);
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let fp_a = fp_a.expect("cluster never booted (multi-process DKG did not complete)");
    assert_eq!(fp_a.len(), 32, "F is a 32-byte field element");

    // The committee is a correct OPRF: same tx → same F, different tx → different F.
    assert_eq!(fp_a, try_fp(&c0, 12).await.expect("second"), "same tx ⇒ same F");
    assert_ne!(fp_a, try_fp(&c0, 99).await.expect("third"), "different tx ⇒ different F");

    // The cold boot keys the WHOLE in-window epoch set, not just genesis' own week: a
    // settlement dated 20 days back (epoch 2904) must fingerprint too. This is the production
    // defect multi-epoch boot exists to fix — previously a FAILED_PRECONDITION "no key for
    // epoch 2904". It is asserted on THIS cluster because the rollover kill switch
    // (`rollover_lead_days = 0`) and uncompressed day math mean no epoch expires mid-test, so
    // the assertion cannot race a window boundary — which is what made it flaky inside
    // `multiprocess_epoch_rollover`, whose compressed clock retires 2904 seconds after boot.
    let settle_old = SECS - 20 * 86_400;
    assert_eq!(settle_old / 604_800, 2904, "20 days before genesis lands in epoch 2904");
    let fp_old = fp_until(&c0, settle_old, 100).await.expect("a 20-day-old settlement must serve at boot");
    assert_ne!(fp_a, fp_old, "distinct epochs carry distinct keys");

    // Cross-process dedup: claim F under ctx_a on NODE 0, then claim the same F under a
    // different cursor on NODE 1 (a different OS process) → duplicate, resolved by the
    // finalized consensus order over the replicated log.
    let ctx_a = [0xAA_u8; 32];
    let ctx_b = [0xBB_u8; 32];
    let c0v2 = OPTS.client_v2(0);
    let (f_a, status_a, _) = claim_until(&c0v2, 12, ctx_a, "first@node0").await;
    assert!(
        matches!(status_a, pbv2::DedupStatus::DEDUP_STATUS_FIRST | pbv2::DedupStatus::DEDUP_STATUS_IDEMPOTENT),
        "ctx_a must hold F, got {status_a:?}"
    );

    let c1v2 = OPTS.client_v2(1);
    let (f_b, status_b, winner) = claim_until(&c1v2, 12, ctx_b, "duplicate@node1").await;
    assert_eq!(f_a, f_b, "same tx yields the same F on every node");
    assert_eq!(
        status_b,
        pbv2::DedupStatus::DEDUP_STATUS_DUPLICATE,
        "same F under a different cursor, seen on a DIFFERENT node, must be a duplicate"
    );
    assert_eq!(winner.as_slice(), &ctx_a[..], "the winning cursor is node 0's first claim");

    // Seal ctx_a on node 0, then RECOVER the sealed record via GetSealedBatch on a
    // DIFFERENT node (the read serves finalized state, so a lost SealBatch response is
    // recoverable from any replica). An unsealed cursor reads back sealed=false.
    // ctx_a won exactly one record — `f_a`. The fold the FS will accept is therefore the fold of
    // that single `(F, ctx)` leaf, computed here INDEPENDENTLY of the server: if the two agree,
    // the cross-repo contract on `SealBatchRequest.f_fold` is reproducible by a caller holding
    // only its own won records, which is the whole point of the field.
    let mut expected = SumAccumulator::<Suite>::empty();
    let f_a32: [u8; 32] = f_a.clone().try_into().expect("F is 32 bytes");
    expected.add(&f_a32, &LoaderContext::new(ctx_a));
    let f_fold = expected.root_bytes();

    // A fold over a record ctx_a never won must be REFUSED — and must ANSWER: `Some(false)`, not
    // `!unwrap_or(false)`, so a node that never replied fails the test instead of satisfying it.
    let mut wrong_acc = SumAccumulator::<Suite>::empty();
    wrong_acc.add(&f_a32, &LoaderContext::new(ctx_a));
    wrong_acc.add(&[0xEE; 32], &LoaderContext::new(ctx_a));
    assert_eq!(
        seal_once(&c0v2, ctx_a, 1, wrong_acc.root_bytes()).await,
        Some(false),
        "a declared fold covering a record the cursor never won must be refused"
    );

    // The honest fold binds.
    seal_until(&c0v2, ctx_a, 1, f_fold, "seal@node0").await;

    let got = get_sealed_until(&c1v2, ctx_a, "get-sealed@node1").await;
    assert!(got.sealed, "sealed ctx must be recoverable on another node");
    assert_eq!(got.count, 1, "recovered count matches");
    // The recovered record carries the fold the FS itself computed — and it equals the one this
    // caller derived independently from its own won records. Everything the record holds is a
    // fact the FS established; the unverifiable pre-plan aggregates are gone from the wire entirely.
    assert_eq!(got.f_fold.as_ref(), &f_fold[..], "recovered fold matches the independently computed one");

    let unsealed = get_sealed_once(&c1v2, [0xEE_u8; 32]).await.expect("read");
    assert!(!unsealed.sealed, "an unsealed cursor reads back sealed=false");

    let _ = std::fs::remove_dir_all(&dir);
}

// ----- the epoch-rollover gate (real processes, compressed consensus time) -----

/// The rollover gate's own port range (distinct from the dedup gate's, so a stray survivor
/// from one run can't collide with the other).
const RO_BASE_PORT: u16 = 31_000;
const RO_GRPC_BASE: u16 = 55_000;

/// Compressed consensus time: 18 min of "day math" per block → 80 blocks per day. Genesis
/// sits mid-day 20354, so the epoch boundary (day 20356 = `opens_day(2908)` =
/// `expires_day(2904) + 1`) arrives at height 120 — ~2 min of real block production, while
/// the boot (4 serialized gen-0 driver rounds, starting at the first finalized heights —
/// measured ~40 s under the old warmup shape, faster now) still fits WELL inside epoch
/// 2904's remaining 1.5 in-window days (blocks 0..120). Block PRODUCTION stays at its real
/// ~1 s cadence; only the height→day mapping is compressed.
const RO_BLOCK_INTERVAL: u64 = 1_080;

const RO_OPTS: ClusterOpts = ClusterOpts {
    n: N,
    light_nodes: 0,
    seed: 8, // a different committee than the dedup gate (its own storage partitions)
    epoch: EPOCH,
    genesis_secs: SECS, // day 20354 == opens_day(2908) − 2 → the roll is due from boot
    base_port: RO_BASE_PORT,
    grpc_base: RO_GRPC_BASE,
    combine_timeout_ms: 5000,
    log_level: "warn",
    reshare_interval_blocks: None, // reshare off — this gate isolates rollover + expiry
    active_generations: None,
    block_interval_secs: Some(RO_BLOCK_INTERVAL),
    rollover_lead_days: None, // the binary's default lead (2 days) — due immediately
    fold_binding_from_height: None,
    log_to_files: false,
    rust_log: None,
    client_name: "fp-ro",
};

/// Fingerprint a settlement instant via v1 compute, retrying until it succeeds (`Some`) or
/// the budget runs out (`None`) — the claim's epoch is derived from `settlement` server-side.
async fn fp_until(client: &FingerprintServiceClient, settlement: u64, tries: usize) -> Option<Vec<u8>> {
    for _ in 0..tries {
        let req = pb::ComputeSingleFingerprintRequest {
            transaction_data: Some(common::tx_data(12, 340_000_000_000_000_000, settlement)),
            _unknown_fields: Default::default(),
        };
        if let Ok(Ok(resp)) =
            tokio::time::timeout(Duration::from_secs(15), client.compute_single_fingerprint(req)).await
        {
            if let Some(f) = resp.into_inner().fingerprint {
                return Some(f.fingerprint.to_vec());
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    None
}

/// Epoch rollover + expiry over REAL `node-full` processes (compressed consensus time):
/// the D5 boot serves the whole in-window set {2904..=2907} — including a settlement 20
/// days before genesis — then epoch 2908 rolls in automatically at its boundary while 2907
/// keeps serving byte-stably, and 2904 (whose window ends at the same boundary) stops
/// being served. ~60–120 s wall (boot DKGs + a few real blocks), so `#[ignore]`d.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "heavy multi-process e2e: spawns N node-full processes; run with --ignored"]
async fn multiprocess_epoch_rollover() {
    let dir = std::env::temp_dir().join(format!("fp-ro-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let _cluster = common::spawn_cluster(&dir, &RO_OPTS);

    let c0 = RO_OPTS.client(0);
    const DAY: u64 = 86_400;
    let settle_cur = SECS; // epoch 2907
    let settle_old = SECS - 20 * DAY; // 20-day-old settlement → epoch 2904 (expires at the boundary)
    let settle_mid = SECS - 14 * DAY; // 14-day-old settlement → epoch 2905 (survives the boundary)
    let settle_next = SECS + 7 * DAY; // next week → epoch 2908 (the rollover target)
    assert_eq!(settle_old / 604_800, 2904);
    assert_eq!(settle_mid / 604_800, 2905);
    assert_eq!(settle_next / 604_800, 2908);

    // Boot (D5): the current epoch serves. That the boot also keys the older in-window epochs
    // is asserted by `multiprocess_dkg_and_cross_node_dedup`, on a cluster with no imminent
    // boundary — here 2904 retires only ~16s after the ~60s boot completes, so an assertion
    // that it is still alive races the compressed clock on slower hardware.
    // Budget: 4 gen-0 rounds + the immediately-due 2908 rollover round, height-anchored
    // (one boot attempt per ping-pass since the driver unification) — ~65 s alone on a
    // healthy box; a contended CI runner has been measured past the old 3-minute budget,
    // so give it the margin CI can actually hold (the wait exits on first success).
    let f_cur = fp_until(&c0, settle_cur, 2400).await.expect("cluster never booted (multi-epoch DKGs)");

    // Rollover: epoch 2908 goes Live at its boundary (day 20356 = height 8 compressed) with
    // NO restart and NO config bump — the whole point.
    let f_next = fp_until(&c0, settle_next, 400).await.expect("epoch 2908 never rolled in");
    assert_ne!(f_next, f_cur, "the rolled-in epoch has a fresh key");

    // Across the roll, the current epoch keeps serving byte-stably…
    let f_cur2 = fp_until(&c0, settle_cur, 100).await.expect("epoch 2907 must keep serving");
    assert_eq!(f_cur2, f_cur, "epoch 2907's fingerprint drifted across the roll");

    // …and 2904 — whose window ended at the SAME boundary (expires_day 20355) — expires:
    // shares erased (S4), gateway retired → the compute is rejected. Poll until the
    // lifecycle bridge has swept it; require THREE consecutive rejections so a transient
    // combine hiccup can't fake an expiry.
    let mut consecutive_rejects = 0;
    for _ in 0..200 {
        if fp_until(&c0, settle_old, 1).await.is_none() {
            consecutive_rejects += 1;
            if consecutive_rejects == 3 {
                break;
            }
        } else {
            consecutive_rejects = 0;
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
    assert_eq!(consecutive_rejects, 3, "epoch 2904 must stop serving after its window closes");

    // The rejection above must be 2904's EXPIRY, not the committee having stopped serving old
    // epochs altogether: 2905 is also older than genesis' week but its window runs to day
    // 20362, well past this boundary, so it must still serve at this very moment. Without this
    // control the expiry assertion passes just as happily against a wholly broken gateway.
    let f_mid = fp_until(&c0, settle_mid, 100).await.expect("epoch 2905 is still in-window and must serve");
    assert_ne!(f_mid, f_cur, "distinct epochs carry distinct keys");

    let _ = std::fs::remove_dir_all(&dir);
}
