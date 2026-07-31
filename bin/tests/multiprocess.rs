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
//! Heavy (spawns N binaries + p2p warmup + live DKG + dedup finalization, ~130s), so `#[ignore]`d —
//! run with `cargo test -p fp-bin -- --ignored`.
//!
//! All N processes complete the distributed DKG and the cross-process dedup assertion holds. This
//! became reliable once the **management plane got a real block-body relay**: previously the mgmt
//! plane disseminated only certificates (bodies lived only in the proposer's in-process `Shared`),
//! so a node that didn't propose the DKG-agreement block never applied it and `dkg_run` hung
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
async fn seal_until(
    client: &FingerprintServiceClientV2,
    ctx: [u8; 32],
    cfold: [u8; 32],
    total_c: [u8; 32],
    count: u64,
    label: &str,
) -> bool {
    let req = || pbv2::SealBatchRequest {
        loader_context: Bytes::copy_from_slice(&ctx),
        cfold: Bytes::copy_from_slice(&cfold),
        total_c: Bytes::copy_from_slice(&total_c),
        count,
        attestation: Bytes::new(),
        bdp_sig: Bytes::new(),
        _unknown_fields: Default::default(),
    };
    for _ in 0..30 {
        if let Ok(Ok(r)) = tokio::time::timeout(Duration::from_secs(25), client.seal_batch(req())).await {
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
    let mut fp_a = None;
    for _ in 0..300 {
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
    let cfold = [0xC1_u8; 32];
    let total_c = [0xC2_u8; 32];
    // Setup: seal ctx_a on node 0 (seal_until panics if it never finalizes). The real
    // assertion is the cross-node recovery below.
    seal_until(&c0v2, ctx_a, cfold, total_c, 1, "seal@node0").await;

    let got = get_sealed_until(&c1v2, ctx_a, "get-sealed@node1").await;
    assert!(got.sealed, "sealed ctx must be recoverable on another node");
    assert_eq!(got.cfold.as_ref(), &cfold[..], "recovered cfold matches");
    assert_eq!(got.total_c.as_ref(), &total_c[..], "recovered total_c matches");
    assert_eq!(got.count, 1, "recovered count matches");

    let unsealed = get_sealed_once(&c1v2, [0xEE_u8; 32]).await.expect("read");
    assert!(!unsealed.sealed, "an unsealed cursor reads back sealed=false");

    let _ = std::fs::remove_dir_all(&dir);
}
