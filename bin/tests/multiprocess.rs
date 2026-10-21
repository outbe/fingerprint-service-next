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
use volo_grpc::Code;

use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v1 as pb;
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v1::FingerprintServiceClient;
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v2 as pbv2;
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v2::FingerprintServiceClient as FingerprintServiceClientV2;

use common::{ClusterOpts, E2E_ATTESTER, E2E_ENCLAVE_SEED};
use fp_core::enclave::{enclave_public_key, sign_as_enclave};
use fp_core::{handle_message, seal_request_message, FpSuite, PsoFpV1};
use fp_state::dedup::{BucketAccumulator, LoaderContext, SumAccumulator};
use fp_types::Suite;

const N: usize = 4;
const SEED: u64 = 7;
const BASE_PORT: u16 = 29_000; // ONE identity per host: node i → +i (light slot i would be +N+i)
const GRPC_BASE: u16 = 53_000; // node i's gRPC → +i
/// The port this gate's stand-in L2 node binds — every node of THIS cluster authenticates
/// claims and seals against its `EnclaveRegistry` (`l2 { rpc_url = "http://127.0.0.1:47546" }`),
/// so the assertions below run through the production L2 read.
const L2_RPC_PORT: u16 = 47_546;
const METRICS_BASE: u16 = 57_000; // node i's `/metrics` → +i

const OPTS: ClusterOpts = ClusterOpts {
    n: N,
    light_nodes: 0,
    seed: SEED,
    genesis_secs: 0, // the gate sets the spawn instant (`common::now_secs`) per cluster
    base_port: BASE_PORT,
    grpc_base: GRPC_BASE,
    combine_timeout_ms: 5000,
    log_level: "warn",
    reshare_interval_blocks: Some(32),
    active_generations: Some(3),
    epoch_len_secs: None,
    // Kill switch: keep rollover inert so this gate isolates the dedup path (with real
    // 86 400-s days the consensus day never leaves 0 mid-test anyway; the roll itself is
    // exercised by `multiprocess_epoch_rollover` below).
    rollover_lead_days: Some(0),
    log_to_files: false,
    rust_log: None,
    client_name: "fp-mp",
    // THIS gate authenticates against L2: every node looks the e2e enclave up in the stub
    // registry on `L2_RPC_PORT`, so the claim and seal paths below are authenticated exactly as
    // a production node authenticates them. The rollover gate below (and every other e2e)
    // runs with authentication off — they are not about it.
    l2_rpc_port: Some(L2_RPC_PORT),
    metrics_base: Some(METRICS_BASE),
};

fn fp_data(units: u64, settle: u64) -> pb::TransactionFingerprintData {
    common::tx_data(units, 340_000_000_000_000_000, settle)
}

fn fp_data_v2(units: u64, settle: u64) -> pbv2::TransactionFingerprintData {
    common::tx_data_v2(units, 340_000_000_000_000_000, settle)
}

/// Compute-only fingerprint of a tx settled at `settle`; `None` if the node isn't answering yet.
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

/// Compute + claim a one-item batch under `ctx` (v2 dedup path): `(F, dedup_status,
/// winning_context)`.
async fn try_claim(
    client: &FingerprintServiceClientV2,
    units: u64,
    settle: u64,
    ctx: [u8; 32],
) -> Option<(Vec<u8>, pbv2::DedupStatus, Vec<u8>, u32)> {
    // Signed by the e2e enclave: required by the L2-authenticated cluster, ignored by the
    // unauthenticated one.
    let req = common::signed_page(
        &E2E_ENCLAVE_SEED,
        E2E_ATTESTER,
        ctx,
        vec![pbv2::compute_batch_fingerprint_request::Item {
            item_id: FastStr::new("x"),
            transaction_data: Some(fp_data_v2(units, settle)),
        }],
    );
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
        item.fs_epoch,
    ))
}

async fn claim_until(
    client: &FingerprintServiceClientV2,
    units: u64,
    settle: u64,
    ctx: [u8; 32],
    label: &str,
) -> (Vec<u8>, pbv2::DedupStatus, Vec<u8>, u32) {
    for _ in 0..30 {
        if let Some(r) = try_claim(client, units, settle, ctx).await {
            return r;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("{label}: dedup claim never finalized");
}

/// The per-attempt seal id this gate proposes with. Together with the attester it is an input
/// to the handle message the committee signs — and part of what the enclave's own signature
/// covers.
const E2E_SEAL_ID: [u8; 32] = [0x5D; 32];

/// The attester the stub registry records the e2e enclave under.
fn e2e_attester() -> [u8; 20] {
    E2E_ATTESTER
}

/// A `SealBatch` request signed by `seed`'s enclave for the e2e attester, over exactly the
/// values it carries — the producer's half of the wire contract, exercised end-to-end against
/// a real node.
fn signed_seal_req(
    seed: &[u8; 32],
    ctx: [u8; 32],
    fs_epoch: u32,
    count: u64,
    f_fold: [u8; 32],
) -> pbv2::SealBatchRequest {
    let message = seal_request_message(&E2E_ATTESTER, &ctx, &E2E_SEAL_ID, count, &f_fold, fs_epoch);
    pbv2::SealBatchRequest {
        loader_context: Bytes::copy_from_slice(&ctx),
        fs_epoch,
        count,
        f_fold: Bytes::copy_from_slice(&f_fold),
        attestation: Bytes::new(),
        attester: Bytes::copy_from_slice(&E2E_ATTESTER),
        seal_id: Bytes::copy_from_slice(&E2E_SEAL_ID),
        enclave_pk: Bytes::copy_from_slice(&enclave_public_key(seed)),
        enclave_sig: Bytes::copy_from_slice(&sign_as_enclave(seed, &message)),
        _unknown_fields: Default::default(),
    }
}

/// Seal a batch (v2) as the e2e enclave.
fn seal_req(ctx: [u8; 32], fs_epoch: u32, count: u64, f_fold: [u8; 32]) -> pbv2::SealBatchRequest {
    signed_seal_req(&E2E_ENCLAVE_SEED, ctx, fs_epoch, count, f_fold)
}

/// One `SealBatch` attempt: `Some(sealed)` if the call completed, `None` if it never answered.
/// A deterministic refusal (a failed binding) comes back as `Err` from the RPC, so it reads as
/// `Some(false)` — distinguishable from a call that simply did not land, which matters because a
/// timeout must not be mistaken for a correct refusal.
async fn seal_once(
    client: &FingerprintServiceClientV2,
    ctx: [u8; 32],
    fs_epoch: u32,
    count: u64,
    f_fold: [u8; 32],
) -> Option<bool> {
    seal_once_with(client, seal_req(ctx, fs_epoch, count, f_fold)).await
}

/// [`seal_once`] over an arbitrary (possibly deliberately unauthorised) request — the
/// enclave-check cases build their own.
async fn seal_once_with(
    client: &FingerprintServiceClientV2,
    req: pbv2::SealBatchRequest,
) -> Option<bool> {
    match tokio::time::timeout(Duration::from_secs(25), client.seal_batch(req)).await {
        Ok(Ok(r)) => Some(r.into_inner().sealed),
        Ok(Err(_)) => Some(false),
        Err(_) => None,
    }
}

/// Retry `SealBatch` until it is REFUSED, and return the refusal's status.
///
/// The refusal this gate waits for is an L2 revocation, which every node sees once its cached
/// answer ages out (`cache_secs = 1`), so the first attempt after the flip may still be
/// admitted.
/// A seal that keeps succeeding for the whole budget fails the test.
async fn seal_refused_until(
    client: &FingerprintServiceClientV2,
    ctx: [u8; 32],
    fs_epoch: u32,
    count: u64,
    f_fold: [u8; 32],
    label: &str,
) -> volo_grpc::Status {
    for _ in 0..40 {
        match tokio::time::timeout(
            Duration::from_secs(25),
            client.seal_batch(seal_req(ctx, fs_epoch, count, f_fold)),
        )
        .await
        {
            Ok(Err(status)) => return status,
            _ => tokio::time::sleep(Duration::from_millis(250)).await,
        }
    }
    panic!("{label}: the seal was never refused");
}

async fn seal_until(
    client: &FingerprintServiceClientV2,
    ctx: [u8; 32],
    fs_epoch: u32,
    count: u64,
    f_fold: [u8; 32],
    label: &str,
) -> pbv2::SealBatchResponse {
    for _ in 0..30 {
        if let Ok(Ok(r)) = tokio::time::timeout(
            Duration::from_secs(25),
            client.seal_batch(seal_req(ctx, fs_epoch, count, f_fold)),
        )
        .await
        {
            return r.into_inner();
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("{label}: seal never finalized");
}

/// One GetSealedBatch read (v2).
async fn get_sealed_once(
    client: &FingerprintServiceClientV2,
    ctx: [u8; 32],
    fs_epoch: u32,
) -> Option<pbv2::GetSealedBatchResponse> {
    let req = pbv2::GetSealedBatchRequest {
        loader_context: Bytes::copy_from_slice(&ctx),
        fs_epoch,
        // No attempt named: the pool's current one, which here is the only one.
        seal_id: Bytes::new(),
        _unknown_fields: Default::default(),
    };
    let resp = tokio::time::timeout(Duration::from_secs(25), client.get_sealed_batch(req))
        .await
        .ok()?
        .ok()?;
    Some(resp.into_inner())
}

/// GetSealedBatch, retrying until the cursor reads back as sealed.
async fn get_sealed_until(
    client: &FingerprintServiceClientV2,
    ctx: [u8; 32],
    fs_epoch: u32,
    label: &str,
) -> pbv2::GetSealedBatchResponse {
    for _ in 0..30 {
        if let Some(r) = get_sealed_once(client, ctx, fs_epoch).await {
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
    // Consensus days are leader-stamped real-clock timestamps, so genesis is the spawn
    // instant — the cluster boots at day 0 and every settlement below derives from it.
    let genesis = common::now_secs();
    let opts = ClusterOpts {
        genesis_secs: genesis,
        ..OPTS
    };
    // The stand-in L2 node, up BEFORE the nodes: each node's phase 8 probes its enclave
    // registry and refuses to start without an answer, so a cluster spawned against a dead
    // port would never serve at all.
    let l2 = common::StubL2Registry::spawn(L2_RPC_PORT).await;
    let _cluster = common::spawn_cluster(&dir, &opts);

    let c0 = opts.client(0);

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
        if let Some(v) = try_fp(&c0, 12, genesis).await {
            fp_a = Some(v);
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let fp_a = fp_a.expect("cluster never booted (multi-process DKG did not complete)");
    assert_eq!(fp_a.len(), 32, "F is a 32-byte field element");

    // Every node exports its own serving state and its view of the committee.
    for i in 0..N as u16 {
        let port = METRICS_BASE + i;
        let mut dump = String::new();
        for _ in 0..300 {
            dump = common::scrape(port).await.unwrap_or_default();
            if dump.lines().any(|l| l == "node_serving 1") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert!(
            dump.lines().any(|l| l == "node_serving 1"),
            "node {i} never exported node_serving 1:\n{dump}"
        );
        assert!(
            dump.lines()
                .any(|l| l == "node_net_tracker_directory_tracked 3"),
            "node {i} must track the 3 other committee members:\n{dump}"
        );
        assert_eq!(
            dump.lines()
                .filter(|l| l.starts_with("node_net_tracker_directory_connected{"))
                .count(),
            3,
            "node {i} must be connected to the 3 other committee members:\n{dump}"
        );
    }

    // The committee is a correct OPRF: same tx → same F, different tx → different F.
    assert_eq!(
        fp_a,
        try_fp(&c0, 12, genesis).await.expect("second"),
        "same tx ⇒ same F"
    );
    assert_ne!(
        fp_a,
        try_fp(&c0, 99, genesis).await.expect("third"),
        "different tx ⇒ different F"
    );

    // The launch-window backlog needs no backfill epochs: a settlement dated 20 days BEFORE
    // genesis saturates into epoch 0 (pre-genesis instants floor to day 0), so it must serve
    // from the very first boot under the epoch-0 key. Asserted on THIS cluster because the
    // rollover kill switch (`rollover_lead_days = 0`) and real 86 400-s days mean no epoch
    // expires mid-test, so the assertion cannot race a window boundary — unlike
    // `multiprocess_epoch_rollover`, whose compressed calendar retires epoch 0 minutes
    // after boot.
    let settle_old = genesis - 20 * 86_400;
    assert_eq!(
        fp_canonical::epoch_of(settle_old, genesis),
        0,
        "pre-genesis settlements saturate into epoch 0"
    );
    let fp_old = fp_until(&c0, settle_old, 100)
        .await
        .expect("a 20-day-old settlement must serve at boot");
    assert_ne!(
        fp_a, fp_old,
        "distinct settlement instants yield distinct fingerprints"
    );

    // Cross-process dedup: claim F under ctx_a on NODE 0, then claim the same F under a
    // different cursor on NODE 1 (a different OS process) → duplicate, resolved by the
    // finalized consensus order over the replicated log.
    let ctx_a = [0xAA_u8; 32];
    let ctx_b = [0xBB_u8; 32];
    let c0v2 = opts.client_v2(0);
    let (f_a, status_a, _, epoch_a) = claim_until(&c0v2, 12, genesis, ctx_a, "first@node0").await;
    assert!(
        matches!(
            status_a,
            pbv2::DedupStatus::DEDUP_STATUS_FIRST | pbv2::DedupStatus::DEDUP_STATUS_IDEMPOTENT
        ),
        "ctx_a must hold F, got {status_a:?}"
    );

    let c1v2 = opts.client_v2(1);
    let (f_b, status_b, winner, _) =
        claim_until(&c1v2, 12, genesis, ctx_b, "duplicate@node1").await;
    assert_eq!(f_a, f_b, "same tx yields the same F on every node");
    assert_eq!(
        status_b,
        pbv2::DedupStatus::DEDUP_STATUS_DUPLICATE,
        "same F under a different cursor, seen on a DIFFERENT node, must be a duplicate"
    );
    assert_eq!(
        winner.as_slice(),
        &ctx_a[..],
        "the winning cursor is node 0's first claim"
    );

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
        seal_once(&c0v2, ctx_a, epoch_a, 1, wrong_acc.root_bytes()).await,
        Some(false),
        "a declared fold covering a record the cursor never won must be refused"
    );

    // ENCLAVE AUTHENTICATION, over real processes and a real L2 read. A seal signed by an
    // enclave the registry holds no deployment for is refused — and it must be ANSWERED
    // (`Some(false)`), so a node that never replied fails the test rather than satisfying it.
    // This runs BEFORE the honest seal, so the cursor is still unsealed afterwards: proof the
    // refusal left nothing in replicated state.
    let stranger = [0x7C; 32];
    assert_ne!(
        enclave_public_key(&stranger),
        common::e2e_enclave_pk(),
        "the stranger really is another enclave"
    );
    assert_eq!(
        seal_once_with(&c0v2, signed_seal_req(&stranger, ctx_a, epoch_a, 1, f_fold)).await,
        Some(false),
        "a seal signed by an unregistered enclave must be refused"
    );
    // ...and the same for a seal whose count was altered after signing: the signature covers
    // the attester, the cursor, the attempt, the count, the fold and the pool, so a tampered
    // request no longer verifies.
    let mut tampered = seal_req(ctx_a, epoch_a, 1, f_fold);
    tampered.count += 1;
    assert_eq!(
        seal_once_with(&c0v2, tampered).await,
        Some(false),
        "a request altered after signing must be refused"
    );
    assert!(
        !get_sealed_once(&c1v2, ctx_a, epoch_a)
            .await
            .expect("read")
            .sealed,
        "a refused seal must leave the cursor unsealed"
    );

    // The honest fold, signed by the registered enclave, binds.
    let sealed = seal_until(&c0v2, ctx_a, epoch_a, 1, f_fold, "seal@node0").await;
    assert!(sealed.sealed, "the honest fold must seal");

    // The SEAL CERTIFICATE, over real processes: the committee threshold-signed the batch's
    // handle with the epoch key it holds as shares. Everything asserted here is what the BDP
    // enclave checks — the shapes, the delivered tag, and the pairing over the message this
    // caller rebuilds from what it sent plus the epoch/day the COMMITTEE stated.
    assert_eq!(sealed.group_key.len(), 96, "PK_e is a compressed G2 point");
    assert_eq!(
        sealed.handle_sig.len(),
        48,
        "the handle signature is a compressed G1 point"
    );
    assert_eq!(
        sealed.dst.as_bytes(),
        PsoFpV1::DST_SEAL,
        "the seal DST is delivered so the BDP hardcodes nothing"
    );
    // The `v3` message: the committee's statement of this batch's cursor, attempt, COUNT and
    // FOLD, plus the epoch it signed under and the day it dated the batch to. Rebuilt here from
    // what this caller sent and what the response states — exactly what the enclave does.
    let handle_msg = handle_message(
        &e2e_attester(),
        &ctx_a,
        &E2E_SEAL_ID,
        1,
        &f_fold,
        sealed.fs_epoch,
        sealed.worldwide_day,
    );
    assert!(
        PsoFpV1::verify_handle_bytes(
            sealed.group_key.as_ref(),
            &handle_msg,
            sealed.handle_sig.as_ref()
        ),
        "the committee's seal certificate must verify under the delivered PK_e"
    );
    // A day the response did not state does not verify — the reason the day is signed at all.
    let redated = handle_message(
        &e2e_attester(),
        &ctx_a,
        &E2E_SEAL_ID,
        1,
        &f_fold,
        sealed.fs_epoch,
        sealed.worldwide_day + 1,
    );
    assert!(
        !PsoFpV1::verify_handle_bytes(
            sealed.group_key.as_ref(),
            &redated,
            sealed.handle_sig.as_ref()
        ),
        "a re-dated handle must not verify"
    );
    // Nor do other CONTENTS: the same cursor and attempt, one record more. This is what the
    // `v3` binding buys — a certificate that could not commit to the batch said only that
    // something was sealed here.
    let restated = handle_message(
        &e2e_attester(),
        &ctx_a,
        &E2E_SEAL_ID,
        2,
        &f_fold,
        sealed.fs_epoch,
        sealed.worldwide_day,
    );
    assert!(
        !PsoFpV1::verify_handle_bytes(
            sealed.group_key.as_ref(),
            &restated,
            sealed.handle_sig.as_ref()
        ),
        "a re-stated count must not verify"
    );

    let got = get_sealed_until(&c1v2, ctx_a, epoch_a, "get-sealed@node1").await;
    assert!(got.sealed, "sealed ctx must be recoverable on another node");
    assert_eq!(got.count, 1, "recovered count matches");
    assert_eq!(
        got.state,
        pbv2::SealState::SEAL_STATE_PROPOSED,
        "a seal request proposes; nothing settles it here"
    );
    // The recovered record carries the fold the FS itself computed — and it equals the one this
    // caller derived independently from its own won records. Everything the record holds is a
    // fact the FS established; the unverifiable pre-plan aggregates are gone from the wire entirely.
    assert_eq!(
        got.f_fold.as_ref(),
        &f_fold[..],
        "recovered fold matches the independently computed one"
    );
    // **The certificate is recoverable too, byte for byte, from a DIFFERENT node.** That is
    // the point of storing it in replicated state: node 1 never gathered this signature and
    // cannot re-derive it — it reads what consensus recorded.
    assert_eq!(
        got.fs_epoch, sealed.fs_epoch,
        "recovered signing epoch matches"
    );
    assert_eq!(
        got.worldwide_day, sealed.worldwide_day,
        "recovered committee day matches"
    );
    assert_eq!(got.group_key, sealed.group_key, "the same committee key");
    assert_eq!(got.dst, sealed.dst, "the same hash-to-curve tag");
    assert_eq!(
        got.handle_sig, sealed.handle_sig,
        "byte-identical certificate on the read path"
    );
    assert!(
        !got.handle_sig.is_empty(),
        "and it is a real certificate, not two empties"
    );
    // The read is self-sufficient: the two remaining inputs of the signed message come back
    // with it, so this verification uses nothing but the response.
    assert_eq!(
        got.attester.as_ref(),
        &e2e_attester()[..],
        "the attester the seal was recorded under"
    );
    assert_eq!(got.seal_id.as_ref(), &E2E_SEAL_ID[..], "and the attempt id");
    let from_read = handle_message(
        &got.attester.as_ref().try_into().expect("20-byte attester"),
        &ctx_a,
        got.seal_id.as_ref(),
        got.count,
        &got.f_fold.as_ref().try_into().expect("32-byte fold"),
        got.fs_epoch,
        got.worldwide_day,
    );
    assert!(
        PsoFpV1::verify_handle_bytes(got.group_key.as_ref(), &from_read, got.handle_sig.as_ref()),
        "the handle message rebuilt from the READ ALONE must verify"
    );

    let unsealed = get_sealed_once(&c1v2, [0xEE_u8; 32], epoch_a)
        .await
        .expect("read");
    assert!(
        !unsealed.sealed,
        "an unsealed cursor reads back sealed=false"
    );

    // THE L2 DEACTIVATION, over real processes. Everything above was authenticated against the
    // stub registry's finalized state; flip the e2e enclave's deployment to inactive and the
    // SAME request that sealed a moment ago comes back PERMISSION_DENIED with the typed
    // `EnclaveRejectedError`. Nothing moved but the registry — not the bytes, not the
    // signature, not the cursor.
    l2.set_active(false);
    let status = seal_refused_until(&c0v2, ctx_a, epoch_a, 1, f_fold, "revoked@node0").await;
    assert_eq!(
        status.code(),
        Code::PermissionDenied,
        "an inactive deployment may not seal"
    );
    assert!(
        status.message().contains("not active"),
        "the refusal must name the registry verdict, got: {}",
        status.message()
    );
    assert!(
        String::from_utf8_lossy(status.details()).contains("EnclaveRejectedError"),
        "the typed detail must survive the wire"
    );
    // Every node reads L2 for itself, so the verdict is not one process's opinion.
    let status = seal_refused_until(&c1v2, ctx_a, epoch_a, 1, f_fold, "revoked@node1").await;
    assert_eq!(
        status.code(),
        Code::PermissionDenied,
        "and on a different node too"
    );
    // A claim page by the same enclave is refused too: both writes ride the same check.
    let page = common::signed_page(
        &E2E_ENCLAVE_SEED,
        E2E_ATTESTER,
        [0xC1; 32],
        vec![pbv2::compute_batch_fingerprint_request::Item {
            item_id: FastStr::new("x"),
            transaction_data: Some(fp_data_v2(7_777, genesis)),
        }],
    );
    let status = c0v2
        .compute_batch_fingerprint(page)
        .await
        .expect_err("an inactive deployment may not claim");
    assert_eq!(status.code(), Code::PermissionDenied);
    // The READ is not gated on the enclave registry — a sealed batch stays recoverable.
    assert!(
        get_sealed_once(&c1v2, ctx_a, epoch_a)
            .await
            .expect("read")
            .sealed,
        "a deactivation must not unseal what was sealed while the deployment was active"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// ----- the epoch-rollover gate (real processes, compressed consensus time) -----

/// The rollover gate's own port range (distinct from the dedup gate's, so a stray survivor
/// from one run can't collide with the other).
const RO_BASE_PORT: u16 = 31_000;
const RO_GRPC_BASE: u16 = 55_000;

/// The compressed calendar's day length: 12 real seconds per consensus day.
const RO_DAY: u64 = 12;
/// Compressed calendar: 84-second epochs of seven 12-second days (`dedup.epoch_len_secs`).
/// The calendar is wall-clock-driven now (consensus days come from the blocks'
/// leader-stamped real-clock timestamps), so the compression is pure real time and block
/// production rate is not load-bearing: epoch 1's rollover lead window (opens day 7,
/// default 2-day lead → due from day 5) opens 60 s after genesis — right after the single
/// gen-0 boot round — the boundary itself is at 84 s, and epoch 0's expiry (day 28)
/// arrives at 336 s. The ~252 s of wall time between the boundary and the expiry is the
/// margin the post-roll "epoch 0 keeps serving" assertion lives in.
const RO_EPOCH_LEN: u64 = 7 * RO_DAY;

const RO_OPTS: ClusterOpts = ClusterOpts {
    n: N,
    light_nodes: 0,
    seed: 8,         // a different committee than the dedup gate (its own storage partitions)
    genesis_secs: 0, // the gate sets the spawn instant (`common::now_secs`) per cluster
    base_port: RO_BASE_PORT,
    grpc_base: RO_GRPC_BASE,
    combine_timeout_ms: 5000,
    log_level: "warn",
    reshare_interval_blocks: None, // reshare off — this gate isolates rollover + expiry
    active_generations: None,
    epoch_len_secs: Some(RO_EPOCH_LEN),
    rollover_lead_days: None, // the binary's default lead (2 days) — epoch 1 is due from day 5
    log_to_files: false,
    rust_log: None,
    client_name: "fp-ro",
    // Authentication off — this gate is about epoch rollover, not about who may claim
    // (`multiprocess_dkg_and_cross_node_dedup` covers the L2-authenticated path).
    l2_rpc_port: None,
    metrics_base: None,
};

/// Fingerprint a settlement instant via v1 compute, retrying until it succeeds (`Some`) or
/// the budget runs out (`None`) — the claim's epoch is derived from `settlement` server-side.
async fn fp_until(
    client: &FingerprintServiceClient,
    settlement: u64,
    tries: usize,
) -> Option<Vec<u8>> {
    for _ in 0..tries {
        let req = pb::ComputeSingleFingerprintRequest {
            transaction_data: Some(common::tx_data(12, 340_000_000_000_000_000, settlement)),
            _unknown_fields: Default::default(),
        };
        if let Ok(Ok(resp)) = tokio::time::timeout(
            Duration::from_secs(15),
            client.compute_single_fingerprint(req),
        )
        .await
        {
            if let Some(f) = resp.into_inner().fingerprint {
                return Some(f.fingerprint.to_vec());
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    None
}

/// Epoch rollover + expiry over REAL `node-full` processes (compressed calendar, 12-s
/// days): the boot serves epoch 0 — including a settlement dated 20 days BEFORE genesis,
/// which saturates into epoch 0 (the launch-window backlog needs no backfill epochs) —
/// then epoch 1 rolls in automatically ahead of its day-7 boundary while epoch 0 keeps
/// serving byte-stably, and epoch 0 stops being served once its window closes (day 28,
/// 336 s of wall time past genesis). ~6–8 min wall (boot DKG + the wall-clock ride to the
/// expiry boundary), so `#[ignore]`d.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "heavy multi-process e2e: spawns N node-full processes; run with --ignored"]
async fn multiprocess_epoch_rollover() {
    let dir = std::env::temp_dir().join(format!("fp-ro-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // The compressed calendar makes genesis-freshness load-bearing: at 12 s per day, a
    // genesis even minutes in the past would boot the cluster days past day 0.
    let genesis = common::now_secs();
    let opts = ClusterOpts {
        genesis_secs: genesis,
        ..RO_OPTS
    };
    let _cluster = common::spawn_cluster(&dir, &opts);

    let c0 = opts.client(0);
    // Settlement instants in COMPRESSED units — the server-side settlement→epoch mapping
    // uses the deployment calendar, which this cluster runs at 12-s days.
    let settle_cur = genesis; // at genesis → epoch 0
    let settle_old = genesis - 20 * RO_DAY; // 20 compressed days pre-genesis → saturates into epoch 0
    let settle_next = genesis + RO_EPOCH_LEN; // one compressed epoch on → epoch 1 (the rollover target)
    let cal = fp_canonical::Calendar::new(genesis, RO_DAY);
    assert_eq!(cal.epoch_of(settle_cur), 0);
    assert_eq!(
        cal.epoch_of(settle_old),
        0,
        "pre-genesis settlements saturate into epoch 0"
    );
    assert_eq!(cal.epoch_of(settle_next), 1);

    // Boot: the single gen-0 round keys epoch 0 and it serves. Budget: one driver round,
    // height-anchored — generous margin for a contended CI runner (the wait exits on
    // first success).
    let f_cur = fp_until(&c0, settle_cur, 2400)
        .await
        .expect("cluster never booted (gen-0 DKG)");
    // The pre-genesis backlog fingerprints from the very first deployment, under the SAME
    // epoch-0 key (distinct F — the settlement instant is in the preimage).
    let f_old = fp_until(&c0, settle_old, 100)
        .await
        .expect("a pre-genesis settlement must serve at boot");
    assert_ne!(
        f_old, f_cur,
        "distinct settlement instants yield distinct fingerprints"
    );

    // Rollover: epoch 1 goes Live at its boundary (day 7 = 84 s past genesis; the lead
    // window opens at day 5) with NO restart and NO config bump — the whole point.
    // Budget: a rejected probe fails fast (~200 ms/try), so 900 tries comfortably covers
    // the 84 s of wall time to the boundary.
    let f_next = fp_until(&c0, settle_next, 900)
        .await
        .expect("epoch 1 never rolled in");
    assert_ne!(f_next, f_cur, "the rolled-in epoch has a fresh key");

    // Across the roll, epoch 0 keeps serving byte-stably… (asserted well inside the
    // ~252 s gap before its own expiry — see RO_EPOCH_LEN).
    let f_cur2 = fp_until(&c0, settle_cur, 200)
        .await
        .expect("epoch 0 must keep serving");
    assert_eq!(
        f_cur2, f_cur,
        "epoch 0's fingerprint drifted across the roll"
    );

    // …and once its window closes (expires_day 27 → dropped from day 28 = 336 s past
    // genesis), epoch 0 expires: shares erased (S4), gateway retired → the compute is rejected. Poll
    // until the lifecycle bridge has swept it; require THREE consecutive rejections so a
    // transient combine hiccup can't fake an expiry.
    let mut consecutive_rejects = 0;
    for _ in 0..800 {
        if fp_until(&c0, settle_cur, 1).await.is_none() {
            consecutive_rejects += 1;
            if consecutive_rejects == 3 {
                break;
            }
        } else {
            consecutive_rejects = 0;
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
    assert_eq!(
        consecutive_rejects, 3,
        "epoch 0 must stop serving after its window closes"
    );

    // The rejection above must be epoch 0's EXPIRY, not the committee having stopped
    // serving altogether: epoch 1's window runs to day 34, well past this boundary, so it
    // must still serve at this very moment. Without this control the expiry assertion
    // passes just as happily against a wholly broken gateway.
    let f_next2 = fp_until(&c0, settle_next, 100)
        .await
        .expect("epoch 1 is still in-window and must serve");
    assert_eq!(
        f_next2, f_next,
        "epoch 1's fingerprint drifted across epoch 0's expiry"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
