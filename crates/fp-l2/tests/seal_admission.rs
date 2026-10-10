//! The L2 registry **at the seal seam**: the real v2 `FingerprintService`, the real
//! attester-signature check, and [`L2AttesterRegistry`] as its registry.
//!
//! The service's own tests already pin the signature rules against the configured registry;
//! this asserts the one thing only the L2 source can state: the very same, correctly signed
//! request is admitted while L2 says `active: true` and refused (`PERMISSION_DENIED`) once
//! L2 says otherwise, with **nothing reaching consensus** in the refused case.
//!
//! The backends are local stubs: the seal path's only interesting collaborator here is the
//! registry, and a real committee would say nothing extra about admission.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use ark_bn254::Fr;
use pilota::Bytes;
use volo_grpc::{Code, Request};

use fp_core::attester::{attester_address, sign_as_attester};
use fp_core::seal_request_message;
use fp_grpc::dedup::{DedupBackend, DedupBackendError, SignedEpochEntry};
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v2 as pb;
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v2::FingerprintService as _;
use fp_grpc::oprf_backend::{HandleCertificate, OprfBackend, OprfBackendError};
use fp_grpc::{AttesterRegistry, FingerprintService};
use fp_types::dedup::{ClaimEntry, ClaimOutcome, LoaderContext, SealHandle, SealRecord, SealState};

use common::{eventually, snapshot_body, start, StubL2};

/// The attester's secp256k1 wallet key. Its address is DERIVED everywhere below — the
/// stub's snapshot rows included — so a test cannot pass against a wrong derivation.
const ATTESTER_SK: [u8; 32] = [0x5A; 32];
/// A second real party, so "suspended on L2" is a real signature by a real other party.
const OTHER_SK: [u8; 32] = [0x7C; 32];
const CTX: [u8; 32] = [0x33; 32];
const SEAL_ID: [u8; 32] = [0x5D; 32];
const F_FOLD: [u8; 32] = [3; 32];
const COUNT: u64 = 5;

/// An OPRF backend that can do nothing but say it holds no signing epoch — the seal path
/// then records the seal and answers with no certificate, which is the contracted
/// *no certificate (yet)* response and is orthogonal to admission.
struct NoCommittee;

impl OprfBackend for NoCommittee {
    async fn fingerprint_batch(
        &self,
        _epoch: u32,
        _preimages: Vec<Vec<u8>>,
    ) -> Result<Vec<Fr>, OprfBackendError> {
        unreachable!("this test never computes a fingerprint")
    }
    async fn signing_epoch(&self) -> Option<u32> {
        None
    }
    async fn sign_seal_handle(
        &self,
        _fs_epoch: u32,
        _ctx: [u8; 32],
        _pool_epoch: u32,
        _seal_id: [u8; 32],
        _message: Vec<u8>,
    ) -> Result<HandleCertificate, OprfBackendError> {
        unreachable!("no signing epoch ⇒ no round")
    }
}

/// A dedup backend that records the seals that reach it — "reached consensus", for a test.
#[derive(Clone, Default)]
struct RecordingDedup {
    seals: Arc<Mutex<Vec<[u8; 20]>>>,
}

impl DedupBackend for RecordingDedup {
    async fn claim(
        &self,
        _fs_epoch: u32,
        _entries: Vec<ClaimEntry>,
    ) -> Result<Vec<ClaimOutcome>, DedupBackendError> {
        unreachable!("this test never claims")
    }
    async fn seal(
        &self,
        ctx: LoaderContext,
        fs_epoch: u32,
        count: u64,
        f_fold: [u8; 32],
        attester: [u8; 20],
        seal_id: [u8; 32],
    ) -> Result<SealHandle, DedupBackendError> {
        self.seals.lock().expect("seal log").push(attester);
        Ok(SealHandle {
            ctx,
            record: SealRecord {
                f_fold,
                count,
                applied_height: 7,
                fs_epoch,
                worldwide_day: 0,
                attester,
                seal_id,
                certificate: None,
                state: SealState::Proposed,
            },
        })
    }
    async fn certify(
        &self,
        _ctx: LoaderContext,
        _pool_epoch: u32,
        _seal_id: [u8; 32],
        _fs_epoch: u32,
        _group_key: [u8; 96],
        _signature: [u8; 48],
    ) -> Result<SealHandle, DedupBackendError> {
        unreachable!("no certificate is produced without a signing epoch")
    }
    async fn get_sealed_batch(
        &self,
        _ctx: LoaderContext,
        _fs_epoch: u32,
        _seal_id: Option<[u8; 32]>,
    ) -> Result<Option<SealRecord>, DedupBackendError> {
        Ok(None)
    }
    async fn get_epoch(&self, _epoch: u32) -> Result<Option<SignedEpochEntry>, DedupBackendError> {
        Ok(None)
    }
}

/// A `SealBatchRequest` signed by `sk` over exactly the values it carries.
fn signed_seal(sk: &[u8; 32]) -> pb::SealBatchRequest {
    let message = seal_request_message(&CTX, &SEAL_ID, COUNT, &F_FOLD, 1);
    pb::SealBatchRequest {
        loader_context: Bytes::copy_from_slice(&CTX),
        fs_epoch: 1,
        count: COUNT,
        f_fold: Bytes::copy_from_slice(&F_FOLD),
        attestation: Bytes::new(),
        attester_sig: Bytes::copy_from_slice(&sign_as_attester(sk, &message)),
        attester: Bytes::copy_from_slice(&attester_address(sk)),
        seal_id: Bytes::copy_from_slice(&SEAL_ID),
        _unknown_fields: Default::default(),
    }
}

/// A key's attester address in the wire's lowercase `0x` hex — the stub's snapshot rows are
/// written from this, never from a pasted literal.
fn wire_address(sk: &[u8; 32]) -> String {
    format!("0x{}", hex::encode(attester_address(sk)))
}

/// L2 says `active` ⇒ the seal is admitted and reaches the dedup plane; L2 flips it to
/// `active: false` ⇒ the SAME request is `PERMISSION_DENIED` and reaches nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_l2_registry_admits_an_active_attester_and_refuses_a_suspended_one() {
    let (attester, other) = (wire_address(&ATTESTER_SK), wire_address(&OTHER_SK));
    let stub = StubL2::spawn(snapshot_body(100, &[(&attester, true), (&other, false)])).await;
    let registry = start(&stub, Duration::from_millis(20), Duration::from_secs(600));
    registry
        .wait_for_snapshot(Duration::from_secs(5))
        .await
        .expect("first snapshot");

    let dedup = RecordingDedup::default();
    let seals = dedup.seals.clone();
    let svc = FingerprintService::new(NoCommittee, dedup).with_attester_registry(registry.clone());

    // Active on L2: admitted, and the attester the front door RECOVERED is what travels.
    let resp = svc
        .seal_batch(Request::new(signed_seal(&ATTESTER_SK)))
        .await
        .expect("an active attester may seal")
        .into_inner();
    assert!(resp.sealed);
    assert_eq!(
        seals.lock().unwrap().as_slice(),
        &[attester_address(&ATTESTER_SK)]
    );

    // Listed but suspended on L2: a real signature by a real party, refused.
    let status = svc
        .seal_batch(Request::new(signed_seal(&OTHER_SK)))
        .await
        .expect_err("a suspended attester may not seal");
    assert_eq!(status.code(), Code::PermissionDenied);
    assert_eq!(
        seals.lock().unwrap().len(),
        1,
        "a refused seal must not reach consensus"
    );

    // Now L2 revokes the one that could seal. The request is byte-identical to the one that
    // was admitted a moment ago — only the registry moved.
    stub.answer(
        "200 OK",
        snapshot_body(101, &[(&attester, false), (&other, false)]),
    );
    eventually("the revocation lands", || {
        !registry.is_active(&attester_address(&ATTESTER_SK))
    })
    .await;
    let status = svc
        .seal_batch(Request::new(signed_seal(&ATTESTER_SK)))
        .await
        .expect_err("a revoked attester may not seal");
    assert_eq!(status.code(), Code::PermissionDenied);
    assert_eq!(
        seals.lock().unwrap().len(),
        1,
        "the revoked seal reached nothing"
    );
}

/// Before the first snapshot — and after one goes stale — the front door refuses everyone,
/// including an attester L2 lists as active. Fail closed, through the whole stack.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_missing_or_stale_snapshot_refuses_every_seal_at_the_front_door() {
    // No poller at all: the registry has no snapshot and never will.
    let stub = StubL2::spawn(snapshot_body(1, &[(&wire_address(&ATTESTER_SK), true)])).await;
    let (registry, poller) = fp_l2::L2AttesterRegistry::start(&fp_l2::L2Options {
        rpc_url: stub.url(),
        poll: Duration::from_millis(20),
        // Zero tolerance: the first snapshot is stale the instant after it lands, which is
        // the staleness rule at its limit.
        max_stale: Duration::ZERO,
    })
    .expect("valid options");

    let dedup = RecordingDedup::default();
    let seals = dedup.seals.clone();
    let svc = FingerprintService::new(NoCommittee, dedup).with_attester_registry(registry.clone());

    let status = svc
        .seal_batch(Request::new(signed_seal(&ATTESTER_SK)))
        .await
        .expect_err("no snapshot ⇒ nobody seals");
    assert_eq!(status.code(), Code::PermissionDenied);

    // …and with the poller running, the snapshot lands and is immediately too old to admit.
    tokio::spawn(poller.run());
    registry
        .wait_for_snapshot(Duration::from_secs(5))
        .await
        .expect("a snapshot lands");
    tokio::time::sleep(Duration::from_millis(5)).await;
    let status = svc
        .seal_batch(Request::new(signed_seal(&ATTESTER_SK)))
        .await
        .expect_err("a stale snapshot ⇒ nobody seals");
    assert_eq!(status.code(), Code::PermissionDenied);
    assert!(
        seals.lock().unwrap().is_empty(),
        "not one of these reached consensus"
    );
}
