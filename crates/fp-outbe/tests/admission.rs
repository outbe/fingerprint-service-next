//! The Outbe registry **at the front door**: the real v2 `FingerprintService`, the real enclave
//! signature check, and [`fp_outbe::OutbeBdpEnclaveRegistry`] as its registry.
//!
//! The service's own tests already pin the signature rules against an in-memory registry;
//! this asserts what only the Outbe source can state: the very same, correctly signed request is
//! admitted while Outbe holds an active deployment of its attester, refused (`PERMISSION_DENIED`)
//! once Outbe says otherwise, and answered `UNAVAILABLE` — not refused — while Outbe cannot be read,
//! with **nothing reaching consensus** in either failure.
//!
//! The backends are local stubs: the only interesting collaborator here is the registry, and
//! a real committee would say nothing extra about admission.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use ark_bn254::Fr;
use pilota::Bytes;
use volo_grpc::{Code, Request};

use fp_core::enclave::{enclave_public_key, sign_as_enclave};
use fp_core::seal_request_message;
use fp_grpc::dedup::{DedupBackend, DedupBackendError, SignedEpochEntry};
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v2 as pb;
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v2::FingerprintService as _;
use fp_grpc::oprf_backend::{HandleCertificate, OprfBackend, OprfBackendError};
use fp_grpc::FingerprintService;
use fp_types::dedup::{
    ClaimCheck, ClaimEntry, ClaimOutcome, LoaderContext, SealHandle, SealRecord, SealState,
};

use common::{registry, Deployment, StubOutbe};

/// The enclave's Ed25519 seed. Its public key is DERIVED everywhere below — the stub's
/// registry rows included — so a test cannot pass against a wrong derivation.
const ENCLAVE_SEED: [u8; 32] = [0x5A; 32];
const ATTESTER: [u8; 20] = [0xA7; 20];
const OTHER_ATTESTER: [u8; 20] = [0xB0; 20];
const CTX: [u8; 32] = [0x33; 32];
const SEAL_ID: [u8; 32] = [0x5D; 32];
const F_FOLD: [u8; 32] = [3; 32];
const COUNT: u64 = 5;

/// An OPRF backend that serves no epoch at all — the seal path then records the seal and
/// answers with no certificate, which is the contracted *no certificate (yet)* response and is
/// orthogonal to admission.
struct NoCommittee;

impl OprfBackend for NoCommittee {
    async fn fingerprint_batch(
        &self,
        _epoch: u32,
        _preimages: Vec<Vec<u8>>,
    ) -> Result<Vec<Fr>, OprfBackendError> {
        unreachable!("this test never computes a fingerprint")
    }
    async fn evaluate_blinded(
        &self,
        epoch: u32,
        _blinded: Vec<fp_core::Point<fp_core::PsoFpV1>>,
    ) -> Result<Vec<fp_core::Point<fp_core::PsoFpV1>>, OprfBackendError> {
        Err(OprfBackendError::UnknownEpoch { epoch })
    }
    async fn sign_seal_handle(
        &self,
        _ctx: [u8; 32],
        pool_epoch: u32,
        _seal_id: [u8; 32],
        _message: Vec<u8>,
    ) -> Result<HandleCertificate, OprfBackendError> {
        Err(OprfBackendError::UnknownEpoch { epoch: pool_epoch })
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
        _group_key: [u8; 96],
        _signature: [u8; 48],
    ) -> Result<SealHandle, DedupBackendError> {
        unreachable!("no certificate is produced without a committee")
    }
    async fn claim_refusal(&self, _fs_epoch: u32) -> Result<ClaimCheck, DedupBackendError> {
        unreachable!("this test never claims")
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

/// A `SealBatchRequest` signed by the test enclave, declaring `attester`, over exactly the
/// values it carries.
fn signed_seal(attester: [u8; 20]) -> pb::SealBatchRequest {
    let message = seal_request_message(&attester, &CTX, &SEAL_ID, COUNT, &F_FOLD, 1);
    pb::SealBatchRequest {
        loader_context: Bytes::copy_from_slice(&CTX),
        fs_epoch: 1,
        count: COUNT,
        f_fold: Bytes::copy_from_slice(&F_FOLD),
        attestation: Bytes::new(),
        attester: Bytes::copy_from_slice(&attester),
        seal_id: Bytes::copy_from_slice(&SEAL_ID),
        enclave_pk: Bytes::copy_from_slice(&enclave_public_key(&ENCLAVE_SEED)),
        enclave_sig: Bytes::copy_from_slice(&sign_as_enclave(&ENCLAVE_SEED, &message)),
        _unknown_fields: Default::default(),
    }
}

/// Outbe holds an active deployment of the declared attester ⇒ the seal is admitted and reaches
/// the dedup plane. Declaring another attester, the deployment going inactive, and a
/// revocation each make the SAME enclave's request `PERMISSION_DENIED`, reaching nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_outbe_registry_admits_an_active_deployment_and_refuses_everything_else() {
    let stub = StubOutbe::spawn().await;
    let pk = enclave_public_key(&ENCLAVE_SEED);
    stub.register(
        pk,
        Deployment {
            attester: ATTESTER,
            status: 1,
            active: true,
        },
    );
    // A short cache, so each change on Outbe is visible to the next request.
    let reg = registry(&stub, Duration::from_millis(20), Duration::from_secs(600));
    let dedup = RecordingDedup::default();
    let seals = dedup.seals.clone();
    let svc = FingerprintService::new(NoCommittee, dedup).with_bdp_enclave_registry(reg);

    let resp = svc
        .seal_batch(Request::new(signed_seal(ATTESTER)))
        .await
        .expect("an active deployment may seal")
        .into_inner();
    assert!(resp.sealed);
    assert_eq!(seals.lock().unwrap().as_slice(), &[ATTESTER]);

    // The same enclave, self-consistently signing in another organisation's name.
    let status = svc
        .seal_batch(Request::new(signed_seal(OTHER_ATTESTER)))
        .await
        .expect_err("an enclave speaks only for its own attester");
    assert_eq!(status.code(), Code::PermissionDenied);

    // Outbe stops vouching for the deployment.
    stub.register(
        pk,
        Deployment {
            attester: ATTESTER,
            status: 2,
            active: false,
        },
    );
    tokio::time::sleep(Duration::from_millis(40)).await;
    let status = svc
        .seal_batch(Request::new(signed_seal(ATTESTER)))
        .await
        .expect_err("an inactive deployment may not seal");
    assert_eq!(status.code(), Code::PermissionDenied);

    // Outbe revokes it outright.
    stub.revoke(&pk);
    tokio::time::sleep(Duration::from_millis(40)).await;
    let status = svc
        .seal_batch(Request::new(signed_seal(ATTESTER)))
        .await
        .expect_err("a revoked deployment may not seal");
    assert_eq!(status.code(), Code::PermissionDenied);

    assert_eq!(
        seals.lock().unwrap().len(),
        1,
        "only the admitted seal reached consensus"
    );
}

/// Outbe cannot be read and nothing is cached ⇒ `UNAVAILABLE`, the retryable answer. A denial
/// here would make the producer give up on a batch that is fine.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreadable_outbe_is_unavailable_at_the_front_door() {
    let stub = StubOutbe::spawn().await;
    stub.register(
        enclave_public_key(&ENCLAVE_SEED),
        Deployment {
            attester: ATTESTER,
            status: 1,
            active: true,
        },
    );
    stub.set_down(true);
    let reg = registry(&stub, Duration::from_secs(5), Duration::from_secs(600));
    let dedup = RecordingDedup::default();
    let seals = dedup.seals.clone();
    let svc = FingerprintService::new(NoCommittee, dedup).with_bdp_enclave_registry(reg);

    let status = svc
        .seal_batch(Request::new(signed_seal(ATTESTER)))
        .await
        .expect_err("cannot be checked");
    assert_eq!(status.code(), Code::Unavailable);
    assert!(seals.lock().unwrap().is_empty());

    stub.set_down(false);
    svc.seal_batch(Request::new(signed_seal(ATTESTER)))
        .await
        .expect("admitted once Outbe answers");
}
