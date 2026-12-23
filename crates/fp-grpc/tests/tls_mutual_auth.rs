//! End-to-end TLS 1.3 mutual authentication (`fp-authorization`) integration tests:
//!
//! Covers:
//! 1. Happy-path TLS 1.3 handshake (`fs_node_pk` in `FsCommitteeRegistry`) + `fs_nonce` +
//!    `tls_exporter` `PoP` + SNP report (`measurement` + `binary_hash`) + signed operations,
//!    including reusing the same portable SNP report across TWO different FS committee nodes.
//! 2. Foreign/unauthorized `fs_node_pk` rejected at TLS 1.3 handshake.
//! 3. MITM / substituted `tls_exporter` rejected with `INVALID_POP_SIGNATURE`.
//! 4. Replayed `fs_nonce` rejected with `InvalidOrReplayedNonce`.
//! 5. Disallowed binary hash (`rm_digest`) with valid VM `launch_measurement` rejected with `BINARY_NOT_ALLOWED`.
//! 6. Stale or non-canonical Outbe `block_hash` rejected with `INVALID_BLOCK_CHALLENGE`.
//! 7. Mid-session revocation of binary hash blocks further operations on the live TLS session.
//! 8. Anti-rollback `serving_blocked` flag blocks both new handshakes and live sessions.

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::net::TcpListener;

use fp_client::tls_auth::{
    BdpAttestationBundle, SessionResponse, TlsAuthClientError, TlsAuthSession,
};
use fp_core::attestation::{compute_report_data, sign_session_pop};
use fp_core::enclave::enclave_public_key;
use fp_core::snp::test_fixture::SnpTestPki;
use fp_core::snp::{SnpGuestPolicy, SnpPolicyRequirements, SnpTcbVersion, SNP_MEASUREMENT_LEN};
use fp_grpc::tls_auth::{
    BinaryAdmissionPolicy, BlockChallengeError, ClientSessionAuth, FsSessionAuthorizer,
    SessionAuthError,
};
use fp_grpc::RegistryUnavailable;

const CHAIN_ID: u64 = 9991;
const FRESH_HEIGHT: u64 = 10_000;
const FRESH_HASH: [u8; 32] = [0x42; 32];
const STALE_HEIGHT: u64 = 5_000;
const STALE_HASH: [u8; 32] = [0x43; 32];
const ALLOWED_MEAS: [u8; SNP_MEASUREMENT_LEN] = [0xAA; SNP_MEASUREMENT_LEN];
const ALLOWED_BIN: [u8; 32] = [0x11; 32];
const DISALLOWED_BIN: [u8; 32] = [0x22; 32];
const ENCLAVE_SEED: [u8; 32] = [0x5A; 32];
const ATTESTER: [u8; 20] = [0xA7; 20];

struct MockAdmission {
    allowed_pairs: RwLock<HashSet<([u8; SNP_MEASUREMENT_LEN], [u8; 32])>>,
    finalized_height: u64,
    max_block_age: u64,
}

impl MockAdmission {
    fn new() -> Arc<Self> {
        let mut allowed = HashSet::new();
        allowed.insert((ALLOWED_MEAS, ALLOWED_BIN));
        Arc::new(Self {
            allowed_pairs: RwLock::new(allowed),
            finalized_height: FRESH_HEIGHT,
            max_block_age: 100,
        })
    }

    fn revoke(&self, meas: [u8; SNP_MEASUREMENT_LEN], bin: [u8; 32]) {
        self.allowed_pairs.write().unwrap().remove(&(meas, bin));
    }
}

impl BinaryAdmissionPolicy for MockAdmission {
    fn is_binary_allowed<'a>(
        &'a self,
        measurement: &'a [u8; SNP_MEASUREMENT_LEN],
        binary_hash: &'a [u8; 32],
    ) -> Pin<Box<dyn Future<Output = Result<bool, RegistryUnavailable>> + Send + 'a>> {
        let ok = self
            .allowed_pairs
            .read()
            .unwrap()
            .contains(&(*measurement, *binary_hash));
        Box::pin(std::future::ready(Ok(ok)))
    }

    fn verify_outbe_block<'a>(
        &'a self,
        chain_id: u64,
        block_height: u64,
        block_hash: &'a [u8; 32],
    ) -> Pin<Box<dyn Future<Output = Result<(), BlockChallengeError>> + Send + 'a>> {
        let res = if chain_id != CHAIN_ID {
            Err(BlockChallengeError::ChainIdMismatch {
                expected: CHAIN_ID,
                actual: chain_id,
            })
        } else if self.finalized_height.saturating_sub(block_height) > self.max_block_age {
            Err(BlockChallengeError::StaleOrNotFinalized(format!(
                "block {block_height} older than max age {}",
                self.max_block_age
            )))
        } else if block_height == FRESH_HEIGHT && *block_hash == FRESH_HASH {
            Ok(())
        } else {
            Err(BlockChallengeError::NonCanonicalBlockHash {
                height: block_height,
            })
        };
        Box::pin(std::future::ready(res))
    }
}

fn make_bundle(
    pki: &SnpTestPki,
    measurement: [u8; SNP_MEASUREMENT_LEN],
    rm_digest: [u8; 32],
    block_height: u64,
    block_hash: [u8; 32],
) -> BdpAttestationBundle {
    let enclave_pk = enclave_public_key(&ENCLAVE_SEED);
    let report_data =
        compute_report_data(CHAIN_ID, block_height, &block_hash, &enclave_pk, &rm_digest);
    let tcb = SnpTcbVersion {
        boot_loader: 3,
        tee: 0,
        snp: 14,
        microcode: 209,
    };
    let snp_report = pki.sign_report(measurement, report_data, SnpGuestPolicy(0), tcb, 0);
    BdpAttestationBundle {
        snp_report,
        ark_der: pki.ark_der.clone(),
        ask_der: pki.ask_der.clone(),
        vcek_der: pki.vcek_der.clone(),
        chain_id: CHAIN_ID,
        block_height,
        block_hash,
        enclave_sk_seed: ENCLAVE_SEED,
        enclave_pk,
        rm_digest,
        attester: ATTESTER,
    }
}

async fn spawn_fs_node(
    node_seed: [u8; 32],
    trusted_ark: Vec<u8>,
    admission: Arc<MockAdmission>,
    serving_blocked: Arc<AtomicBool>,
) -> (std::net::SocketAddr, Arc<FsSessionAuthorizer>) {
    let authz = FsSessionAuthorizer::new(
        &node_seed,
        CHAIN_ID,
        Some(trusted_ark),
        SnpPolicyRequirements::default(),
        admission,
        Duration::from_secs(60),
        serving_blocked,
    )
    .expect("build authorizer");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(authz.clone().serve_listener(listener));
    (addr, authz)
}

#[tokio::test]
async fn tls13_mutual_auth_happy_path_and_portable_snp_reuse_across_nodes() {
    let pki = SnpTestPki::generate();
    let admission = MockAdmission::new();
    let blocked = Arc::new(AtomicBool::new(false));

    let (addr1, node1) = spawn_fs_node(
        [0x01; 32],
        pki.ark_der.clone(),
        admission.clone(),
        blocked.clone(),
    )
    .await;
    let (addr2, node2) =
        spawn_fs_node([0x02; 32], pki.ark_der.clone(), admission.clone(), blocked).await;

    let mut committee_set = HashSet::new();
    committee_set.insert(node1.fs_node_pk());
    committee_set.insert(node2.fs_node_pk());
    let committee = Arc::new(RwLock::new(committee_set));

    // One portable SNP attestation bundle reused against TWO distinct FS nodes.
    let bundle = make_bundle(&pki, ALLOWED_MEAS, ALLOWED_BIN, FRESH_HEIGHT, FRESH_HASH);

    let mut s1 = TlsAuthSession::connect(addr1, committee.clone(), &bundle)
        .await
        .expect("connect node 1");
    assert_eq!(s1.fs_node_pk(), node1.fs_node_pk());
    assert_eq!(
        s1.ping().await.expect("ping 1"),
        SessionResponse::Pong {
            enclave_pk: bundle.enclave_pk,
            fs_node_pk: node1.fs_node_pk(),
        }
    );
    assert_eq!(
        s1.send_signed_payload(b"claim-batch-payload".to_vec())
            .await
            .expect("payload 1"),
        SessionResponse::PayloadAccepted { payload_len: 19 }
    );

    let mut s2 = TlsAuthSession::connect(addr2, committee, &bundle)
        .await
        .expect("connect node 2 with same portable SNP report");
    assert_eq!(s2.fs_node_pk(), node2.fs_node_pk());
    assert_ne!(
        s1.tls_exporter(),
        s2.tls_exporter(),
        "each TLS 1.3 session has a unique RFC 8446 exporter"
    );
    assert_eq!(
        s2.ping().await.expect("ping 2"),
        SessionResponse::Pong {
            enclave_pk: bundle.enclave_pk,
            fs_node_pk: node2.fs_node_pk(),
        }
    );

    // Mid-session revocation blocks further operations on the already-open session.
    admission.revoke(ALLOWED_MEAS, ALLOWED_BIN);
    let revoked_resp = s1.ping().await.expect("wire ok");
    assert!(matches!(
        revoked_resp,
        SessionResponse::Error { ref code, .. } if code == "BINARY_NOT_ALLOWED"
    ));
}

#[tokio::test]
async fn tls13_rejects_foreign_fs_node_pk_mitm_exporter_disallowed_binary_stale_block_and_rollback()
{
    let pki = SnpTestPki::generate();
    let admission = MockAdmission::new();
    let blocked = Arc::new(AtomicBool::new(false));
    let (addr, node) = spawn_fs_node(
        [0x09; 32],
        pki.ark_der.clone(),
        admission.clone(),
        blocked.clone(),
    )
    .await;

    let bundle_ok = make_bundle(&pki, ALLOWED_MEAS, ALLOWED_BIN, FRESH_HEIGHT, FRESH_HASH);

    // 1. Foreign fs_node_pk (committee does NOT contain node.fs_node_pk()) => TLS handshake fails!
    let wrong_committee = Arc::new(RwLock::new(HashSet::from([[0xFFu8; 32]])));
    let err = TlsAuthSession::connect(addr, wrong_committee, &bundle_ok)
        .await
        .err()
        .expect("foreign fs_node_pk must fail TLS handshake");
    assert!(
        matches!(err, TlsAuthClientError::TlsHandshake(_)),
        "expected TlsHandshake error, got {err:?}"
    );

    let good_committee = Arc::new(RwLock::new(HashSet::from([node.fs_node_pk()])));

    // 2. MITM / substituted tls_exporter => server rejects PoP!
    let err = TlsAuthSession::connect_with_exporter_override(
        addr,
        good_committee.clone(),
        &bundle_ok,
        Some([0xDE; 32]),
    )
    .await
    .err()
    .expect("MITM exporter must be rejected");
    assert!(
        matches!(
            err,
            TlsAuthClientError::AuthRejected { ref code, .. } if code == "INVALID_POP_SIGNATURE"
        ),
        "expected INVALID_POP_SIGNATURE, got {err:?}"
    );

    // 3. Disallowed binary hash with valid VM launch_measurement => BINARY_NOT_ALLOWED!
    let bundle_bad_bin = make_bundle(&pki, ALLOWED_MEAS, DISALLOWED_BIN, FRESH_HEIGHT, FRESH_HASH);
    let err = TlsAuthSession::connect(addr, good_committee.clone(), &bundle_bad_bin)
        .await
        .err()
        .expect("disallowed binary hash must be rejected");
    assert!(
        matches!(
            err,
            TlsAuthClientError::AuthRejected { ref code, .. } if code == "BINARY_NOT_ALLOWED"
        ),
        "expected BINARY_NOT_ALLOWED, got {err:?}"
    );

    // 4. Stale Outbe block_hash => INVALID_BLOCK_CHALLENGE!
    let bundle_stale = make_bundle(&pki, ALLOWED_MEAS, ALLOWED_BIN, STALE_HEIGHT, STALE_HASH);
    let err = TlsAuthSession::connect(addr, good_committee.clone(), &bundle_stale)
        .await
        .err()
        .expect("stale Outbe block must be rejected");
    assert!(
        matches!(
            err,
            TlsAuthClientError::AuthRejected { ref code, .. } if code == "INVALID_BLOCK_CHALLENGE"
        ),
        "expected INVALID_BLOCK_CHALLENGE, got {err:?}"
    );

    // 5. Replayed fs_nonce => InvalidOrReplayedNonce!
    let nonce = node.issue_nonce();
    let exporter = [0x77u8; 32];
    let pop = sign_session_pop(
        &ENCLAVE_SEED,
        &node.fs_node_pk(),
        &nonce,
        &exporter,
        &bundle_ok.snp_report,
    );
    let auth_msg = ClientSessionAuth {
        snp_report: bundle_ok.snp_report.clone(),
        ark_der: bundle_ok.ark_der.clone(),
        ask_der: bundle_ok.ask_der.clone(),
        vcek_der: bundle_ok.vcek_der.clone(),
        chain_id: bundle_ok.chain_id,
        block_height: bundle_ok.block_height,
        block_hash: bundle_ok.block_hash,
        enclave_pk: bundle_ok.enclave_pk,
        rm_digest: bundle_ok.rm_digest,
        attester: bundle_ok.attester,
        pop_sig: pop.to_vec(),
    };
    node.authorize_session(&nonce, &exporter, &auth_msg)
        .await
        .expect("first use of fs_nonce succeeds");
    assert_eq!(
        node.authorize_session(&nonce, &exporter, &auth_msg).await,
        Err(SessionAuthError::InvalidOrReplayedNonce),
        "second use of same fs_nonce must be rejected as replay"
    );

    // 6. Anti-rollback serving_blocked => SERVING_BLOCKED!
    blocked.store(true, Ordering::Release);
    let err = TlsAuthSession::connect(addr, good_committee, &bundle_ok)
        .await
        .err()
        .expect("blocked node must reject new sessions");
    assert!(
        matches!(
            err,
            TlsAuthClientError::AuthRejected { ref code, .. } if code == "SERVING_BLOCKED"
        ),
        "expected SERVING_BLOCKED, got {err:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls13_accepted_transitions_to_http2_grpc_and_enforces_revocation_and_prelude() {
    use fp_canonical::{canonical, Direction};
    use fp_client::tls_auth::{CommitteeCertVerifier, TlsAuthGrpcClient, TlsAuthGrpcConnector};
    use fp_client::v2;
    use fp_core::epoch_entry::{g2_to_eip2537, EpochEntry};
    use fp_core::oprf::{blind_batch, decode_points, unblind_finalize};
    use fp_core::{fr_to_be32, FpSuite as _, PsoFpV1};
    use fp_grpc::grpc::health::v1::health_check_response::ServingStatus;
    use fp_grpc::grpc::health::v1::HealthCheckRequest;
    use fp_grpc::health::OVERALL;
    use fp_grpc::tls_auth::{build_grpc_service, ServerChallenge};
    use fp_grpc::{
        BdpEnclaveRegistry, DedupBackend, DedupBackendError, EnclaveStatus, FingerprintService,
        HandleCertificate, HealthReporter, LookupFuture, OprfBackend, OprfBackendError,
        SignedEpochEntry,
    };
    use fp_state::management::dkg::LocalCommittee;
    use fp_types::dedup::{ClaimCheck, ClaimEntry, ClaimOutcome, ClaimStatus, LoaderContext};
    use pilota::{Bytes, FastStr};
    use rand::rngs::StdRng;
    use rand::SeedableRng;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio_rustls::TlsConnector;

    const EPOCH_V1: u32 = 2907;
    const SECS_V1: u64 = 20_354 * 86_400;

    struct TestOprf {
        oprf_secret: fp_core::Scalar,
    }

    impl OprfBackend for TestOprf {
        async fn fingerprint_batch(
            &self,
            epoch: u32,
            _preimages: Vec<Vec<u8>>,
        ) -> Result<Vec<ark_bn254::Fr>, OprfBackendError> {
            Err(OprfBackendError::UnknownEpoch { epoch })
        }

        async fn evaluate_blinded(
            &self,
            epoch: u32,
            blinded: Vec<fp_core::Point<PsoFpV1>>,
        ) -> Result<Vec<fp_core::Point<PsoFpV1>>, OprfBackendError> {
            if epoch != EPOCH_V1 {
                return Err(OprfBackendError::UnknownEpoch { epoch });
            }
            let sk = &self.oprf_secret;
            Ok(blinded.into_iter().map(|b| b * sk).collect())
        }

        async fn sign_seal_handle(
            &self,
            _ctx: [u8; 32],
            _pool_epoch: u32,
            _seal_id: [u8; 32],
            _message: Vec<u8>,
        ) -> Result<HandleCertificate, OprfBackendError> {
            unreachable!()
        }
    }

    struct TestDedup {
        entry: SignedEpochEntry,
    }

    impl DedupBackend for TestDedup {
        async fn claim_refusal(&self, _: u32) -> Result<ClaimCheck, DedupBackendError> {
            Ok(ClaimCheck::Claimable)
        }

        async fn claim(
            &self,
            _: u32,
            entries: Vec<ClaimEntry>,
        ) -> Result<Vec<ClaimOutcome>, DedupBackendError> {
            Ok(entries
                .into_iter()
                .map(|e| ClaimOutcome {
                    f: e.f,
                    status: ClaimStatus::Claimed,
                })
                .collect())
        }

        async fn seal(
            &self,
            _: LoaderContext,
            _: u32,
            _: u64,
            _: [u8; 32],
            _: [u8; 20],
            _: [u8; 32],
        ) -> Result<fp_types::dedup::SealHandle, DedupBackendError> {
            unreachable!()
        }

        async fn certify(
            &self,
            _: LoaderContext,
            _: u32,
            _: [u8; 32],
            _: [u8; 96],
            _: [u8; 48],
        ) -> Result<fp_types::dedup::SealHandle, DedupBackendError> {
            unreachable!()
        }

        async fn get_sealed_batch(
            &self,
            _: LoaderContext,
            _: u32,
            _: Option<[u8; 32]>,
        ) -> Result<Option<fp_types::dedup::SealRecord>, DedupBackendError> {
            Ok(None)
        }

        async fn get_epoch(
            &self,
            epoch: u32,
        ) -> Result<Option<SignedEpochEntry>, DedupBackendError> {
            Ok((epoch == EPOCH_V1).then(|| self.entry.clone()))
        }
    }

    struct TestBdpEnclaveRegistry {
        enclave_pk: [u8; 32],
    }

    impl BdpEnclaveRegistry for TestBdpEnclaveRegistry {
        fn lookup<'a>(&'a self, enclave_pk: &'a [u8; 32]) -> LookupFuture<'a> {
            let known = *enclave_pk == self.enclave_pk;
            Box::pin(async move {
                Ok(if known {
                    EnclaveStatus::Active { attester: ATTESTER }
                } else {
                    EnclaveStatus::Unknown
                })
            })
        }
    }

    let mut rng = StdRng::seed_from_u64(0x5e);
    let oprf_secret = <fp_core::Scalar as commonware_math::algebra::Random>::random(&mut rng);
    let dealt = LocalCommittee::<PsoFpV1>::generate(&mut rng, b"fp-grpc-tls-h2", 7)
        .unwrap()
        .dealt_key();
    let pk_att: [u8; 96] = PsoFpV1::compress_key(dealt.att_sharing.public())
        .try_into()
        .unwrap();
    let entry = EpochEntry::new(
        EPOCH_V1,
        g2_to_eip2537(&pk_att).unwrap(),
        PsoFpV1::DST_SEAL.to_vec(),
        20_260_910,
        [0x11; 32],
        [0x22; 32],
    )
    .unwrap();
    let sig_prev: [u8; 48] = PsoFpV1::compress(&PsoFpV1::handle_point(b"prev-sig"))
        .try_into()
        .unwrap();
    let signed_entry = SignedEpochEntry {
        entry,
        sig_prev: Some(sig_prev),
    };

    let enclave_pk = enclave_public_key(&ENCLAVE_SEED);
    let fingerprint = FingerprintService::new(
        TestOprf { oprf_secret },
        TestDedup {
            entry: signed_entry,
        },
    )
    .with_bdp_enclave_registry(TestBdpEnclaveRegistry { enclave_pk });
    let health = HealthReporter::full();
    health.set(OVERALL, true);

    let pki = SnpTestPki::generate();
    let admission = MockAdmission::new();
    let blocked = Arc::new(AtomicBool::new(false));
    let grpc_service = build_grpc_service(fingerprint, health);
    let authz = FsSessionAuthorizer::new_with_grpc(
        &[0x31; 32],
        CHAIN_ID,
        Some(pki.ark_der.clone()),
        SnpPolicyRequirements::default(),
        admission.clone(),
        Duration::from_secs(60),
        blocked.clone(),
        grpc_service,
    )
    .expect("build authorizer with gRPC");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(authz.clone().serve_listener(listener));

    let committee = Arc::new(RwLock::new(HashSet::from([authz.fs_node_pk()])));
    let bundle = make_bundle(&pki, ALLOWED_MEAS, ALLOWED_BIN, FRESH_HEIGHT, FRESH_HASH);

    // 1. Connect via TlsAuthGrpcConnector (TLS 1.3 -> SNP/PoP prelude -> Accepted -> HTTP/2 gRPC).
    let connector = TlsAuthGrpcConnector::new(committee.clone(), bundle.clone());
    let grpc = connector
        .connect(addr)
        .await
        .expect("connect TLS+HTTP/2 gRPC");
    assert_eq!(grpc.fs_node_pk(), authz.fs_node_pk());
    assert_eq!(grpc.enclave_pk(), enclave_pk);

    // 2. Call grpc.health.v1.Health/Check over the same TLS 1.3 stream.
    let hc = grpc
        .health_check(HealthCheckRequest {
            service: FastStr::new(OVERALL),
        })
        .await
        .expect("health check over TLS+HTTP/2");
    assert_eq!(hc.status, ServingStatus::SERVING);

    // 3. Call FingerprintService.GetEpoch over the same HTTP/2 connection.
    let epoch_resp = grpc
        .get_epoch(v2::GetEpochRequest {
            epoch: EPOCH_V1,
            _unknown_fields: Default::default(),
        })
        .await
        .expect("GetEpoch over TLS+HTTP/2");
    let returned_entry = epoch_resp.entry.expect("epoch entry present");
    assert_eq!(returned_entry.epoch, EPOCH_V1);

    // 4. Call EvaluationService.EvaluateBlinded + FingerprintService.ClaimBatch over the same HTTP/2 connection.
    let pre = canonical("dbc:GB:NWBK", 826, 12, 0, Direction::Debit, SECS_V1).unwrap();
    let (blinded, rhos) = blind_batch(&[pre]);
    let points: Vec<[u8; fp_core::BLINDED_POINT_LEN]> = blinded
        .iter()
        .map(|b| PsoFpV1::compress(b).try_into().unwrap())
        .collect();
    let eval_msg = fp_core::evaluate_page_message(7, &ATTESTER, EPOCH_V1, points.iter());
    let eval_sig = fp_core::enclave::sign_as_enclave(&ENCLAVE_SEED, &eval_msg);

    let eval_resp = grpc
        .evaluate_blinded(v2::EvaluateBlindedRequest {
            outbe_chain_id: 7,
            fs_epoch: EPOCH_V1,
            blinded: points.iter().map(|p| Bytes::copy_from_slice(p)).collect(),
            attester: Bytes::copy_from_slice(&ATTESTER),
            enclave_pk: Bytes::copy_from_slice(&enclave_pk),
            page_sig: Bytes::copy_from_slice(&eval_sig),
            _unknown_fields: Default::default(),
        })
        .await
        .expect("EvaluateBlinded over TLS+HTTP/2");
    assert_eq!(
        eval_resp.refusal,
        v2::EpochRefusal::EPOCH_REFUSAL_UNSPECIFIED
    );
    let evaluated = decode_points(&eval_resp.evaluated).expect("valid evaluated points");
    let fps = unblind_finalize(&evaluated, &rhos).expect("unblind_finalize");
    let f = fr_to_be32(&fps[0]);

    let ctx = [0x33u8; 32];
    let claim_msg = fp_core::fingerprint_claim_message(
        7,
        &ATTESTER,
        &ctx,
        EPOCH_V1,
        std::iter::once(("tx-1", &f)),
    );
    let claim_sig = fp_core::enclave::sign_as_enclave(&ENCLAVE_SEED, &claim_msg);
    let claim_resp = grpc
        .claim_batch(v2::ClaimBatchRequest {
            outbe_chain_id: 7,
            loader_context: Bytes::copy_from_slice(&ctx),
            fs_epoch: EPOCH_V1,
            items: vec![v2::claim_batch_request::Item {
                item_id: FastStr::new("tx-1"),
                fingerprint: Bytes::copy_from_slice(&f),
            }],
            attester: Bytes::copy_from_slice(&ATTESTER),
            enclave_pk: Bytes::copy_from_slice(&enclave_pk),
            claim_sig: Bytes::copy_from_slice(&claim_sig),
            _unknown_fields: Default::default(),
        })
        .await
        .expect("ClaimBatch over TLS+HTTP/2");
    assert_eq!(claim_resp.results.len(), 1);
    assert_eq!(claim_resp.results[0].item_id, "tx-1");

    // 5. Reconnecting via TlsAuthGrpcConnector reuses the portable SNP bundle with a new exporter.
    let grpc2 = TlsAuthGrpcClient::connect(addr, committee.clone(), &bundle)
        .await
        .expect("second TLS+HTTP/2 connection with same portable bundle");
    assert_ne!(grpc.tls_exporter(), grpc2.tls_exporter());
    let _ = grpc2
        .get_epoch(v2::GetEpochRequest {
            epoch: EPOCH_V1,
            _unknown_fields: Default::default(),
        })
        .await
        .expect("GetEpoch on second connection");

    // 6. Attempt to send raw `PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n` WITHOUT completing SNP/PoP prelude
    //    => server rejects the oversized frame length (`b"PRI "`) and closes the connection!
    {
        let verifier = CommitteeCertVerifier::new(committee.clone());
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let client_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let server_name = rustls::pki_types::ServerName::try_from("outbe-fs.local").unwrap();
        let mut raw_tls = TlsConnector::from(Arc::new(client_cfg))
            .connect(server_name, tcp)
            .await
            .unwrap();
        // Server sends ServerChallenge first; read it, then try to bypass auth with HTTP/2 preface.
        let _challenge: ServerChallenge = fp_grpc::tls_auth::read_frame(&mut raw_tls)
            .await
            .expect("server challenge");
        raw_tls
            .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            .await
            .unwrap();
        raw_tls.flush().await.unwrap();

        // Server must close the connection (EOF or error) without sending HTTP/2 SETTINGS.
        let mut probe = [0u8; 16];
        let res = raw_tls.read(&mut probe).await;
        assert!(
            matches!(res, Ok(0) | Err(_)),
            "expected connection close when skipping SNP/PoP prelude, got {res:?}"
        );
    }

    // 7. Mid-session anti-rollback block refuses further gRPC calls on the already-open HTTP/2 stream.
    blocked.store(true, Ordering::Release);
    let err = grpc
        .get_epoch(v2::GetEpochRequest {
            epoch: EPOCH_V1,
            _unknown_fields: Default::default(),
        })
        .await
        .expect_err("anti-rollback must block open HTTP/2 gRPC session");
    assert_eq!(err.code(), volo_grpc::Code::Unavailable);
    blocked.store(false, Ordering::Release);

    // 8. Mid-session revocation of (measurement, binary_hash) refuses further gRPC calls on the
    //    already-open HTTP/2 stream with PERMISSION_DENIED!
    admission.revoke(ALLOWED_MEAS, ALLOWED_BIN);
    let err = grpc
        .get_epoch(v2::GetEpochRequest {
            epoch: EPOCH_V1,
            _unknown_fields: Default::default(),
        })
        .await
        .expect_err("revoked binary must fail on open HTTP/2 gRPC session");
    assert_eq!(err.code(), volo_grpc::Code::PermissionDenied);
}
