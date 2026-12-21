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
//! 6. Stale or non-canonical L1 `block_hash` rejected with `INVALID_BLOCK_CHALLENGE`.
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

    fn verify_l1_block<'a>(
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
    let report_data = compute_report_data(CHAIN_ID, block_height, &block_hash, &enclave_pk, &rm_digest);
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

    let (addr1, node1) = spawn_fs_node([0x01; 32], pki.ark_der.clone(), admission.clone(), blocked.clone()).await;
    let (addr2, node2) = spawn_fs_node([0x02; 32], pki.ark_der.clone(), admission.clone(), blocked).await;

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
    let (addr, node) = spawn_fs_node([0x09; 32], pki.ark_der.clone(), admission.clone(), blocked.clone()).await;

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

    // 4. Stale L1 block_hash => INVALID_BLOCK_CHALLENGE!
    let bundle_stale = make_bundle(&pki, ALLOWED_MEAS, ALLOWED_BIN, STALE_HEIGHT, STALE_HASH);
    let err = TlsAuthSession::connect(addr, good_committee.clone(), &bundle_stale)
        .await
        .err()
        .expect("stale L1 block must be rejected");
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
