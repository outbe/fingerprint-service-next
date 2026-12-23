//! Full-stack e2e test wiring `fp-bin::outbe_tls` + `OutbeContractsClient` (mock Outbe JSON-RPC
//! serving `BdpEnclaveRegistry`, `FsCommitteeRegistry`, `FsSnapshot`, and finalized blocks)
//! + `SnapshotStore` (62h/10m Merkle checkpoints & anti-rollback) + TLS 1.3 `FsSessionAuthorizer`
//! + `fp-client::tls_auth::TlsAuthSession`.

use std::collections::HashMap;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, RwLock};

use serde_json::{json, Value};
use sha3::{Digest, Keccak256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use fp_bin::outbe_tls::{
    build_outbe_client, build_tls_authorizer, is_rollback_error, sync_and_verify_anti_rollback,
};
use fp_client::tls_auth::{
    BdpAttestationBundle, SessionResponse, TlsAuthClientError, TlsAuthSession,
};
use fp_config::OutbeConfig;
use fp_core::attestation::compute_report_data;
use fp_core::enclave::enclave_public_key;
use fp_core::snp::test_fixture::SnpTestPki;
use fp_core::snp::{SnpGuestPolicy, SnpPolicyRequirements, SnpTcbVersion, SNP_MEASUREMENT_LEN};
use fp_state::snapshot::{SnapshotStore, SNAPSHOT_WINDOW_SECS};

fn sel(sig: &str) -> [u8; 4] {
    let h = Keccak256::digest(sig.as_bytes());
    [h[0], h[1], h[2], h[3]]
}

struct MockOutbe {
    chain_id: u64,
    finalized_height: u64,
    blocks: HashMap<u64, ([u8; 32], u64)>,
    binary_statuses: HashMap<([u8; 48], [u8; 32]), u8>,
    committee_members: Vec<[u8; 32]>,
    latest_checkpoint: (u64, [u8; 32], u64),
}

async fn spawn_mock_outbe(state: Arc<Mutex<MockOutbe>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let state = state.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let n = match sock.read(&mut buf).await {
                    Ok(n) if n > 0 => n,
                    _ => return,
                };
                let req_str = String::from_utf8_lossy(&buf[..n]);
                let body = req_str.split("\r\n\r\n").nth(1).unwrap_or("");
                let req: Value = serde_json::from_str(body).unwrap_or(json!({}));
                let id = req.get("id").cloned().unwrap_or(json!(1));
                let method = req.get("method").and_then(Value::as_str).unwrap_or("");
                let params = req.get("params").and_then(Value::as_array);

                let result = {
                    let st = state.lock().unwrap();
                    match method {
                        "eth_chainId" => json!(format!("{:#x}", st.chain_id)),
                        "eth_getBlockByNumber" => {
                            let tag = params
                                .and_then(|p| p.first())
                                .and_then(Value::as_str)
                                .unwrap_or("finalized");
                            let height = if tag == "finalized" {
                                Some(st.finalized_height)
                            } else {
                                tag.strip_prefix("0x")
                                    .and_then(|h| u64::from_str_radix(h, 16).ok())
                            };
                            match height.and_then(|h| st.blocks.get(&h).map(|v| (h, *v))) {
                                Some((h, (hash, ts))) => json!({
                                    "number": format!("{h:#x}"),
                                    "hash": format!("0x{}", hex::encode(hash)),
                                    "timestamp": format!("{ts:#x}"),
                                }),
                                None => Value::Null,
                            }
                        }
                        "eth_call" => {
                            let data_hex = params
                                .and_then(|p| p.first())
                                .and_then(|obj| obj.get("data"))
                                .and_then(Value::as_str)
                                .unwrap_or("0x");
                            let data =
                                hex::decode(data_hex.trim_start_matches("0x")).unwrap_or_default();
                            let s: [u8; 4] = data.get(..4).unwrap_or(&[0; 4]).try_into().unwrap();
                            if s == sel("binaryHashStatus(uint8,bytes,bytes32)") {
                                let mut binary_hash = [0u8; 32];
                                binary_hash.copy_from_slice(&data[4 + 64..4 + 96]);
                                let mut meas = [0u8; 48];
                                meas.copy_from_slice(&data[4 + 128..4 + 176]);
                                let status =
                                    *st.binary_statuses.get(&(meas, binary_hash)).unwrap_or(&0);
                                let mut word = [0u8; 32];
                                word[31] = status;
                                json!(format!("0x{}", hex::encode(word)))
                            } else if s == sel("fsCommitteeRevision()") {
                                let mut word = [0u8; 32];
                                word[31] = 1;
                                json!(format!("0x{}", hex::encode(word)))
                            } else if s == sel("fsCommitteeMembers()") {
                                let mut out = Vec::new();
                                let mut off = [0u8; 32];
                                off[31] = 0x20;
                                let mut len = [0u8; 32];
                                len[24..32].copy_from_slice(
                                    &(st.committee_members.len() as u64).to_be_bytes(),
                                );
                                out.extend_from_slice(&off);
                                out.extend_from_slice(&len);
                                for m in &st.committee_members {
                                    out.extend_from_slice(m);
                                }
                                json!(format!("0x{}", hex::encode(out)))
                            } else if s == sel("lastFsCheckpoint()") {
                                let mut out = [0u8; 96];
                                out[24..32].copy_from_slice(&st.latest_checkpoint.0.to_be_bytes());
                                out[32..64].copy_from_slice(&st.latest_checkpoint.1);
                                out[88..96].copy_from_slice(&st.latest_checkpoint.2.to_be_bytes());
                                json!(format!("0x{}", hex::encode(out)))
                            } else {
                                json!("0x")
                            }
                        }
                        _ => Value::Null,
                    }
                };
                let resp_body = serde_json::to_vec(&json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": result,
                }))
                .unwrap();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&resp_body).await;
            });
        }
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn full_stack_outbe_contracts_tls13_and_anti_rollback_enforcement() {
    let pki = SnpTestPki::generate();
    let node_seed = [0x33u8; 32];
    let node_pk = enclave_public_key(&node_seed);
    let enclave_seed = [0x44u8; 32];
    let enclave_pk = enclave_public_key(&enclave_seed);
    let meas = [0xAAu8; SNP_MEASUREMENT_LEN];
    let bin_ok = [0x11u8; 32];
    let block_hash = [0x99u8; 32];
    let chain_id = 9991u64;

    let mut store = SnapshotStore::new();
    store
        .record_batch([0xC0; 32], [0xD0; 32], &[[0x01; 32], [0x02; 32]])
        .expect("record");
    let cp1 = store
        .finalize_window(1_700_000_000, |h| (h.to_vec(), vec![0xBB; 96]))
        .expect("cp1");

    let mut blocks = HashMap::new();
    blocks.insert(500, (block_hash, 1_700_000_000));
    let mut binary_statuses = HashMap::new();
    binary_statuses.insert((meas, bin_ok), 1);

    let mock_state = Arc::new(Mutex::new(MockOutbe {
        chain_id,
        finalized_height: 500,
        blocks,
        binary_statuses,
        committee_members: vec![node_pk],
        latest_checkpoint: (cp1.checkpoint.cp_seq, cp1.cp_hash, cp1.checkpoint.timestamp),
    }));
    let rpc_url = spawn_mock_outbe(mock_state.clone()).await;

    let outbe_cfg = OutbeConfig {
        rpc_url,
        chain_id,
        bdp_enclave_registry: "0x000000000000000000000000000000000000EE17".into(),
        committee_registry: "0x000000000000000000000000000000000000EE18".into(),
        snapshot_contract: "0x000000000000000000000000000000000000EE19".into(),
        max_block_age: 64,
        cache_secs: 1,
        max_stale_secs: 60,
    };
    let outbe_client = build_outbe_client(&outbe_cfg).expect("build outbe client");
    let serving_blocked = Arc::new(AtomicBool::new(false));

    // 1. Anti-rollback check passes when Outbe matches local checkpoint cp1.
    sync_and_verify_anti_rollback(&outbe_client, &mut store, &serving_blocked)
        .await
        .expect("matching checkpoint passes");

    // 2. Start TLS 1.3 authorizer wired directly to OutbeContractsClient.
    let authz = build_tls_authorizer(
        &outbe_cfg,
        outbe_client.clone(),
        &node_seed,
        Some(pki.ark_der.clone()),
        SnpPolicyRequirements::default(),
        serving_blocked.clone(),
    )
    .expect("build authorizer");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(authz.serve_listener(listener));

    // 3. Client fetches active committee from Outbe FsCommitteeRegistry and connects over TLS 1.3!
    let (_, active_members) = outbe_client
        .active_committee_members()
        .await
        .expect("committee");
    let committee = Arc::new(RwLock::new(active_members));

    let report_data = compute_report_data(chain_id, 500, &block_hash, &enclave_pk, &bin_ok);
    let snp_report = pki.sign_report(
        meas,
        report_data,
        SnpGuestPolicy(0),
        SnpTcbVersion {
            boot_loader: 3,
            tee: 0,
            snp: 14,
            microcode: 209,
        },
        0,
    );
    let bundle = BdpAttestationBundle {
        snp_report,
        ark_der: pki.ark_der.clone(),
        ask_der: pki.ask_der.clone(),
        vcek_der: pki.vcek_der.clone(),
        chain_id,
        block_height: 500,
        block_hash,
        enclave_sk_seed: enclave_seed,
        enclave_pk,
        rm_digest: bin_ok,
        attester: [0xA7; 20],
    };

    let mut session = TlsAuthSession::connect(addr, committee.clone(), &bundle)
        .await
        .expect("TLS 1.3 mutual auth succeeds against Outbe");
    assert_eq!(
        session.ping().await.expect("ping"),
        SessionResponse::Pong {
            enclave_pk,
            fs_node_pk: node_pk,
        }
    );

    // 4. Simulate Outbe FsSnapshot shadow-fork divergence (different checkpoint_hash at cp_seq 1)
    //    => anti-rollback trips serving_blocked and TLS 1.3 immediately refuses new connections!
    let _cp2 = store
        .finalize_window(1_700_000_000 + SNAPSHOT_WINDOW_SECS, |h| {
            (h.to_vec(), vec![0xBB; 96])
        })
        .expect("cp2");
    mock_state.lock().unwrap().latest_checkpoint = (1, [0xEE; 32], 1_700_000_000);

    let err = sync_and_verify_anti_rollback(&outbe_client, &mut store, &serving_blocked)
        .await
        .expect_err("shadow-fork must trigger rollback error");
    assert!(is_rollback_error(&err));

    let rejected = TlsAuthSession::connect(addr, committee, &bundle)
        .await
        .err()
        .expect("blocked node must reject TLS session");
    assert!(matches!(
        rejected,
        TlsAuthClientError::AuthRejected { ref code, .. } if code == "SERVING_BLOCKED"
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_stack_outbe_tls13_transitions_directly_into_http2_grpc() {
    use fp_bin::outbe_tls::build_tls_authorizer_with_grpc;
    use fp_client::tls_auth::TlsAuthGrpcClient;
    use fp_grpc::grpc::health::v1::health_check_response::ServingStatus;
    use fp_grpc::grpc::health::v1::HealthCheckRequest;
    use fp_grpc::health::OVERALL;
    use fp_grpc::{
        DedupBackend, DedupBackendError, FingerprintService, HandleCertificate, HealthReporter,
        OprfBackend, OprfBackendError, SignedEpochEntry,
    };
    use fp_types::dedup::{ClaimCheck, ClaimEntry, ClaimOutcome, LoaderContext};
    use pilota::FastStr;

    struct StubOprf;
    impl OprfBackend for StubOprf {
        async fn fingerprint_batch(
            &self,
            epoch: u32,
            _: Vec<Vec<u8>>,
        ) -> Result<Vec<ark_bn254::Fr>, OprfBackendError> {
            Err(OprfBackendError::UnknownEpoch { epoch })
        }
        async fn evaluate_blinded(
            &self,
            epoch: u32,
            _: Vec<fp_core::Point<fp_core::PsoFpV1>>,
        ) -> Result<Vec<fp_core::Point<fp_core::PsoFpV1>>, OprfBackendError> {
            Err(OprfBackendError::UnknownEpoch { epoch })
        }
        async fn sign_seal_handle(
            &self,
            _: [u8; 32],
            _: u32,
            _: [u8; 32],
            _: Vec<u8>,
        ) -> Result<HandleCertificate, OprfBackendError> {
            unreachable!()
        }
    }

    struct StubDedup;
    impl DedupBackend for StubDedup {
        async fn claim_refusal(&self, _: u32) -> Result<ClaimCheck, DedupBackendError> {
            Ok(ClaimCheck::Claimable)
        }
        async fn claim(
            &self,
            _: u32,
            _: Vec<ClaimEntry>,
        ) -> Result<Vec<ClaimOutcome>, DedupBackendError> {
            Ok(Vec::new())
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
        async fn get_epoch(&self, _: u32) -> Result<Option<SignedEpochEntry>, DedupBackendError> {
            Ok(None)
        }
    }

    let pki = SnpTestPki::generate();
    let node_seed = [0x55u8; 32];
    let node_pk = enclave_public_key(&node_seed);
    let enclave_seed = [0x66u8; 32];
    let enclave_pk = enclave_public_key(&enclave_seed);
    let meas = [0xBBu8; SNP_MEASUREMENT_LEN];
    let bin_ok = [0x22u8; 32];
    let block_hash = [0x88u8; 32];
    let chain_id = 9991u64;

    let mut blocks = HashMap::new();
    blocks.insert(600, (block_hash, 1_700_000_000));
    let mut binary_statuses = HashMap::new();
    binary_statuses.insert((meas, bin_ok), 1);

    let mock_state = Arc::new(Mutex::new(MockOutbe {
        chain_id,
        finalized_height: 600,
        blocks,
        binary_statuses,
        committee_members: vec![node_pk],
        latest_checkpoint: (0, [0u8; 32], 0),
    }));
    let rpc_url = spawn_mock_outbe(mock_state.clone()).await;

    let outbe_cfg = OutbeConfig {
        rpc_url,
        chain_id,
        bdp_enclave_registry: "0x000000000000000000000000000000000000EE17".into(),
        committee_registry: "0x000000000000000000000000000000000000EE18".into(),
        snapshot_contract: "0x000000000000000000000000000000000000EE19".into(),
        max_block_age: 64,
        cache_secs: 1,
        max_stale_secs: 60,
    };
    let outbe_client = build_outbe_client(&outbe_cfg).expect("build outbe client");
    let serving_blocked = Arc::new(AtomicBool::new(false));
    let health = HealthReporter::full();
    health.set(OVERALL, true);

    let authz = build_tls_authorizer_with_grpc(
        &outbe_cfg,
        outbe_client.clone(),
        &node_seed,
        Some(pki.ark_der.clone()),
        SnpPolicyRequirements::default(),
        serving_blocked,
        FingerprintService::new(StubOprf, StubDedup),
        health,
    )
    .expect("build authorizer with gRPC");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(authz.serve_listener(listener));

    let (_, active_members) = outbe_client
        .active_committee_members()
        .await
        .expect("committee");
    let committee = Arc::new(RwLock::new(active_members));

    let report_data = compute_report_data(chain_id, 600, &block_hash, &enclave_pk, &bin_ok);
    let snp_report = pki.sign_report(
        meas,
        report_data,
        SnpGuestPolicy(0),
        SnpTcbVersion {
            boot_loader: 3,
            tee: 0,
            snp: 14,
            microcode: 209,
        },
        0,
    );
    let bundle = BdpAttestationBundle {
        snp_report,
        ark_der: pki.ark_der.clone(),
        ask_der: pki.ask_der.clone(),
        vcek_der: pki.vcek_der.clone(),
        chain_id,
        block_height: 600,
        block_hash,
        enclave_sk_seed: enclave_seed,
        enclave_pk,
        rm_digest: bin_ok,
        attester: [0xA7; 20],
    };

    let grpc = TlsAuthGrpcClient::connect(addr, committee, &bundle)
        .await
        .expect("TLS 1.3 + HTTP/2 gRPC connect");
    let hc = grpc
        .health_check(HealthCheckRequest {
            service: FastStr::new(OVERALL),
        })
        .await
        .expect("Health/Check over Outbe TLS+HTTP/2");
    assert_eq!(hc.status, ServingStatus::SERVING);

    // GetEpoch reaches FingerprintService and returns NotFound for unknown epoch (proving gRPC dispatch).
    let err = grpc
        .get_epoch(fp_client::v2::GetEpochRequest {
            epoch: 9999,
            _unknown_fields: Default::default(),
        })
        .await
        .expect_err("unknown epoch");
    assert_eq!(err.code(), volo_grpc::Code::NotFound);

    // Revoke (meas, bin_ok) on mock Outbe and let the 1s cache expire => next gRPC call on the same
    // open HTTP/2 stream is rejected!
    mock_state
        .lock()
        .unwrap()
        .binary_statuses
        .insert((meas, bin_ok), 2);
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let err = grpc
        .health_check(HealthCheckRequest {
            service: FastStr::new(OVERALL),
        })
        .await
        .expect_err("revoked binary must be rejected on open HTTP/2 stream");
    assert_eq!(err.code(), volo_grpc::Code::PermissionDenied);
}
