//! End-to-end integration tests for `OutbeContractsClient` against a mock Outbe JSON-RPC server:
//! `BdpEnclaveRegistry` (measurement + binary hash), `FsCommitteeRegistry`, `FsSnapshot`,
//! and finalized Outbe block challenge verification.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use sha3::{Digest, Keccak256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use fp_outbe::{BinaryHashStatus, OutbeCheckpointHead, OutbeContractsClient, OutbeOptions};

fn sel(sig: &str) -> [u8; 4] {
    let h = Keccak256::digest(sig.as_bytes());
    [h[0], h[1], h[2], h[3]]
}

struct MockOutbeState {
    chain_id: u64,
    finalized_height: u64,
    blocks: HashMap<u64, ([u8; 32], u64)>,
    binary_statuses: HashMap<([u8; 48], [u8; 32]), u8>,
    measurement_count: u64,
    committee_revision: u64,
    committee_members: Vec<[u8; 32]>,
    latest_checkpoint: (u64, [u8; 32], u64),
    window_root: [u8; 32],
}

async fn start_mock_outbe(state: Arc<Mutex<MockOutbeState>>) -> String {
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
                            let binary_status = sel("binaryHashStatus(uint8,bytes,bytes32)");
                            let binary_allowed = sel("binaryHashAllowed(uint8,bytes,bytes32)");
                            if s == binary_status || s == binary_allowed {
                                let mut binary_hash = [0u8; 32];
                                binary_hash.copy_from_slice(&data[4 + 64..4 + 96]);
                                let mut meas = [0u8; 48];
                                meas.copy_from_slice(&data[4 + 128..4 + 176]);
                                let status =
                                    *st.binary_statuses.get(&(meas, binary_hash)).unwrap_or(&0);
                                let value = if s == binary_status {
                                    status
                                } else {
                                    u8::from(status == 1)
                                };
                                json!(format!("0x{value:064x}"))
                            } else if s == sel("measurementAllowed(uint8,bytes)") {
                                let allowed = st
                                    .binary_statuses
                                    .keys()
                                    .any(|(measurement, _)| measurement == &data[100..148]);
                                json!(format!("0x{:064x}", u8::from(allowed)))
                            } else if s == sel("measurementCount()") {
                                json!(format!("0x{:064x}", st.measurement_count))
                            } else if s == sel("fsCommitteeMember(bytes32)") {
                                let key: [u8; 32] = data[4..36].try_into().unwrap();
                                json!(format!(
                                    "0x{:064x}",
                                    u8::from(st.committee_members.contains(&key))
                                ))
                            } else if s == sel("fsCommitteeRevision()") {
                                let mut word = [0u8; 32];
                                word[24..32].copy_from_slice(&st.committee_revision.to_be_bytes());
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
                            } else if s == sel("fsCheckpointRootValid(uint64,bytes32)") {
                                let sequence = u64::from_be_bytes(data[28..36].try_into().unwrap());
                                let valid = sequence == st.latest_checkpoint.0
                                    && data[36..68] == st.window_root;
                                json!(format!("0x{:064x}", u8::from(valid)))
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
async fn outbe_contracts_client_reads_enclave_committee_snapshot_and_blocks() {
    let meas = [0xAAu8; 48];
    let bin_ok = [0x11u8; 32];
    let bin_revoked = [0x22u8; 32];
    let bin_unknown = [0x33u8; 32];
    let node_1 = [0xA1u8; 32];
    let node_2 = [0xA2u8; 32];
    let rogue_node = [0xFFu8; 32];
    let cp_hash = [0x77u8; 32];
    let window_root = [0x88u8; 32];

    let mut blocks = HashMap::new();
    blocks.insert(100, ([0x10u8; 32], 1_700_000_000));
    blocks.insert(200, ([0x20u8; 32], 1_700_001_000));

    let mut binary_statuses = HashMap::new();
    binary_statuses.insert((meas, bin_ok), 1);
    binary_statuses.insert((meas, bin_revoked), 2);

    let state = Arc::new(Mutex::new(MockOutbeState {
        chain_id: 9991,
        finalized_height: 200,
        blocks,
        binary_statuses,
        measurement_count: 1,
        committee_revision: 5,
        committee_members: vec![node_1, node_2],
        latest_checkpoint: (42, cp_hash, 1_700_001_000),
        window_root,
    }));

    let rpc_url = start_mock_outbe(state.clone()).await;
    let mut opts = OutbeOptions::with_defaults(rpc_url);
    opts.cache_ttl = Duration::from_secs(1);
    let client = OutbeContractsClient::new(&opts).expect("client");

    // 1. Chain ID and BdpEnclaveRegistry binary status
    assert_eq!(client.chain_id().await.unwrap(), 9991);
    assert_eq!(
        client.get_binary_status(&meas, &bin_ok).await.unwrap(),
        BinaryHashStatus::Allowed
    );
    assert!(client.is_binary_allowed(&meas, &bin_ok).await.unwrap());
    assert_eq!(
        client.get_binary_status(&meas, &bin_revoked).await.unwrap(),
        BinaryHashStatus::Revoked
    );
    assert!(!client.is_binary_allowed(&meas, &bin_revoked).await.unwrap());
    assert_eq!(
        client.get_binary_status(&meas, &bin_unknown).await.unwrap(),
        BinaryHashStatus::Unknown
    );
    assert!(client
        .is_binary_allowed_direct(&meas, &bin_ok)
        .await
        .unwrap());
    assert!(!client
        .is_binary_allowed_direct(&meas, &bin_revoked)
        .await
        .unwrap());
    assert!(client.is_measurement_allowed(&meas).await.unwrap());
    assert!(!client.is_measurement_allowed(&[0; 48]).await.unwrap());
    assert_eq!(client.measurement_count().await.unwrap(), 1);
    state.lock().unwrap().measurement_count = u64::from(u32::MAX) + 1;
    assert!(matches!(
        client.measurement_count().await,
        Err(fp_outbe::OutbeError::Decode {
            method: "BdpEnclaveRegistry.measurementCount",
            ..
        })
    ));

    // 2. FsCommitteeRegistry
    let (revision, members) = client.active_committee_members().await.unwrap();
    assert_eq!(revision, 5);
    assert_eq!(members.len(), 2);
    assert!(client.is_active_committee_member(&node_1).await.unwrap());
    assert!(!client
        .is_active_committee_member(&rogue_node)
        .await
        .unwrap());
    assert!(client
        .is_active_committee_member_direct(&node_1)
        .await
        .unwrap());
    assert!(!client
        .is_active_committee_member_direct(&rogue_node)
        .await
        .unwrap());

    // 3. FsSnapshot lastFsCheckpoint
    assert_eq!(
        client.latest_snapshot_checkpoint().await.unwrap(),
        OutbeCheckpointHead {
            sequence: 42,
            checkpoint_hash: cp_hash,
            timestamp: 1_700_001_000,
        }
    );
    assert!(client
        .is_valid_snapshot_root(42, &window_root)
        .await
        .unwrap());
    assert!(!client
        .is_valid_snapshot_root(41, &window_root)
        .await
        .unwrap());
    assert!(!client.is_valid_snapshot_root(42, &cp_hash).await.unwrap());

    // 4. Outbe block challenge verification (canonical fresh vs stale vs wrong hash)
    let hdr = client
        .verify_block_challenge(200, &[0x20u8; 32], 50)
        .await
        .expect("fresh canonical block");
    assert_eq!(hdr.number, 200);

    assert!(
        client
            .verify_block_challenge(100, &[0x10u8; 32], 50)
            .await
            .is_err(),
        "stale block (age 100 > max 50) must be rejected"
    );
    assert!(
        client
            .verify_block_challenge(200, &[0x99u8; 32], 50)
            .await
            .is_err(),
        "non-canonical block hash must be rejected"
    );
}
