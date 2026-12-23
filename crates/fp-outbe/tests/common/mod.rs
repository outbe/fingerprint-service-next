//! The fake Outbe node both integration tests drive: a raw tokio TCP listener speaking just
//! enough HTTP/1.1 and JSON-RPC to answer `eth_getBlockByNumber("finalized")` and `eth_call`
//! of the three `BdpEnclaveRegistry` views.
//!
//! Deliberately hand-rolled rather than a test HTTP framework or a dev chain: the whole point
//! is to control the answer per request (a deployment, a revocation, an outage, an address
//! with no contract), and that is a `match` over the method and the selector — not a node. It
//! also keeps this crate's dev-dependency surface at what the crate already builds.

#![allow(dead_code)] // each test binary uses a subset of the helpers below

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use fp_outbe::{OutbeBdpEnclaveRegistry, OutbeBdpRegistryOptions, DEFAULT_BDP_ENCLAVE_REGISTRY};

/// One registered deployment, as the stub's `BdpEnclaveRegistry` holds it.
#[derive(Debug, Clone, Copy)]
pub struct Deployment {
    pub attester: [u8; 20],
    /// `DeploymentStatus`: 1 Active, 2 Retiring (0, None, is "not in the map").
    pub status: u8,
    /// What `isActive` answers.
    pub active: bool,
}

/// What the stub's chain looks like right now. Every field is swappable mid-test.
#[derive(Debug, Default)]
pub struct Chain {
    pub finalized: u64,
    pub deployments: HashMap<[u8; 32], Deployment>,
    /// `true` ⇒ every request is answered `HTTP 503` — an unreachable node.
    pub down: bool,
    /// `true` ⇒ `eth_call` answers `0x`, which is what an address holding no contract does.
    pub no_code: bool,
    /// The `(method, block param)` of every request answered, in order.
    pub calls: Vec<(String, Option<String>)>,
}

/// The fake Outbe node.
pub struct StubOutbe {
    addr: SocketAddr,
    pub chain: Arc<Mutex<Chain>>,
}

impl StubOutbe {
    /// Bind on an ephemeral loopback port and serve until the test ends.
    pub async fn spawn() -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind stub");
        let addr = listener.local_addr().expect("stub addr");
        let chain = Arc::new(Mutex::new(Chain {
            finalized: 100,
            ..Chain::default()
        }));
        let task_chain = chain.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let chain = task_chain.clone();
                tokio::spawn(async move { serve_connection(stream, chain).await });
            }
        });
        Self { addr, chain }
    }

    pub fn url(&self) -> String {
        format!("http://{}/", self.addr)
    }

    /// Register (or replace) a deployment under `enclave_pk`.
    pub fn register(&self, enclave_pk: [u8; 32], deployment: Deployment) {
        self.chain
            .lock()
            .unwrap()
            .deployments
            .insert(enclave_pk, deployment);
    }

    /// Revoke the deployment under `enclave_pk` (the contract clears the record).
    pub fn revoke(&self, enclave_pk: &[u8; 32]) {
        self.chain.lock().unwrap().deployments.remove(enclave_pk);
    }

    pub fn set_down(&self, down: bool) {
        self.chain.lock().unwrap().down = down;
    }

    /// How many requests have been answered.
    pub fn hits(&self) -> usize {
        self.chain.lock().unwrap().calls.len()
    }
}

/// One connection: read requests (headers + `Content-Length` body) until the peer closes,
/// answering each from the current [`Chain`]. reqwest keeps the connection alive, so this must
/// loop rather than answer once.
async fn serve_connection(mut stream: TcpStream, chain: Arc<Mutex<Chain>>) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let head_end = loop {
            if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break at + 4;
            }
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).to_ascii_lowercase();
        let length: usize = head
            .split("\r\n")
            .find_map(|line| line.strip_prefix("content-length:"))
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0);
        while buf.len() < head_end + length {
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
        let request: Value =
            serde_json::from_slice(&buf[head_end..head_end + length]).unwrap_or(Value::Null);
        buf.drain(..head_end + length);
        let (status, body) = answer(&chain, &request);
        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        if stream.write_all(response.as_bytes()).await.is_err() {
            return;
        }
    }
}

/// The JSON-RPC answer to one request.
fn answer(chain: &Mutex<Chain>, request: &Value) -> (&'static str, String) {
    let mut chain = chain.lock().unwrap();
    let method = request["method"].as_str().unwrap_or("").to_string();
    let id = request["id"].clone();
    let block = request["params"][1].as_str().map(str::to_string);
    chain.calls.push((method.clone(), block));
    if chain.down {
        return ("503 Service Unavailable", String::new());
    }
    let error = |code: i64, message: &str| {
        json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}}).to_string()
    };
    let result = match method.as_str() {
        "eth_getBlockByNumber" => json!({ "number": format!("{:#x}", chain.finalized) }),
        "eth_call" if chain.no_code => json!("0x"),
        "eth_call" => {
            let data = request["params"][0]["data"].as_str().unwrap_or("");
            let data = hex::decode(data.trim_start_matches("0x")).unwrap_or_default();
            let (selector, argument) = data.split_at(4.min(data.len()));
            let key: Option<[u8; 32]> = argument.try_into().ok();
            let deployment = key.and_then(|k| chain.deployments.get(&k).copied());
            let ret = match selector {
                [0x8f, 0xc7, 0xbd, 0xc6] => encode_deployment(deployment),
                [0x5c, 0x36, 0x90, 0x1c] => word(u64::from(deployment.is_some_and(|d| d.active))),
                [0x33, 0x2b, 0xff, 0x42] => word(chain.deployments.len() as u64),
                _ => return ("200 OK", error(3, "execution reverted")),
            };
            json!(format!("0x{}", hex::encode(ret)))
        }
        _ => return ("200 OK", error(-32601, "method not found")),
    };
    (
        "200 OK",
        json!({"jsonrpc":"2.0","id":id,"result":result}).to_string(),
    )
}

/// A big-endian ABI word holding `value`.
pub fn word(value: u64) -> Vec<u8> {
    let mut w = vec![0u8; 32];
    w[24..].copy_from_slice(&value.to_be_bytes());
    w
}

/// `getDeployment`'s return data: the dynamic `Deployment` tuple, with empty measurement and
/// chip arrays — all zero (status `None`) when there is no record, as the contract answers.
pub fn encode_deployment(deployment: Option<Deployment>) -> Vec<u8> {
    let (attester, status) = deployment.map_or(([0u8; 20], 0), |d| (d.attester, d.status));
    let mut out = word(0x20); // the tuple's offset
    out.extend_from_slice(&[0u8; 12]);
    out.extend_from_slice(&attester);
    for _ in 0..5 {
        // rmDigest, providerId, baseUrlHash, registeredAt, retiringUntil
        out.extend_from_slice(&word(0));
    }
    out.extend_from_slice(&word(u64::from(status)));
    out.extend_from_slice(&word(0)); // tcb
    out.extend_from_slice(&word(0)); // product
    out.extend_from_slice(&word(11 * 32)); // measurements: offset into the tuple
    out.extend_from_slice(&word(12 * 32)); // chipIds: offset into the tuple
    out.extend_from_slice(&word(0)); // measurements = []
    out.extend_from_slice(&word(0)); // chipIds = []
    out
}

/// A registry against `stub`.
pub fn registry(
    stub: &StubOutbe,
    cache_ttl: Duration,
    max_stale: Duration,
) -> Arc<OutbeBdpEnclaveRegistry> {
    OutbeBdpEnclaveRegistry::new(&OutbeBdpRegistryOptions {
        rpc_url: stub.url(),
        bdp_enclave_registry: DEFAULT_BDP_ENCLAVE_REGISTRY,
        cache_ttl,
        max_stale,
    })
    .expect("the stub's URL is valid")
}
