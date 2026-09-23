//! The fake L2 node both integration tests drive: a raw tokio TCP listener speaking just
//! enough HTTP/1.1 to answer `attesters_snapshot`.
//!
//! Deliberately hand-rolled rather than a test HTTP framework: the whole point is to
//! control the answer per request (a good snapshot, a revocation, a JSON-RPC error, the
//! node's boot-time `not ready`), and that is a `match` over a string — not a server. It
//! also keeps this crate's dev-dependency surface at what the crate already builds.

#![allow(dead_code)] // each test binary uses a subset of the helpers below

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use fp_l2::{L2AttesterRegistry, L2Options};

/// Two attester addresses, in the wire's lowercase `0x` hex.
pub const A_HEX: &str = "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf";
pub const B_HEX: &str = "0x2b5ad5c4795c026514f8317c7a215e218dccd6cf";

pub fn address(hex: &str) -> [u8; 20] {
    let mut out = [0u8; 20];
    hex::decode_to_slice(hex.trim_start_matches("0x"), &mut out).expect("test address");
    out
}

/// What the stub answers with next. Every field is swappable mid-test, which is how a
/// revocation and an outage are expressed.
pub struct Reply {
    status: &'static str,
    body: String,
}

/// The fake L2 node.
pub struct StubL2 {
    addr: SocketAddr,
    reply: Arc<Mutex<Reply>>,
    hits: Arc<AtomicU64>,
}

impl StubL2 {
    /// Bind on an ephemeral loopback port and serve until the test ends.
    pub async fn spawn(body: String) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind stub");
        let addr = listener.local_addr().expect("stub addr");
        let reply = Arc::new(Mutex::new(Reply {
            status: "200 OK",
            body,
        }));
        let hits = Arc::new(AtomicU64::new(0));
        let (task_reply, task_hits) = (reply.clone(), hits.clone());
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (reply, hits) = (task_reply.clone(), task_hits.clone());
                tokio::spawn(async move { serve_connection(stream, reply, hits).await });
            }
        });
        Self { addr, reply, hits }
    }

    pub fn url(&self) -> String {
        format!("http://{}/", self.addr)
    }

    /// Swap what the next request is answered with.
    pub fn answer(&self, status: &'static str, body: String) {
        *self.reply.lock().expect("stub lock") = Reply { status, body };
    }

    /// How many requests have been answered — used to wait for "at least one poll since".
    pub fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }
}

/// One connection: read requests (headers + `Content-Length` body) until the peer closes,
/// answering each from the current [`Reply`]. reqwest keeps the connection alive, so this
/// must loop rather than answer once.
async fn serve_connection(mut stream: TcpStream, reply: Arc<Mutex<Reply>>, hits: Arc<AtomicU64>) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        // Headers.
        let head_end = loop {
            if let Some(at) = find(&buf, b"\r\n\r\n") {
                break at + 4;
            }
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        };
        // Body, if the request declared one.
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
        buf.drain(..head_end + length);
        hits.fetch_add(1, Ordering::Relaxed);
        let (status, body) = {
            let reply = reply.lock().expect("stub lock");
            (reply.status, reply.body.clone())
        };
        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        if stream.write_all(response.as_bytes()).await.is_err() {
            return;
        }
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// A contracted `attesters_snapshot` result over `(address, active)` rows.
pub fn snapshot_body(height: u64, rows: &[(&str, bool)]) -> String {
    let attesters: Vec<String> = rows
        .iter()
        .map(|(address, active)| {
            format!(
                r#"{{"address":"{address}","active":{active},"permissionMask":15,"registeredAt":100,"rotationCandidate":false}}"#
            )
        })
        .collect();
    format!(
        r#"{{"jsonrpc":"2.0","id":1,"result":{{"finalizedHeight":{height},"attesters":[{}]}}}}"#,
        attesters.join(",")
    )
}

/// The node's answer while its attester index is still building.
pub fn not_ready_body() -> String {
    r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"attester index not ready"}}"#
        .to_string()
}

/// A registry + a spawned poller against `stub`.
pub fn start(stub: &StubL2, poll: Duration, max_stale: Duration) -> Arc<L2AttesterRegistry> {
    let (registry, poller) = L2AttesterRegistry::start(&L2Options {
        rpc_url: stub.url(),
        poll,
        max_stale,
    })
    .expect("the stub's URL is valid");
    tokio::spawn(poller.run());
    registry
}

/// Spin until `condition` holds, or fail after 5 s — the tests assert on the poller's
/// effect, which lands one poll interval after the stub changed its answer.
pub async fn eventually(label: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{label}: never happened within 5s");
}
