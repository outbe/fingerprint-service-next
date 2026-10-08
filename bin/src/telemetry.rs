//! Prometheus scrape endpoint: `GET /metrics` serves the runtime's whole metrics registry
//! (commonware consensus, p2p, storage, runtime, and this node's own gauges).

use std::net::SocketAddr;
use std::time::Duration;

use commonware_runtime::{Clock as _, Metrics, Spawner as _, Supervisor as _};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tracing::{info, warn};

use crate::engine::channels::Ctx;

/// Max request bytes read before giving up — a scrape is a two-line GET.
const MAX_REQUEST: usize = 4 * 1024;
/// Per-connection deadline for reading the request and writing the response.
const CONN_TIMEOUT: Duration = Duration::from_secs(10);
/// Deadline for the request head alone: connections are served one at a time, so a client
/// that connects and never sends must not hold the loop for the whole `CONN_TIMEOUT`.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(1);
/// Pause after a failed `accept()` (e.g. EMFILE), which otherwise fails again immediately.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// `TcpListener::bind` skips `SO_REUSEADDR`, and every scrape leaves a `TIME_WAIT` socket on
/// the port, so a node restarted under monitoring could not rebind without it.
fn bind_reusable(addr: SocketAddr) -> std::io::Result<TcpListener> {
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    socket.set_reuseaddr(true)?;
    socket.bind(addr)?;
    socket.listen(1024)
}

/// Serve `GET /metrics` on `addr`. A bind failure is logged and the node keeps running:
/// telemetry must never be the reason a node doesn't start.
pub fn spawn(context: &Ctx, addr: SocketAddr) {
    // `encode()` returns the whole shared registry, so this child sees every subsystem.
    context.child("metrics").spawn(move |ctx| async move {
        let listener = match bind_reusable(addr) {
            Ok(l) => l,
            Err(e) => {
                warn!(%addr, "metrics: bind failed: {e}; endpoint disabled");
                return;
            }
        };
        info!(%addr, "metrics endpoint listening on /metrics");
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(v) => v,
                Err(e) => {
                    warn!("metrics: accept: {e}");
                    ctx.sleep(ACCEPT_BACKOFF).await;
                    continue;
                }
            };
            // One scrape at a time keeps `encode()` (which takes the registry lock) off
            // the hot path of many concurrent clients.
            if let Err(e) = tokio::time::timeout(CONN_TIMEOUT, serve_one(stream, &ctx)).await {
                warn!(%peer, "metrics: connection timed out: {e}");
            }
        }
    });
}

/// Read one request, answer it, drop the connection (`Connection: close`).
async fn serve_one<M: Metrics>(mut stream: TcpStream, metrics: &M) {
    let Ok(buf) = tokio::time::timeout(REQUEST_TIMEOUT, read_head(&mut stream)).await else {
        return;
    };
    let Some(buf) = buf else { return };

    let head = String::from_utf8_lossy(&buf);
    let mut parts = head.split_whitespace();
    let response = match (parts.next(), parts.next()) {
        (Some("GET"), Some(path)) if path == "/metrics" || path.starts_with("/metrics?") => {
            let body = metrics.encode();
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        }
        (Some("GET"), Some("/")) => {
            let body = "fingerprint node: metrics at /metrics\n";
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{body}",
                body.len()
            )
        }
        _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
    };

    if let Err(e) = stream.write_all(response.as_bytes()).await {
        warn!("metrics: write: {e}");
        return;
    }
    let _ = stream.flush().await;
}

/// Read until the end of the request head, capped at `MAX_REQUEST`; `None` on a read error.
async fn read_head(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut buf = Vec::with_capacity(256);
    let mut chunk = [0u8; 512];
    loop {
        match stream.read(&mut chunk).await {
            Ok(0) => return Some(buf),
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() >= MAX_REQUEST {
                    return Some(buf);
                }
            }
            Err(e) => {
                warn!("metrics: read: {e}");
                return None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::Runner as _;

    #[test]
    fn serves_the_registry_and_404s_everything_else() {
        let cfg = commonware_runtime::tokio::Config::default();
        commonware_runtime::tokio::Runner::new(cfg).start(|ctx| async move {
            // The handle must outlive the scrape: dropping it unregisters.
            let counter = ctx.register(
                "fp_test_total",
                "a test counter",
                commonware_runtime::telemetry::metrics::raw::Counter::<u64>::default(),
            );
            counter.inc();

            let probe = TcpListener::bind("127.0.0.1:0").await.expect("probe bind");
            let addr = probe.local_addr().expect("addr");
            drop(probe);
            spawn(&ctx, addr);

            // The server binds asynchronously; retry briefly.
            let body = {
                let mut got = None;
                for _ in 0..50 {
                    if let Ok(b) = scrape(addr, "/metrics").await {
                        got = Some(b);
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                got.expect("metrics endpoint answered")
            };
            assert!(body.starts_with("HTTP/1.1 200 OK"), "200, got: {body:.40}");
            assert!(
                body.contains("fp_test_total"),
                "registry metric must be exposed, got: {body}"
            );

            let other = scrape(addr, "/nope").await.expect("connect");
            assert!(
                other.starts_with("HTTP/1.1 404"),
                "unknown path 404s: {other:.40}"
            );
        });
    }

    #[test]
    fn a_silent_client_does_not_stall_the_next_scrape() {
        let cfg = commonware_runtime::tokio::Config::default();
        commonware_runtime::tokio::Runner::new(cfg).start(|ctx| async move {
            let probe = TcpListener::bind("127.0.0.1:0").await.expect("probe bind");
            let addr = probe.local_addr().expect("addr");
            drop(probe);
            spawn(&ctx, addr);

            let mut silent = None;
            for _ in 0..50 {
                if let Ok(s) = TcpStream::connect(addr).await {
                    silent = Some(s);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let _silent = silent.expect("metrics endpoint accepted");

            let body = tokio::time::timeout(Duration::from_secs(3), scrape(addr, "/metrics"))
                .await
                .expect("a scrape queued behind a silent client must finish within 3 s")
                .expect("scrape");
            assert!(body.starts_with("HTTP/1.1 200 OK"), "200, got: {body:.40}");
        });
    }

    async fn scrape(addr: SocketAddr, path: &str) -> std::io::Result<String> {
        let mut s = TcpStream::connect(addr).await?;
        s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
            .await?;
        let mut out = Vec::new();
        s.read_to_end(&mut out).await?;
        Ok(String::from_utf8_lossy(&out).into_owned())
    }
}
