//! The JSON-RPC 2.0 client for the L2 node's attester port — one method, one request
//! type, one response type.
//!
//! Deliberately not a chain SDK: the only thing this service asks L2 is "who may seal
//! here right now", the node answers it with a single finalized-state read
//! (`attesters_snapshot`), and an ABI/codec/provider stack would be a large dependency
//! surface carrying exactly one call.
//!
//! ## The contract (frozen with the node repo)
//!
//! ```json
//! --> {"jsonrpc":"2.0","id":1,"method":"attesters_snapshot","params":[]}
//! <-- {"jsonrpc":"2.0","id":1,"result":{
//!       "finalizedHeight": 12345,
//!       "attesters": [{ "address": "0x7e5f…bdf", "active": true, "permissionMask": 15,
//!                       "registeredAt": 100, "rotationCandidate": true }]}}
//! ```
//!
//! `address` is lowercase `0x`-hex over 20 bytes, the list is sorted ascending, and the
//! integers are JSON numbers. While the node's index is not built yet the call answers a
//! JSON-RPC **error** (`-32000`, message containing "not ready") — which this client
//! reports like any other error, because every error means the same thing to the caller:
//! *no snapshot from this poll*.
//!
//! ## What is decoded, and what is ignored
//!
//! Only `address` and `active`. `permissionMask`, `registeredAt` and `rotationCandidate`
//! are read by other consumers of the same method; the seal check is a membership test, so
//! decoding them here would be state this crate has to keep correct without ever using it.
//! Unknown fields are **ignored** rather than refused, so the node repo can add one without
//! taking every FS node's registry offline.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::L2Error;

/// The JSON-RPC method this crate calls. (`attesters_isActive` exists on the same port and
/// is deliberately unused: a per-seal round trip would put the front door's error surface
/// behind the L2 node's availability — see [`crate::L2AttesterRegistry`].)
const METHOD: &str = "attesters_snapshot";

/// The largest response body this client will read (1 MiB — roughly 8 000 attesters at the
/// contract's ~120 bytes an entry, against a registry that holds one per SRA
/// infrastructure). A body that keeps coming is a broken or hostile endpoint, and reading
/// it into memory unbounded is how one takes the node down.
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// A decoded snapshot: the finalized height it was read at, and the ACTIVE address set.
///
/// Inactive entries are dropped here rather than carried with their flag: the registry
/// answers one question, and a set that contains addresses which must be refused is a set
/// somebody eventually queries without the flag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AttesterSnapshot {
    /// The L2 height this snapshot is a read of finalized state at.
    pub(crate) finalized_height: u64,
    /// The addresses whose entry says `active: true`.
    pub(crate) active: HashSet<[u8; 20]>,
    /// How many entries the response listed, active or not — for the log line, so an
    /// operator can tell "nobody is registered" from "everybody is suspended".
    pub(crate) listed: usize,
}

/// A JSON-RPC 2.0 client bound to one endpoint.
#[derive(Debug)]
pub(crate) struct JsonRpcClient {
    http: reqwest::Client,
    url: Url,
    /// The URL as it may appear in a log or an error: userinfo stripped. An `rpc_url` with
    /// `user:password@` in it is a credential, and a credential does not belong in a log
    /// line or in the error text a boot failure prints.
    display_url: String,
    /// The request id. Monotonic per process — a JSON-RPC id has no meaning beyond
    /// matching a response to its request, and this client has exactly one in flight.
    next_id: AtomicU64,
}

impl JsonRpcClient {
    /// Build the client for `rpc_url`, refusing anything that is not an http(s) URL with a
    /// host, and applying `timeout` to the whole request (connect + response).
    pub(crate) fn new(rpc_url: &str, timeout: Duration) -> Result<Self, L2Error> {
        let url = validate_rpc_url(rpc_url)?;
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .map_err(|e| L2Error::Client(e.without_url().to_string()))?;
        Ok(Self {
            http,
            display_url: redacted(&url),
            url,
            next_id: AtomicU64::new(1),
        })
    }

    /// The endpoint as it may be logged (no userinfo).
    pub(crate) fn display_url(&self) -> &str {
        &self.display_url
    }

    /// One `attesters_snapshot` call.
    ///
    /// Every failure — transport, HTTP status, JSON-RPC error (including the node's
    /// "not ready"), malformed body — is an `Err`, because the caller does the same thing
    /// with all of them: keep the snapshot it already has, and let it age.
    pub(crate) async fn attesters_snapshot(&self) -> Result<AttesterSnapshot, L2Error> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let body = serde_json::to_vec(&JsonRpcRequest {
            jsonrpc: "2.0",
            id,
            method: METHOD,
            // The method takes no params; the key is still sent, because a strict JSON-RPC
            // server may reject a request that omits it.
            params: [],
        })
        .map_err(|e| L2Error::Decode(format!("encoding the request: {e}")))?;
        let response = self
            .http
            .post(self.url.clone())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(|e| L2Error::Transport {
                url: self.display_url.clone(),
                reason: e.without_url().to_string(),
            })?;
        let status = response.status();
        if !status.is_success() {
            return Err(L2Error::Transport {
                url: self.display_url.clone(),
                reason: format!("HTTP {status}"),
            });
        }
        let bytes = read_bounded(response, &self.display_url).await?;
        decode_snapshot(&bytes)
    }
}

/// Read at most [`MAX_RESPONSE_BYTES`] of the body, refusing a longer one instead of
/// buffering it.
async fn read_bounded(
    mut response: reqwest::Response,
    display_url: &str,
) -> Result<Vec<u8>, L2Error> {
    // The advertised length is checked first so an oversized body is refused before a byte
    // of it is read; a chunked response has none, hence the running check below too.
    if response
        .content_length()
        .is_some_and(|n| n > MAX_RESPONSE_BYTES as u64)
    {
        return Err(L2Error::Transport {
            url: display_url.to_string(),
            reason: format!("response longer than {MAX_RESPONSE_BYTES} bytes"),
        });
    }
    let mut buf = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| L2Error::Transport {
        url: display_url.to_string(),
        reason: e.without_url().to_string(),
    })? {
        if buf.len() + chunk.len() > MAX_RESPONSE_BYTES {
            return Err(L2Error::Transport {
                url: display_url.to_string(),
                reason: format!("response longer than {MAX_RESPONSE_BYTES} bytes"),
            });
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Parse `rpc_url` as an http(s) URL with a host — the one validation both the config
/// check at boot and the client build share, so a config that loads is a config this
/// client can be built from.
pub(crate) fn validate_rpc_url(rpc_url: &str) -> Result<Url, L2Error> {
    let url = Url::parse(rpc_url).map_err(|e| L2Error::BadUrl {
        url: rpc_url.to_string(),
        reason: e.to_string(),
    })?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(L2Error::BadUrl {
            url: rpc_url.to_string(),
            reason: format!("scheme `{}` is not http or https", url.scheme()),
        });
    }
    if url.host().is_none() {
        return Err(L2Error::BadUrl {
            url: rpc_url.to_string(),
            reason: "no host".into(),
        });
    }
    Ok(url)
}

/// `url` with any `user:password@` removed — what a log line or an error message may carry.
fn redacted(url: &Url) -> String {
    if url.username().is_empty() && url.password().is_none() {
        return url.to_string();
    }
    let mut clean = url.clone();
    let _ = clean.set_username("");
    let _ = clean.set_password(None);
    clean.to_string()
}

/// Decode one response body into a snapshot.
///
/// A malformed entry fails the WHOLE snapshot rather than being skipped: an address this
/// client cannot read means the contract moved, and a registry silently short one attester
/// refuses that organisation's seals with nothing in the log to explain it. The previous
/// snapshot stays installed and ages out, which is the loud failure.
fn decode_snapshot(bytes: &[u8]) -> Result<AttesterSnapshot, L2Error> {
    let response: JsonRpcResponse = serde_json::from_slice(bytes)
        .map_err(|e| L2Error::Decode(format!("response is not a JSON-RPC 2.0 answer: {e}")))?;
    if let Some(error) = response.error {
        return Err(L2Error::Rpc {
            code: error.code,
            message: error.message,
        });
    }
    let result = response
        .result
        .ok_or_else(|| L2Error::Decode("response carries neither `result` nor `error`".into()))?;
    let listed = result.attesters.len();
    let mut active = HashSet::with_capacity(listed);
    for entry in result.attesters {
        let address = parse_address(&entry.address)?;
        if entry.active {
            active.insert(address);
        }
    }
    Ok(AttesterSnapshot {
        finalized_height: result.finalized_height,
        active,
        listed,
    })
}

/// A 20-byte address from the wire's hex.
///
/// The contract says lowercase with `0x`; this accepts either case and an absent prefix,
/// the same latitude the config list takes (addresses are compared as bytes — EIP-55
/// checksums are neither required nor verified).
fn parse_address(value: &str) -> Result<[u8; 20], L2Error> {
    let hex = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    let bytes = hex::decode(hex)
        .map_err(|e| L2Error::Decode(format!("attester address `{value}` is not hex ({e})")))?;
    bytes
        .try_into()
        .map_err(|_| L2Error::Decode(format!("attester address `{value}` is not 20 bytes")))
}

/// The request. `params` is an empty array — [`METHOD`] takes none.
#[derive(Serialize)]
struct JsonRpcRequest<'a> {
    jsonrpc: &'a str,
    id: u64,
    method: &'a str,
    params: [u8; 0],
}

/// The response envelope. Exactly one of `result` / `error` is present.
#[derive(Deserialize)]
struct JsonRpcResponse {
    #[serde(default)]
    result: Option<SnapshotResult>,
    #[serde(default)]
    error: Option<JsonRpcErrorObject>,
}

/// The JSON-RPC error object (`-32000` + "not ready" while the node's index is building).
#[derive(Deserialize)]
struct JsonRpcErrorObject {
    code: i64,
    message: String,
}

/// `result`: the finalized height and the registry rows.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SnapshotResult {
    finalized_height: u64,
    attesters: Vec<AttesterEntry>,
}

/// One registry row. The three fields this crate does not use (`permissionMask`,
/// `registeredAt`, `rotationCandidate`) are ignored, not refused — see the module docs.
#[derive(Deserialize)]
struct AttesterEntry {
    address: String,
    active: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf";
    const B: &str = "0x2b5ad5c4795c026514f8317c7a215e218dccd6cf";

    fn addr(hex: &str) -> [u8; 20] {
        parse_address(hex).expect("test address")
    }

    /// The frozen contract decodes: the height, the active set, and the ignored fields
    /// (`permissionMask`/`registeredAt`/`rotationCandidate`) passing through untouched.
    #[test]
    fn the_contracted_response_decodes() {
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":1,"result":{{"finalizedHeight":12345,"attesters":[
                 {{"address":"{A}","active":true,"permissionMask":15,"registeredAt":100,"rotationCandidate":true}}]}}}}"#
        );
        let snapshot = decode_snapshot(body.as_bytes()).expect("decodes");
        assert_eq!(snapshot.finalized_height, 12_345);
        assert_eq!(snapshot.listed, 1);
        assert_eq!(snapshot.active, HashSet::from([addr(A)]));
    }

    /// Uppercase hex and a missing `0x` decode to the same bytes — addresses are compared
    /// as bytes, never as strings.
    #[test]
    fn address_hex_is_case_and_prefix_insensitive() {
        let upper = A.to_uppercase().replace("0X", "0x");
        let body = format!(
            r#"{{"result":{{"finalizedHeight":1,"attesters":[
                 {{"address":"{upper}","active":true}},
                 {{"address":"{}","active":true}}]}}}}"#,
            B.trim_start_matches("0x")
        );
        let snapshot = decode_snapshot(body.as_bytes()).expect("decodes");
        assert_eq!(snapshot.active, HashSet::from([addr(A), addr(B)]));
    }

    /// `active: false` is listed but NOT in the active set — a suspended attester may not
    /// seal, which is the state the config list could not express at all.
    #[test]
    fn inactive_entries_are_excluded_from_the_active_set() {
        let body = format!(
            r#"{{"result":{{"finalizedHeight":9,"attesters":[
                 {{"address":"{A}","active":false,"permissionMask":0}},
                 {{"address":"{B}","active":true}}]}}}}"#
        );
        let snapshot = decode_snapshot(body.as_bytes()).expect("decodes");
        assert_eq!(snapshot.listed, 2, "both rows are listed");
        assert_eq!(
            snapshot.active,
            HashSet::from([addr(B)]),
            "only the active one may seal"
        );
    }

    /// A JSON-RPC error — including the node's boot-time `not ready` — is an error, and it
    /// carries the code and message into the log.
    #[test]
    fn a_jsonrpc_error_is_an_error() {
        let body = r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"attester index not ready"}}"#;
        let err = decode_snapshot(body.as_bytes()).expect_err("must fail");
        assert!(
            matches!(err, L2Error::Rpc { code: -32000, .. }),
            "got {err}"
        );
        assert!(err.to_string().contains("not ready"), "got {err}");
    }

    /// A malformed address fails the whole snapshot rather than silently shortening the
    /// active set.
    #[test]
    fn a_malformed_address_fails_the_snapshot() {
        for bad in ["0xzz5f4552091a69125d5dfcb7b8c2659029395bdf", "0x7e5f45", ""] {
            let body = format!(
                r#"{{"result":{{"finalizedHeight":1,"attesters":[{{"address":"{bad}","active":true}}]}}}}"#
            );
            let err = decode_snapshot(body.as_bytes()).expect_err("must fail");
            assert!(matches!(err, L2Error::Decode(_)), "got {err}");
        }
    }

    /// An envelope with neither half is a decode failure, not an empty registry — "nobody
    /// may seal" must never be inferred from a response nobody understood.
    #[test]
    fn an_empty_envelope_is_not_an_empty_registry() {
        let err = decode_snapshot(br#"{"jsonrpc":"2.0","id":1}"#).expect_err("must fail");
        assert!(matches!(err, L2Error::Decode(_)), "got {err}");
    }

    /// The URL check accepts http(s) with a host and names what it refused otherwise.
    #[test]
    fn rpc_urls_are_validated() {
        assert!(validate_rpc_url("http://127.0.0.1:8546").is_ok());
        assert!(validate_rpc_url("https://l2.example.net/rpc").is_ok());
        for (bad, expected) in [
            ("ws://127.0.0.1:8546", "not http or https"),
            ("127.0.0.1:8546", "relative URL without a base"),
            ("", "relative URL without a base"),
            ("file:///tmp/x", "not http or https"),
        ] {
            let err = validate_rpc_url(bad).expect_err("must reject").to_string();
            assert!(
                err.contains(expected),
                "`{bad}`: expected `{expected}`, got: {err}"
            );
        }
    }

    /// Credentials in the URL never reach a log line or an error message.
    #[test]
    fn userinfo_is_redacted_from_the_logged_url() {
        let url = validate_rpc_url("https://alice:hunter2@l2.example.net/rpc").expect("valid");
        let shown = redacted(&url);
        assert!(
            !shown.contains("hunter2") && !shown.contains("alice"),
            "got {shown}"
        );
        assert!(shown.contains("l2.example.net/rpc"), "got {shown}");
    }
}
