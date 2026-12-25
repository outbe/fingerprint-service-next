//! The JSON-RPC 2.0 client for the Outbe node — two standard Ethereum methods, nothing else.
//!
//! Deliberately not a chain SDK: the only things this service asks Outbe are "which block is
//! finalized" (`eth_getBlockByNumber("finalized", false)`) and "what do these views of
//! `BdpEnclaveRegistry` return at that block" (`eth_call`). A provider/codec stack would be a
//! large dependency surface carrying exactly that.
//!
//! ## Why every read is pinned to one finalized block
//!
//! A lookup is two calls (`getDeployment` and `isActive`). Both are made at the **same**
//! finalized block number, so the attester and the activity they report are one consistent
//! read of finalized state — never the attester of one block and the status of the next, and
//! never a block that could still be reorganised away. The Outbe node's JSON-RPC endpoint serves
//! both methods against the native precompiles, `BdpEnclaveRegistry` among them.
//!
//! Every failure — transport, HTTP status, JSON-RPC error (including a revert), malformed
//! body — is an `Err`, because the caller does the same thing with all of them: no fresh
//! answer from this read.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::Serialize;
use serde_json::{json, Value};
use url::Url;

use crate::OutbeError;

/// The largest response body this client will read (1 MiB — two orders of magnitude above a
/// `Deployment` with full measurement and chip lists, or a block header). A body that keeps
/// coming is a broken or hostile endpoint, and reading it into memory unbounded is how one
/// takes the node down.
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

const GET_BLOCK: &str = "eth_getBlockByNumber";
const ETH_CALL: &str = "eth_call";
const CHAIN_ID: &str = "eth_chainId";

/// Minimal finalized block header fields read from Outbe JSON-RPC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutbeBlockHeader {
    /// Block height.
    pub number: u64,
    /// Canonical 32-byte block hash.
    pub hash: [u8; 32],
    /// Block Unix timestamp in seconds.
    pub timestamp: u64,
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
    /// The request id. Monotonic per process — a JSON-RPC id has no meaning beyond matching
    /// a response to its request, and every request here has its own connection turn.
    next_id: AtomicU64,
}

impl JsonRpcClient {
    /// Build the client for `rpc_url`, refusing anything that is not an http(s) URL with a
    /// host, and applying `timeout` to the whole request (connect + response).
    pub(crate) fn new(rpc_url: &str, timeout: Duration) -> Result<Self, OutbeError> {
        let url = validate_rpc_url(rpc_url)?;
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .map_err(|e| OutbeError::Client(e.without_url().to_string()))?;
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

    /// The number of the latest finalized block.
    pub(crate) async fn finalized_height(&self) -> Result<u64, OutbeError> {
        let result = self.call(GET_BLOCK, json!(["finalized", false])).await?;
        decode_block_number(&result)
    }

    /// The Outbe chain ID (`eth_chainId`).
    pub(crate) async fn chain_id(&self) -> Result<u64, OutbeError> {
        let result = self.call(CHAIN_ID, json!([])).await?;
        decode_hex_u64(&result, CHAIN_ID)
    }

    /// The latest finalized block header (`number`, `hash`, `timestamp`).
    pub(crate) async fn finalized_block(&self) -> Result<OutbeBlockHeader, OutbeError> {
        let result = self.call(GET_BLOCK, json!(["finalized", false])).await?;
        decode_block_header(&result)?.ok_or_else(|| OutbeError::Decode {
            method: GET_BLOCK,
            reason: "the node has no finalized block yet".into(),
        })
    }

    /// A specific block header by height, or `None` if the node does not have it.
    pub(crate) async fn block_by_number(
        &self,
        height: u64,
    ) -> Result<Option<OutbeBlockHeader>, OutbeError> {
        let result = self
            .call(GET_BLOCK, json!([format!("{height:#x}"), false]))
            .await?;
        decode_block_header(&result)
    }

    /// `eth_call` of `data` against `to` at block `height`; the return data.
    pub(crate) async fn eth_call(
        &self,
        to: &[u8; 20],
        data: &[u8],
        height: u64,
    ) -> Result<Vec<u8>, OutbeError> {
        let params = json!([
            { "to": format!("0x{}", hex::encode(to)), "data": format!("0x{}", hex::encode(data)) },
            format!("{height:#x}"),
        ]);
        let result = self.call(ETH_CALL, params).await?;
        decode_hex_data(&result)
    }

    /// One JSON-RPC request; the `result` member of the answer (possibly `null`).
    async fn call(&self, method: &'static str, params: Value) -> Result<Value, OutbeError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let body = serde_json::to_vec(&JsonRpcRequest {
            jsonrpc: "2.0",
            id,
            method,
            params,
        })
        .map_err(|e| OutbeError::Decode {
            method,
            reason: format!("encoding the request: {e}"),
        })?;
        let response = self
            .http
            .post(self.url.clone())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(|e| OutbeError::Transport {
                url: self.display_url.clone(),
                reason: e.without_url().to_string(),
            })?;
        let status = response.status();
        if !status.is_success() {
            return Err(OutbeError::Transport {
                url: self.display_url.clone(),
                reason: format!("HTTP {status}"),
            });
        }
        let bytes = read_bounded(response, &self.display_url).await?;
        decode_envelope(&bytes, method)
    }
}

/// Read at most [`MAX_RESPONSE_BYTES`] of the body, refusing a longer one instead of
/// buffering it.
async fn read_bounded(
    mut response: reqwest::Response,
    display_url: &str,
) -> Result<Vec<u8>, OutbeError> {
    // The advertised length is checked first so an oversized body is refused before a byte
    // of it is read; a chunked response has none, hence the running check below too.
    if response
        .content_length()
        .is_some_and(|n| n > MAX_RESPONSE_BYTES as u64)
    {
        return Err(OutbeError::Transport {
            url: display_url.to_string(),
            reason: format!("response longer than {MAX_RESPONSE_BYTES} bytes"),
        });
    }
    let mut buf = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| OutbeError::Transport {
        url: display_url.to_string(),
        reason: e.without_url().to_string(),
    })? {
        if buf.len() + chunk.len() > MAX_RESPONSE_BYTES {
            return Err(OutbeError::Transport {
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
pub(crate) fn validate_rpc_url(rpc_url: &str) -> Result<Url, OutbeError> {
    let url = Url::parse(rpc_url).map_err(|e| OutbeError::BadUrl {
        url: rpc_url.to_string(),
        reason: e.to_string(),
    })?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(OutbeError::BadUrl {
            url: rpc_url.to_string(),
            reason: format!("scheme `{}` is not http or https", url.scheme()),
        });
    }
    if url.host().is_none() {
        return Err(OutbeError::BadUrl {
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

/// The `result` of a JSON-RPC 2.0 answer, or its `error` as an [`OutbeError::Rpc`].
///
/// Read as a raw [`Value`] rather than a typed struct because `result: null` is a meaningful
/// answer (no finalized block yet) and must not be confused with an absent member.
fn decode_envelope(bytes: &[u8], method: &'static str) -> Result<Value, OutbeError> {
    let mut envelope: Value = serde_json::from_slice(bytes).map_err(|e| OutbeError::Decode {
        method,
        reason: format!("response is not JSON: {e}"),
    })?;
    if let Some(error) = envelope.get("error").filter(|e| !e.is_null()) {
        return Err(OutbeError::Rpc {
            method,
            code: error.get("code").and_then(Value::as_i64).unwrap_or(0),
            message: error
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("(no message)")
                .to_string(),
        });
    }
    envelope
        .get_mut("result")
        .map(Value::take)
        .ok_or_else(|| OutbeError::Decode {
            method,
            reason: "response carries neither `result` nor `error`".into(),
        })
}

/// A block object's `number` (`0x`-hex quantity).
fn decode_block_number(result: &Value) -> Result<u64, OutbeError> {
    if result.is_null() {
        return Err(OutbeError::Decode {
            method: GET_BLOCK,
            reason: "the node has no finalized block yet".into(),
        });
    }
    let number = result
        .get("number")
        .and_then(Value::as_str)
        .ok_or_else(|| OutbeError::Decode {
            method: GET_BLOCK,
            reason: "the block carries no `number`".into(),
        })?;
    let digits = number
        .strip_prefix("0x")
        .ok_or_else(|| OutbeError::Decode {
            method: GET_BLOCK,
            reason: format!("block number `{number}` is not 0x-hex"),
        })?;
    u64::from_str_radix(digits, 16).map_err(|e| OutbeError::Decode {
        method: GET_BLOCK,
        reason: format!("block number `{number}`: {e}"),
    })
}

fn decode_hex_u64(val: &Value, method: &'static str) -> Result<u64, OutbeError> {
    let text = val.as_str().ok_or_else(|| OutbeError::Decode {
        method,
        reason: "expected 0x-hex quantity string".into(),
    })?;
    let digits = text.strip_prefix("0x").ok_or_else(|| OutbeError::Decode {
        method,
        reason: format!("quantity `{text}` is not 0x-hex"),
    })?;
    u64::from_str_radix(digits, 16).map_err(|e| OutbeError::Decode {
        method,
        reason: format!("quantity `{text}`: {e}"),
    })
}

fn decode_block_header(result: &Value) -> Result<Option<OutbeBlockHeader>, OutbeError> {
    if result.is_null() {
        return Ok(None);
    }
    let number = decode_block_number(result)?;
    let hash_str =
        result
            .get("hash")
            .and_then(Value::as_str)
            .ok_or_else(|| OutbeError::Decode {
                method: GET_BLOCK,
                reason: "the block carries no `hash`".into(),
            })?;
    let hash_hex = hash_str
        .strip_prefix("0x")
        .ok_or_else(|| OutbeError::Decode {
            method: GET_BLOCK,
            reason: format!("block hash `{hash_str}` is not 0x-hex"),
        })?;
    let hash_vec = hex::decode(hash_hex).map_err(|e| OutbeError::Decode {
        method: GET_BLOCK,
        reason: format!("block hash `{hash_str}`: {e}"),
    })?;
    let hash: [u8; 32] = hash_vec.try_into().map_err(|_| OutbeError::Decode {
        method: GET_BLOCK,
        reason: format!("block hash `{hash_str}` is not 32 bytes"),
    })?;
    let timestamp = match result.get("timestamp") {
        Some(v) => decode_hex_u64(v, GET_BLOCK)?,
        None => 0,
    };
    Ok(Some(OutbeBlockHeader {
        number,
        hash,
        timestamp,
    }))
}

/// `eth_call`'s `0x`-hex return data.
fn decode_hex_data(result: &Value) -> Result<Vec<u8>, OutbeError> {
    let text = result.as_str().ok_or_else(|| OutbeError::Decode {
        method: ETH_CALL,
        reason: "the result is not a hex string".into(),
    })?;
    let digits = text.strip_prefix("0x").ok_or_else(|| OutbeError::Decode {
        method: ETH_CALL,
        reason: "the result is not 0x-hex".into(),
    })?;
    hex::decode(digits).map_err(|e| OutbeError::Decode {
        method: ETH_CALL,
        reason: format!("the result is not hex: {e}"),
    })
}

/// The request.
#[derive(Serialize)]
struct JsonRpcRequest<'a> {
    jsonrpc: &'a str,
    id: u64,
    method: &'a str,
    params: Value,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_result_and_an_error_decode() {
        let ok = decode_envelope(br#"{"jsonrpc":"2.0","id":1,"result":"0x01"}"#, "m").expect("ok");
        assert_eq!(ok, json!("0x01"));
        let null = decode_envelope(br#"{"jsonrpc":"2.0","id":1,"result":null}"#, "m").expect("ok");
        assert!(
            null.is_null(),
            "a null result is an answer, not a missing one"
        );
        let err = decode_envelope(
            br#"{"jsonrpc":"2.0","id":1,"error":{"code":3,"message":"execution reverted"}}"#,
            "eth_call",
        )
        .expect_err("an error");
        assert!(matches!(err, OutbeError::Rpc { code: 3, .. }), "got {err}");
        assert!(err.to_string().contains("reverted"), "got {err}");
    }

    /// An envelope with neither half is a decode failure — "unknown key" must never be
    /// inferred from a response nobody understood.
    #[test]
    fn an_empty_envelope_is_an_error() {
        let err = decode_envelope(br#"{"jsonrpc":"2.0","id":1}"#, "m").expect_err("must fail");
        assert!(matches!(err, OutbeError::Decode { .. }), "got {err}");
        let err = decode_envelope(b"not json", "m").expect_err("must fail");
        assert!(matches!(err, OutbeError::Decode { .. }), "got {err}");
    }

    #[test]
    fn block_numbers_decode() {
        assert_eq!(
            decode_block_number(&json!({"number":"0x3039"})).expect("n"),
            12_345
        );
        assert!(
            decode_block_number(&Value::Null).is_err(),
            "no finalized block yet"
        );
        assert!(
            decode_block_number(&json!({"number":"12345"})).is_err(),
            "not 0x-hex"
        );
        assert!(decode_block_number(&json!({})).is_err(), "no number");
    }

    #[test]
    fn return_data_decodes() {
        assert_eq!(decode_hex_data(&json!("0x0102")).expect("hex"), vec![1, 2]);
        assert_eq!(
            decode_hex_data(&json!("0x")).expect("hex"),
            Vec::<u8>::new()
        );
        assert!(decode_hex_data(&json!("0102")).is_err());
        assert!(decode_hex_data(&json!(1)).is_err());
    }

    /// The URL check accepts http(s) with a host and names what it refused otherwise.
    #[test]
    fn rpc_urls_are_validated() {
        assert!(validate_rpc_url("http://127.0.0.1:8546").is_ok());
        assert!(validate_rpc_url("https://outbe.example.net/rpc").is_ok());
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
        let url = validate_rpc_url("https://alice:hunter2@outbe.example.net/rpc").expect("valid");
        let shown = redacted(&url);
        assert!(
            !shown.contains("hunter2") && !shown.contains("alice"),
            "got {shown}"
        );
        assert!(shown.contains("outbe.example.net/rpc"), "got {shown}");
    }
}
