//! # fp-client — client library for the PSO fingerprint service
//!
//! The client half of the blinded path ([`BlindedClient`]) over the generated v2 clients:
//! the caller canonicalizes its transactions ([`canonical`]), the client blinds them, has
//! the service evaluate the blinded points, unblinds and finalizes, and claims the
//! fingerprints. The service never sees a transaction.
//!
//! ```no_run
//! use std::net::SocketAddr;
//! # async fn demo() -> Result<(), Box<dyn std::error::Error>> {
//! let addr: SocketAddr = "127.0.0.1:53000".parse()?;
//! let client = fp_client::BlindedClient::connect("my-tool", addr, None);
//! let calendar = fp_client::canonical::Calendar::production(1_758_628_800);
//! let tx = fp_client::Transaction {
//!     bank_identifier: "dbc:GB:NWBK",
//!     currency: 826,
//!     units: 12,
//!     atto: 0,
//!     direction: fp_client::canonical::Direction::Debit,
//!     settlement_secs: 1_758_700_000,
//! };
//! let fingerprints = client.fingerprint_transactions(&calendar, &[tx]).await?;
//! # let _ = fingerprints;
//! # Ok(()) }
//! ```

// `volo_grpc::Status` is the transport's error type and is large by design.
#![allow(clippy::result_large_err)]

use std::collections::BTreeMap;
use std::net::SocketAddr;

use fp_core::{FpSuite as _, PsoFpV1};
use pilota::{Bytes, FastStr};
use volo_grpc::Status;

/// The canonical transaction preimage and the epoch calendar.
pub use fp_canonical as canonical;
/// The client half of the OPRF: blind a batch, then unblind + finalize the evaluation.
pub use fp_core::oprf::{blind_batch, decode_points, unblind_finalize};
/// The bytes an enclave signs for an evaluate page and a fingerprint claim.
pub use fp_core::{evaluate_page_message, fingerprint_claim_message};

/// Shared message types (`Money`, `Currency`, `Timestamp`, and the typed error details).
pub use fp_grpc::net::pso::transaction_fingerprinting::common::v1 as common;
/// The v2 (dedup + seal) messages, service trait, and generated client.
pub use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v2;

/// The generated v2 client type (dedup + seal).
pub type FingerprintClient = v2::FingerprintServiceClient;
/// The generated v2 client type for the blinded evaluation.
pub type EvaluationClient = v2::EvaluationServiceClient;

/// Connect a **v2** blinded-evaluation client to `addr`.
pub fn connect_evaluation(caller: &'static str, addr: SocketAddr) -> EvaluationClient {
    v2::EvaluationServiceClientBuilder::new(caller)
        .address(addr)
        .build()
}

/// Connect a **v2** (dedup + seal) client to `addr`.
pub fn connect_v2(caller: &'static str, addr: SocketAddr) -> FingerprintClient {
    v2::FingerprintServiceClientBuilder::new(caller)
        .address(addr)
        .build()
}

/// The identity a request is signed with: an enclave key and the attester it is deployed
/// for. Tooling and tests hold a seed; the BDP enclave signs inside its attested code with the
/// same message builders ([`fp_core::evaluate_page_message`],
/// [`fp_core::fingerprint_claim_message`]).
#[derive(Clone)]
pub struct Signer {
    /// The L2 the enclave is deployed on.
    pub l2_chain_id: u64,
    /// The 20-byte attester address the requests speak for.
    pub attester: [u8; 20],
    /// The enclave's Ed25519 seed.
    pub seed: [u8; 32],
}

/// One transaction, as its canonical preimage reads it (see [`canonical::canonical`]).
#[derive(Clone, Copy, Debug)]
pub struct Transaction<'a> {
    /// The scheme-prefixed financial-institution identifier, e.g. `dbc:GB:NWBK`.
    pub bank_identifier: &'a str,
    /// ISO 4217 numeric currency code.
    pub currency: u16,
    /// Whole units of the amount.
    pub units: u64,
    /// The fractional part of the amount, in 10⁻¹⁸ units.
    pub atto: u64,
    /// Debit or credit.
    pub direction: canonical::Direction,
    /// The settlement instant, UTC Unix seconds.
    pub settlement_secs: u64,
}

/// The client half of the blinded path over one node: the transaction never leaves this
/// process, and neither does the unblinded point. Unsigned (`signer = None`) requests are
/// accepted only by a node running `enclaves { authenticate = false }`.
#[derive(Clone)]
pub struct BlindedClient {
    evaluation: EvaluationClient,
    fingerprint: FingerprintClient,
    signer: Option<Signer>,
}

impl BlindedClient {
    /// Connect both v2 services at `addr`.
    pub fn connect(caller: &'static str, addr: SocketAddr, signer: Option<Signer>) -> Self {
        Self {
            evaluation: connect_evaluation(caller, addr),
            fingerprint: connect_v2(caller, addr),
            signer,
        }
    }

    /// The v2 client underneath (seal and reads).
    pub fn v2(&self) -> &FingerprintClient {
        &self.fingerprint
    }

    /// `(l2_chain_id, attester, enclave_pk, sign)` for the request fields; empty when unsigned.
    fn identity(
        &self,
        message: impl FnOnce(u64, &[u8; 20]) -> Vec<u8>,
    ) -> (u64, Bytes, Bytes, Bytes) {
        match &self.signer {
            Some(s) => (
                s.l2_chain_id,
                Bytes::copy_from_slice(&s.attester),
                Bytes::copy_from_slice(&fp_core::enclave::enclave_public_key(&s.seed)),
                Bytes::copy_from_slice(&fp_core::enclave::sign_as_enclave(
                    &s.seed,
                    &message(s.l2_chain_id, &s.attester),
                )),
            ),
            None => (0, Bytes::new(), Bytes::new(), Bytes::new()),
        }
    }

    /// Fingerprint transactions on the network `calendar`: each is canonicalized and
    /// evaluated under the key epoch its own settlement instant selects, one request per
    /// epoch. Returns, in input order, each transaction's `fs_epoch` and its fingerprint or
    /// the epoch's refusal.
    ///
    /// This is the entry point a producer uses: the epoch is derived, never chosen. A
    /// fingerprint computed under another epoch's key is a different value and deduplicates
    /// against nothing.
    pub async fn fingerprint_transactions(
        &self,
        calendar: &canonical::Calendar,
        transactions: &[Transaction<'_>],
    ) -> Result<Vec<(u32, Result<[u8; 32], v2::EpochRefusal>)>, Status> {
        let mut by_epoch: BTreeMap<u32, (Vec<usize>, Vec<Vec<u8>>)> = BTreeMap::new();
        for (i, tx) in transactions.iter().enumerate() {
            let preimage = canonical::canonical(
                tx.bank_identifier,
                tx.currency,
                tx.units,
                tx.atto,
                tx.direction,
                tx.settlement_secs,
            )
            .map_err(|e| Status::invalid_argument(format!("transaction {i}: {e}")))?;
            let group = by_epoch
                .entry(calendar.epoch_of(tx.settlement_secs))
                .or_default();
            group.0.push(i);
            group.1.push(preimage);
        }
        let mut out =
            vec![(0, Err(v2::EpochRefusal::EPOCH_REFUSAL_UNSPECIFIED)); transactions.len()];
        for (epoch, (indices, preimages)) in by_epoch {
            let answer = self.fingerprint(epoch, &preimages).await?;
            for (j, i) in indices.into_iter().enumerate() {
                out[i] = (epoch, answer.as_ref().map(|fps| fps[j]).map_err(|r| *r));
            }
        }
        Ok(out)
    }

    /// Fingerprint canonical `preimages` (see [`canonical`]) under key epoch `fs_epoch`:
    /// blind → `EvaluateBlinded` → unblind → finalize. `Ok(Err(_))` when the service refuses
    /// the epoch.
    ///
    /// `fs_epoch` MUST be the epoch every preimage's settlement instant selects on the
    /// network calendar; the service cannot check it. Prefer
    /// [`Self::fingerprint_transactions`], which derives it.
    pub async fn fingerprint(
        &self,
        fs_epoch: u32,
        preimages: &[Vec<u8>],
    ) -> Result<Result<Vec<[u8; 32]>, v2::EpochRefusal>, Status> {
        let (blinded, rhos) = blind_batch(preimages);
        let points: Vec<[u8; fp_core::BLINDED_POINT_LEN]> = blinded
            .iter()
            .map(|b| {
                PsoFpV1::compress(b)
                    .try_into()
                    .expect("G1 compresses to 48 bytes")
            })
            .collect();
        let (l2_chain_id, attester, enclave_pk, page_sig) = self.identity(|chain, attester| {
            fp_core::evaluate_page_message(chain, attester, fs_epoch, points.iter())
        });
        let resp = self
            .evaluation
            .evaluate_blinded(v2::EvaluateBlindedRequest {
                l2_chain_id,
                fs_epoch,
                blinded: points.iter().map(|p| Bytes::copy_from_slice(p)).collect(),
                attester,
                enclave_pk,
                page_sig,
                _unknown_fields: Default::default(),
            })
            .await?
            .into_inner();
        if resp.refusal != v2::EpochRefusal::EPOCH_REFUSAL_UNSPECIFIED {
            return Ok(Err(resp.refusal));
        }
        // The service already verified σ against `PK_e`; a malformed answer is its fault.
        let evaluated = fp_core::oprf::decode_points(&resp.evaluated)
            .filter(|e| e.len() == rhos.len())
            .ok_or_else(|| Status::internal("the service returned malformed evaluations"))?;
        let fps = unblind_finalize(&evaluated, &rhos)
            .map_err(|e| Status::internal(format!("finalize failed: {e:?}")))?;
        Ok(Ok(fps.iter().map(fp_core::fr_to_be32).collect()))
    }

    /// Record fingerprints from [`Self::fingerprint`] in the `(ctx, fs_epoch)` pool.
    pub async fn claim(
        &self,
        ctx: [u8; 32],
        fs_epoch: u32,
        items: &[(&str, [u8; 32])],
    ) -> Result<v2::ClaimBatchResponse, Status> {
        let (l2_chain_id, attester, enclave_pk, claim_sig) = self.identity(|chain, attester| {
            fp_core::fingerprint_claim_message(
                chain,
                attester,
                &ctx,
                fs_epoch,
                items.iter().map(|(id, f)| (*id, f)),
            )
        });
        let resp = self
            .fingerprint
            .claim_batch(v2::ClaimBatchRequest {
                l2_chain_id,
                loader_context: Bytes::copy_from_slice(&ctx),
                fs_epoch,
                items: items
                    .iter()
                    .map(|(id, f)| v2::claim_batch_request::Item {
                        item_id: FastStr::new(*id),
                        fingerprint: Bytes::copy_from_slice(f),
                    })
                    .collect(),
                attester,
                enclave_pk,
                claim_sig,
                _unknown_fields: Default::default(),
            })
            .await?;
        Ok(resp.into_inner())
    }
}
