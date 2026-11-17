//! Test-only in-process OPRF reference backend for the front door.
//!
//! Stands up a committee per epoch (pre-dealt shares → [`FpNode`] backends → an
//! in-process [`Gateway`]) and runs the full client-side OPRF for a canonical preimage:
//! `H1 → blind → Gateway.combine → verify vs PK_e → unblind → finalize → F`. Used only by
//! the gRPC service/server unit tests to validate the front door against a known-correct
//! reference; the deployed path is [`fp_p2p::DirectGateway`]. (Folded from the former
//! `fp-gateway` crate, which had no production consumer.)

use core::marker::PhantomData;
use std::collections::BTreeMap;

use ark_bn254::Fr;
use commonware_math::algebra::Random;
use commonware_utils::Participant;

use fp_core::{
    csprng, EpochStatus, FpSuite, GroupKey, PartialSignature, Point, PsoFpV1, Scalar, Sharing,
};
use fp_node::FpNode;
use fp_state::management::dkg::DealtKey;

use crate::oprf_backend::{HandleCertificate, OprfBackend, OprfBackendError};

type Suite = PsoFpV1;
type Var = <Suite as FpSuite>::Variant;

/// Why an in-process `Combine` failed (availability / well-formedness only — a wrong
/// result is caught by the BDP's `PK_e` pairing, not here).
// Diagnostic-only (formatted via `{:?}` into an `OprfBackendError::Failed` string); the
// fields are read solely by the derived `Debug`, which the dead-code lint doesn't count.
#[derive(Debug)]
#[allow(dead_code)]
enum GatewayError {
    InsufficientShards {
        epoch: u32,
        got: usize,
        need: usize,
    },
    ShardCountMismatch {
        node_id: u32,
        got: usize,
        expected: usize,
    },
    Combine(String),
}

/// A backend call failure (a node down / refused); the gateway tops up from another.
type BackendError = Box<dyn std::error::Error + Send + Sync>;

/// One committee node's reply: its participant index + one shard per blinded point.
struct NodeResponse<S: FpSuite> {
    node_id: u32,
    shards: Vec<Point<S>>,
}

/// A committee node the gateway can reach (in-process here).
trait NodeBackend<S: FpSuite> {
    fn evaluate(&self, epoch: u32, blinded: &[Point<S>]) -> Result<NodeResponse<S>, BackendError>;
}

/// The untrusted aggregator over a fixed set of node backends: fan out, gather `t`
/// shards, Lagrange-combine each point into `σ_j = [k_e]B_j`. Correctness is not asserted
/// here — the caller re-checks each `σ_j` against `PK_e`.
struct Gateway<S: FpSuite, B: NodeBackend<S>> {
    backends: Vec<B>,
    _marker: PhantomData<S>,
}

impl<S: FpSuite, B: NodeBackend<S>> Gateway<S, B> {
    fn new(backends: Vec<B>) -> Self {
        Self {
            backends,
            _marker: PhantomData,
        }
    }

    fn combine(
        &self,
        sharing: &Sharing<S::Variant>,
        epoch: u32,
        blinded: &[Point<S>],
    ) -> Result<Vec<Point<S>>, GatewayError> {
        let need = sharing.required() as usize;
        let m = blinded.len();
        let mut chosen: Vec<NodeResponse<S>> = Vec::with_capacity(need);
        for backend in &self.backends {
            let Ok(resp) = backend.evaluate(epoch, blinded) else {
                continue;
            };
            if resp.shards.len() != m {
                return Err(GatewayError::ShardCountMismatch {
                    node_id: resp.node_id,
                    got: resp.shards.len(),
                    expected: m,
                });
            }
            chosen.push(resp);
            if chosen.len() == need {
                break;
            }
        }
        if chosen.len() < need {
            return Err(GatewayError::InsufficientShards {
                epoch,
                got: chosen.len(),
                need,
            });
        }
        let mut combined = Vec::with_capacity(m);
        for j in 0..m {
            let partials: Vec<PartialSignature<S::Variant>> = chosen
                .iter()
                .map(|r| PartialSignature {
                    index: Participant::new(r.node_id),
                    value: r.shards[j],
                })
                .collect();
            let sigma = S::combine(sharing, &partials)
                .map_err(|e| GatewayError::Combine(format!("{e:?}")))?;
            combined.push(sigma);
        }
        Ok(combined)
    }
}

/// One in-process committee node: an [`FpNode`] reached directly (no network).
struct LocalNode {
    node: FpNode<Suite>,
}

impl NodeBackend<Suite> for LocalNode {
    fn evaluate(
        &self,
        epoch: u32,
        blinded: &[Point<Suite>],
    ) -> Result<NodeResponse<Suite>, BackendError> {
        let shards = self
            .node
            .evaluate(epoch, 0, blinded)
            .map_err(|e| Box::new(e) as BackendError)?;
        Ok(NodeResponse {
            node_id: shards.node_id,
            shards: shards.shards,
        })
    }
}

/// A committee serving a single epoch: the public OPRF sharing + the in-process gateway
/// over the OPRF shares, and the attestation sharing + a second gateway over the
/// attestation shares (what handles are signed with).
struct EpochCommittee {
    sharing: Sharing<Var>,
    gateway: Gateway<Suite, LocalNode>,
    att_sharing: Sharing<Var>,
    att_gateway: Gateway<Suite, LocalNode>,
}

/// The in-process OPRF reference backend: one committee per served epoch. It
/// implements the crate-local [`OprfBackend`] seam — the same one the binary adapts
/// the distributed committee onto.
pub struct InProcessOprf {
    committees: BTreeMap<u32, EpochCommittee>,
}

impl InProcessOprf {
    /// Build a single-epoch committee from a **pre-dealt** key — lets a test control the
    /// DKG and compute a reference `F` independently.
    pub fn from_dealt(epoch: u32, dealt: &DealtKey<Suite>) -> Self {
        let nodes_over = |shares: &[fp_core::Share]| -> Vec<LocalNode> {
            shares
                .iter()
                .map(|s| {
                    let mut node = FpNode::new();
                    node.install_epoch(epoch, 0, s.clone(), EpochStatus::Live);
                    LocalNode { node }
                })
                .collect()
        };
        let mut committees = BTreeMap::new();
        committees.insert(
            epoch,
            EpochCommittee {
                sharing: dealt.sharing.clone(),
                gateway: Gateway::new(nodes_over(&dealt.shares)),
                // The attestation shares ride a ring of their own here: the in-process
                // `NodeBackend` seam evaluates whatever share its ring holds at generation 0.
                att_sharing: dealt.att_sharing.clone(),
                att_gateway: Gateway::new(nodes_over(&dealt.att_shares)),
            },
        );
        Self { committees }
    }

    /// Evaluate the OPRF for a batch of canonical preimages in one epoch (each blinded
    /// with its own fresh `rho`; `F` is blind-agnostic). Synchronous (no I/O).
    ///
    /// One OS-seeded [`csprng`] is minted per call and its stream drives every `rho` in the
    /// batch. Even though this backend is test-only, `rho` must stay unpredictable for it to
    /// be a faithful reference for the deployed path — never seed it deterministically.
    fn fingerprint_batch_sync(
        &self,
        epoch: u32,
        preimages: &[Vec<u8>],
    ) -> Result<Vec<Fr>, OprfBackendError> {
        let mut rng = csprng();
        let mut rhos = Vec::with_capacity(preimages.len());
        let mut blinded = Vec::with_capacity(preimages.len());
        for pre in preimages {
            let rho = Scalar::random(&mut rng);
            blinded.push(Suite::blind(&Suite::h1(pre), &rho));
            rhos.push(rho);
        }
        let combined = self.evaluate_sync(epoch, &blinded)?;
        fp_core::oprf::unblind_finalize(&combined, &rhos)
            .map_err(|e| OprfBackendError::Failed(format!("finalize failed: {e:?}")))
    }

    /// Evaluate blinded points in process: combine, then re-check every σ against the
    /// finalized `PK_e` (the aggregator is untrusted).
    fn evaluate_sync(
        &self,
        epoch: u32,
        blinded: &[Point<Suite>],
    ) -> Result<Vec<Point<Suite>>, OprfBackendError> {
        let committee = self
            .committees
            .get(&epoch)
            .ok_or(OprfBackendError::UnknownEpoch { epoch })?;
        let combined = committee
            .gateway
            .combine(&committee.sharing, epoch, blinded)
            .map_err(|e| OprfBackendError::Failed(format!("combine failed: {e:?}")))?;
        let pk_e: &GroupKey<Suite> = committee.sharing.public();
        if !combined
            .iter()
            .zip(blinded)
            .all(|(sigma, b)| Suite::verify_combined(pk_e, b, sigma))
        {
            return Err(OprfBackendError::Failed(
                "combined signature failed PK_e verification".into(),
            ));
        }
        Ok(combined)
    }

    /// Threshold-sign a seal handle in process: hash the message under `DST_SEAL`, gather the
    /// committee's ATTESTATION shards for it through the in-process gateway over the
    /// attestation shares, combine against the attestation sharing, and verify under `PK_att`.
    ///
    /// Reference-backend caveat, deliberate: the nodes here are handed the already-hashed
    /// point (the in-process `NodeBackend` seam takes points, not cursors), whereas over the
    /// wire each node is handed the CURSOR and rebuilds the message from its own seal record —
    /// that is the `"H"` frame's whole purpose. The artefact produced is identical; only the
    /// "who derives the message" property is not exercised by this backend, and it is
    /// exercised by fp-p2p's own seal-handle round tests.
    fn sign_handle_sync(
        &self,
        pool_epoch: u32,
        message: &[u8],
    ) -> Result<HandleCertificate, OprfBackendError> {
        let committee = self
            .committees
            .get(&pool_epoch)
            .ok_or(OprfBackendError::UnknownEpoch { epoch: pool_epoch })?;
        let point = Suite::handle_point(message);
        let combined = committee
            .att_gateway
            .combine(&committee.att_sharing, pool_epoch, &[point])
            .map_err(|e| OprfBackendError::Failed(format!("handle combine failed: {e:?}")))?;
        let signature = *combined
            .first()
            .ok_or_else(|| OprfBackendError::Failed("no handle signature".into()))?;
        let pk_att: &GroupKey<Suite> = committee.att_sharing.public();
        // The seam's contract: never return a certificate this node could not verify.
        if !Suite::verify_handle(pk_att, message, &signature) {
            return Err(OprfBackendError::Failed(
                "handle signature failed PK_att verification".into(),
            ));
        }
        Ok(HandleCertificate {
            group_key: Suite::compress_key(pk_att),
            dst: String::from_utf8(Suite::DST_SEAL.to_vec()).expect("DST_SEAL is ASCII"),
            signature: Suite::compress(&signature),
        })
    }
}

impl OprfBackend for InProcessOprf {
    // Wholly synchronous (the in-process gateway needs no I/O); an immediately-ready
    // future satisfies the async seam.
    async fn fingerprint_batch(
        &self,
        epoch: u32,
        preimages: Vec<Vec<u8>>,
    ) -> Result<Vec<Fr>, OprfBackendError> {
        self.fingerprint_batch_sync(epoch, &preimages)
    }

    async fn evaluate_blinded(
        &self,
        epoch: u32,
        blinded: Vec<Point<Suite>>,
    ) -> Result<Vec<Point<Suite>>, OprfBackendError> {
        self.evaluate_sync(epoch, &blinded)
    }

    async fn sign_seal_handle(
        &self,
        _ctx: [u8; 32],
        pool_epoch: u32,
        _seal_id: [u8; 32],
        message: Vec<u8>,
    ) -> Result<HandleCertificate, OprfBackendError> {
        // `ctx` is what would travel to the committee; in process there is no frame, and the
        // caller's message is already the one this backend's nodes would rebuild.
        self.sign_handle_sync(pool_epoch, &message)
    }
}
