//! Production gRPC front door: bind the volo fingerprint services on a TCP socket.
//!
//! Two deployment shapes:
//! - [`serve`] mounts **both** the v1 compute-only [`ComputeService`] and the v2
//!   trust-surface [`FingerprintService`] (dedup + seal, and the v2 `EvaluationService`
//!   over the same value) on one socket — the full node. They dispatch on distinct proto packages (`fingerprint.v1` /
//!   `fingerprint.v2`), so both coexist behind one address.
//! - [`serve_compute`] mounts **only** the v1 compute-only service — a light node
//!   with no dedup/consensus.
//!
//! Both shapes additionally mount the standard `grpc.health.v1.Health` (see
//! [`crate::health`]) on the same socket, fed by the [`HealthReporter`] the caller
//! passes in (and keeps a clone of to flip from its lifecycle).
//!
//! ## mTLS
//!
//! The public edge should be mutually authenticated. volo-grpc gates TLS behind its
//! `rustls` feature; enable this crate's `tls` feature and call the `_mtls` variants
//! with a `ServerTlsConfig`. Cert provisioning (the SRA ↔ front-door PKI) is a
//! deployment concern outside this crate.

use std::net::SocketAddr;

use volo::net::Address;
use volo_grpc::server::{Server, ServiceBuilder};
use volo_grpc::BoxError;

use crate::dedup::DedupBackend;
use crate::grpc::health::v1::HealthServer;
use crate::health::HealthReporter;
use crate::net::pso::transaction_fingerprinting::fingerprint::v1::FingerprintServiceServer as ComputeServer;
use crate::net::pso::transaction_fingerprinting::fingerprint::v2::EvaluationServiceServer as EvaluationServer;
use crate::net::pso::transaction_fingerprinting::fingerprint::v2::FingerprintServiceServer as FingerprintServer;
use crate::oprf_backend::OprfBackend;
use crate::{ComputeService, FingerprintService};

/// Serve both v1 (compute-only) and v2 (dedup + seal) on `addr` (plaintext h2c) until
/// the process exits, plus the standard `grpc.health.v1.Health` fed by `health` —
/// three services, one socket. Both fingerprint services wrap the same
/// [`OprfBackend`]; v2 also wraps a [`DedupBackend`]. The caller keeps a clone of the
/// [`HealthReporter`] and flips it from its lifecycle (typically
/// [`HealthReporter::full`]'s registry). For the mutually-authenticated public edge use
/// [`serve_mtls`] (requires the `tls` feature).
pub async fn serve<B: OprfBackend, D: DedupBackend>(
    addr: SocketAddr,
    compute: ComputeService<B>,
    fingerprint: FingerprintService<B, D>,
    health: HealthReporter,
) -> Result<(), BoxError> {
    Server::new()
        .add_service(ServiceBuilder::new(ComputeServer::new(compute)).build())
        .add_service(ServiceBuilder::new(EvaluationServer::new(fingerprint.clone())).build())
        .add_service(ServiceBuilder::new(FingerprintServer::new(fingerprint)).build())
        .add_service(ServiceBuilder::new(HealthServer::new(health)).build())
        .run(Address::from(addr))
        .await
}

/// Serve only the v1 compute-only [`ComputeService`] on `addr` (plaintext h2c) — the
/// light-node shape (no dedup/consensus) — plus the standard `grpc.health.v1.Health`
/// fed by `health` (typically [`HealthReporter::compute_only`]'s registry).
pub async fn serve_compute<B: OprfBackend>(
    addr: SocketAddr,
    compute: ComputeService<B>,
    health: HealthReporter,
) -> Result<(), BoxError> {
    Server::new()
        .add_service(ServiceBuilder::new(ComputeServer::new(compute)).build())
        .add_service(ServiceBuilder::new(HealthServer::new(health)).build())
        .run(Address::from(addr))
        .await
}

/// Serve both services (plus health) over (m)TLS on `addr`. Pass a `ServerTlsConfig`
/// holding the server cert/key and — for mutual auth — the client-CA roots. Only with
/// the `tls` feature (which enables `volo-grpc/rustls`).
#[cfg(feature = "tls")]
pub async fn serve_mtls<B: OprfBackend, D: DedupBackend>(
    addr: SocketAddr,
    compute: ComputeService<B>,
    fingerprint: FingerprintService<B, D>,
    health: HealthReporter,
    tls: volo::net::tls::ServerTlsConfig,
) -> Result<(), BoxError> {
    Server::new()
        .tls_config(tls)
        .add_service(ServiceBuilder::new(ComputeServer::new(compute)).build())
        .add_service(ServiceBuilder::new(EvaluationServer::new(fingerprint.clone())).build())
        .add_service(ServiceBuilder::new(FingerprintServer::new(fingerprint)).build())
        .add_service(ServiceBuilder::new(HealthServer::new(health)).build())
        .run(Address::from(addr))
        .await
}

/// Serve only the v1 compute-only service (plus health) over (m)TLS on `addr`.
#[cfg(feature = "tls")]
pub async fn serve_compute_mtls<B: OprfBackend>(
    addr: SocketAddr,
    compute: ComputeService<B>,
    health: HealthReporter,
    tls: volo::net::tls::ServerTlsConfig,
) -> Result<(), BoxError> {
    Server::new()
        .tls_config(tls)
        .add_service(ServiceBuilder::new(ComputeServer::new(compute)).build())
        .add_service(ServiceBuilder::new(HealthServer::new(health)).build())
        .run(Address::from(addr))
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    use pilota::FastStr;
    use rand::{rngs::StdRng, SeedableRng};

    use fp_canonical::{canonical, Direction, SchemePolicy};
    use fp_core::fr_to_be32;
    use fp_core::{FpSuite, PsoFpV1};
    use fp_state::management::dkg::LocalCommittee;

    use crate::net::pso::transaction_fingerprinting::common::v1 as common;
    use crate::net::pso::transaction_fingerprinting::fingerprint::v1 as pb;
    use crate::net::pso::transaction_fingerprinting::fingerprint::v1::FingerprintServiceClientBuilder;
    use crate::oprf::InProcessOprf;

    // A V1-style settlement instant: 2025-09-23 00:00:00 UTC ⇒ key epoch 2907.
    const SECS_V1: u64 = 20_354 * 86_400;
    const EPOCH_V1: u32 = 2907;

    /// Grab a free localhost port (bind to :0, read it back, release it).
    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    /// The v1 compute-only edge end to end: bind the volo server, call it with a volo
    /// client, and confirm the returned `F` equals the reference OPRF.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn compute_round_trip_over_tcp() {
        let mut rng = StdRng::seed_from_u64(0x5e);
        let dealt = LocalCommittee::<PsoFpV1>::generate(&mut rng, b"fp-grpc-dkg", 7)
            .unwrap()
            .dealt_key();

        let pre = canonical(
            "dbc:GB:NWBK",
            826,
            12,
            340_000_000_000_000_000,
            Direction::Debit,
            SECS_V1,
        )
        .unwrap();
        let t = dealt.sharing.required() as usize;
        let parts: Vec<_> = dealt
            .shares
            .iter()
            .take(t)
            .map(|s| PsoFpV1::node_eval(s, &PsoFpV1::h1(&pre)))
            .collect();
        let f_ref = fr_to_be32(
            &PsoFpV1::finalize(&PsoFpV1::combine(&dealt.sharing, &parts).unwrap()).unwrap(),
        );

        let compute = ComputeService::new(InProcessOprf::from_dealt(EPOCH_V1, &dealt));
        let addr: SocketAddr = ([127, 0, 0, 1], free_port()).into();
        let health = HealthReporter::compute_only();
        tokio::spawn(async move {
            serve_compute(addr, compute, health)
                .await
                .expect("server run")
        });

        let client = FingerprintServiceClientBuilder::new("fp-front-door")
            .address(addr)
            .build();
        let data = pb::TransactionFingerprintData {
            bank_identifier: FastStr::new("dbc:GB:NWBK"),
            amount: Some(common::Money {
                currency: common::Currency::CURRENCY_GBP,
                units: 12,
                atto: 340_000_000_000_000_000,
                _unknown_fields: Default::default(),
            }),
            settlement_date: SECS_V1,
            direction: pb::Direction::DIRECTION_DEBIT,
            _unknown_fields: Default::default(),
        };

        let mut last_err = None;
        let mut answer = None;
        for _ in 0..50 {
            let req = pb::ComputeSingleFingerprintRequest {
                transaction_data: Some(data.clone()),
                _unknown_fields: Default::default(),
            };
            match client.compute_single_fingerprint(req).await {
                Ok(resp) => {
                    answer = Some(resp.into_inner());
                    break;
                }
                Err(e) => {
                    last_err = Some(e);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
        let resp = answer.unwrap_or_else(|| panic!("server never answered: {last_err:?}"));
        let fp = resp.fingerprint.expect("fingerprint present");
        assert_eq!(
            fp.fingerprint.as_ref(),
            &f_ref[..],
            "TCP round-trip F != reference OPRF"
        );
    }

    /// The TP's compute path end to end: bind the v1 compute-only server, drive a
    /// multi-item `ComputeBatchFingerprint` (unary batch-in/batch-out) over TCP, and
    /// confirm every returned `F` matches the reference OPRF — one endpoint, no dedup.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn compute_batch_round_trip_over_tcp() {
        let mut rng = StdRng::seed_from_u64(0x5e);
        let dealt = LocalCommittee::<PsoFpV1>::generate(&mut rng, b"fp-grpc-dkg", 7)
            .unwrap()
            .dealt_key();

        // Reference F for a given unit amount (all in EPOCH_V1).
        let t = dealt.sharing.required() as usize;
        let f_ref = |units: u64| -> [u8; 32] {
            let pre = canonical("dbc:GB:NWBK", 826, units, 0, Direction::Debit, SECS_V1).unwrap();
            let parts: Vec<_> = dealt
                .shares
                .iter()
                .take(t)
                .map(|s| PsoFpV1::node_eval(s, &PsoFpV1::h1(&pre)))
                .collect();
            fr_to_be32(
                &PsoFpV1::finalize(&PsoFpV1::combine(&dealt.sharing, &parts).unwrap()).unwrap(),
            )
        };

        let compute = ComputeService::new(InProcessOprf::from_dealt(EPOCH_V1, &dealt));
        let addr: SocketAddr = ([127, 0, 0, 1], free_port()).into();
        let health = HealthReporter::compute_only();
        tokio::spawn(async move {
            serve_compute(addr, compute, health)
                .await
                .expect("server run")
        });

        let client = FingerprintServiceClientBuilder::new("fp-front-door")
            .address(addr)
            .build();
        let mk_item = |id: &str, units: u64| pb::compute_batch_fingerprint_request::Item {
            item_id: FastStr::new(id),
            transaction_data: Some(pb::TransactionFingerprintData {
                bank_identifier: FastStr::new("dbc:GB:NWBK"),
                amount: Some(common::Money {
                    currency: common::Currency::CURRENCY_GBP,
                    units,
                    atto: 0,
                    _unknown_fields: Default::default(),
                }),
                settlement_date: SECS_V1,
                direction: pb::Direction::DIRECTION_DEBIT,
                _unknown_fields: Default::default(),
            }),
        };
        let batch = vec![mk_item("a", 11), mk_item("b", 22), mk_item("c", 33)];

        let mut answer = None;
        let mut last_err = None;
        for _ in 0..50 {
            let req = pb::ComputeBatchFingerprintRequest {
                transaction_batch: batch.clone(),
                _unknown_fields: Default::default(),
            };
            match client.compute_batch_fingerprint(req).await {
                Ok(resp) => {
                    answer = Some(resp.into_inner());
                    break;
                }
                Err(e) => {
                    last_err = Some(e);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
        let resp = answer.unwrap_or_else(|| panic!("server never answered: {last_err:?}"));
        assert_eq!(resp.results.len(), 3, "one result per item");
        let by_id: std::collections::HashMap<_, _> = resp
            .results
            .into_iter()
            .map(|r| (r.item_id.to_string(), r.fingerprint.unwrap().fingerprint))
            .collect();
        assert_eq!(by_id["a"].as_ref(), &f_ref(11)[..], "item a");
        assert_eq!(by_id["b"].as_ref(), &f_ref(22)[..], "item b");
        assert_eq!(by_id["c"].as_ref(), &f_ref(33)[..], "item c");
    }

    /// The service enforces its configured scheme set: the default (`dbc` + `aba`)
    /// serves both and rejects `bic` with `INVALID_ARGUMENT`; a `bic`-only policy
    /// flips exactly that. Confirms the config actually reaches the request path.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn service_enforces_configured_schemes() {
        use crate::net::pso::transaction_fingerprinting::fingerprint::v1::FingerprintService as _;
        use volo_grpc::{Code, Request};

        let mut rng = StdRng::seed_from_u64(0x5e);
        let dealt = LocalCommittee::<PsoFpV1>::generate(&mut rng, b"fp-grpc-dkg", 7)
            .unwrap()
            .dealt_key();
        let backend = std::sync::Arc::new(InProcessOprf::from_dealt(EPOCH_V1, &dealt));

        let req = |bank: &str| {
            Request::new(pb::ComputeSingleFingerprintRequest {
                transaction_data: Some(pb::TransactionFingerprintData {
                    bank_identifier: FastStr::new(bank),
                    amount: Some(common::Money {
                        currency: common::Currency::CURRENCY_GBP,
                        units: 12,
                        atto: 0,
                        _unknown_fields: Default::default(),
                    }),
                    settlement_date: SECS_V1,
                    direction: pb::Direction::DIRECTION_DEBIT,
                    _unknown_fields: Default::default(),
                }),
                _unknown_fields: Default::default(),
            })
        };

        let default_policy = ComputeService::from_arc(backend.clone());
        assert!(default_policy
            .compute_single_fingerprint(req("dbc:GB:NWBK"))
            .await
            .is_ok());
        assert!(default_policy
            .compute_single_fingerprint(req("aba:021000021"))
            .await
            .is_ok());
        let err = default_policy
            .compute_single_fingerprint(req("bic:NWBKGB2L"))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);
        assert!(
            err.message().contains("unsupported scheme 'bic'"),
            "got: {}",
            err.message()
        );

        let bic_only = ComputeService::from_arc(backend)
            .with_scheme_policy(SchemePolicy::new(["bic"]).unwrap());
        assert!(bic_only
            .compute_single_fingerprint(req("bic:NWBKGB2L"))
            .await
            .is_ok());
        let err = bic_only
            .compute_single_fingerprint(req("dbc:GB:NWBK"))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);
        assert!(
            err.message().contains("unsupported scheme 'dbc'"),
            "got: {}",
            err.message()
        );
    }

    /// The standard health service rides the SAME socket as the fingerprint services: a stock
    /// `grpc.health.v1` client Checks the overall name over TCP, sees the caller-held reporter's
    /// flip, and an unregistered name answers SERVICE_UNKNOWN.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn health_served_on_the_same_socket() {
        use crate::grpc::health::v1::health_check_response::ServingStatus;
        use crate::grpc::health::v1::{HealthCheckRequest, HealthClientBuilder};
        use crate::health::OVERALL;

        let mut rng = StdRng::seed_from_u64(0x5e);
        let dealt = LocalCommittee::<PsoFpV1>::generate(&mut rng, b"fp-grpc-dkg", 7)
            .unwrap()
            .dealt_key();
        let compute = ComputeService::new(InProcessOprf::from_dealt(EPOCH_V1, &dealt));
        let addr: SocketAddr = ([127, 0, 0, 1], free_port()).into();
        let health = HealthReporter::compute_only();
        let serve_health = health.clone();
        tokio::spawn(async move {
            serve_compute(addr, compute, serve_health)
                .await
                .expect("server run")
        });

        let client = HealthClientBuilder::new("fp-health").address(addr).build();
        let check = |service: &str| HealthCheckRequest {
            service: FastStr::new(service),
        };

        // Retry until the listener is up; the first answer must be the initial NOT_SERVING.
        let mut status = None;
        for _ in 0..50 {
            match client.check(check(OVERALL)).await {
                Ok(resp) => {
                    status = Some(resp.into_inner().status);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
        assert_eq!(
            status,
            Some(ServingStatus::NOT_SERVING),
            "initial value before any flip"
        );

        health.set(OVERALL, true);
        let flipped = client
            .check(check(OVERALL))
            .await
            .expect("server up")
            .into_inner();
        assert_eq!(
            flipped.status,
            ServingStatus::SERVING,
            "the caller-held reporter's flip"
        );

        let unknown = client
            .check(check("no.such.Service"))
            .await
            .expect("server up")
            .into_inner();
        assert_eq!(unknown.status, ServingStatus::SERVICE_UNKNOWN);
    }

    /// The full node's socket routes the v2 `EvaluationService`: a blinded point sent over TCP
    /// comes back evaluated under the epoch key. Without the mount this is `UNIMPLEMENTED`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn evaluate_blinded_round_trip_over_tcp() {
        use crate::net::pso::transaction_fingerprinting::fingerprint::v2 as pb2;
        use fp_types::dedup::{ClaimCheck, ClaimEntry, ClaimOutcome, LoaderContext};

        /// A dedup backend whose claim rule accepts every epoch; nothing else is called.
        struct OpenClock;
        impl DedupBackend for OpenClock {
            async fn claim_refusal(
                &self,
                _: u32,
            ) -> Result<ClaimCheck, crate::dedup::DedupBackendError> {
                Ok(ClaimCheck::Claimable)
            }
            async fn claim(
                &self,
                _: u32,
                _: Vec<ClaimEntry>,
            ) -> Result<Vec<ClaimOutcome>, crate::dedup::DedupBackendError> {
                unreachable!()
            }
            async fn seal(
                &self,
                _: LoaderContext,
                _: u32,
                _: u64,
                _: [u8; 32],
                _: [u8; 20],
                _: [u8; 32],
            ) -> Result<fp_types::dedup::SealHandle, crate::dedup::DedupBackendError> {
                unreachable!()
            }
            async fn certify(
                &self,
                _: LoaderContext,
                _: u32,
                _: [u8; 32],
                _: [u8; 96],
                _: [u8; 48],
            ) -> Result<fp_types::dedup::SealHandle, crate::dedup::DedupBackendError> {
                unreachable!()
            }
            async fn get_sealed_batch(
                &self,
                _: LoaderContext,
                _: u32,
                _: Option<[u8; 32]>,
            ) -> Result<Option<fp_types::dedup::SealRecord>, crate::dedup::DedupBackendError>
            {
                unreachable!()
            }
            async fn get_epoch(
                &self,
                _: u32,
            ) -> Result<Option<crate::dedup::SignedEpochEntry>, crate::dedup::DedupBackendError>
            {
                unreachable!()
            }
        }

        let mut rng = StdRng::seed_from_u64(0x5e);
        let dealt = LocalCommittee::<PsoFpV1>::generate(&mut rng, b"fp-grpc-dkg", 7)
            .unwrap()
            .dealt_key();
        let backend = std::sync::Arc::new(InProcessOprf::from_dealt(EPOCH_V1, &dealt));
        let reference = backend.clone();
        let compute = ComputeService::from_arc(backend.clone());
        let fingerprint =
            FingerprintService::from_arc(backend, OpenClock).without_enclave_authentication();
        let addr: SocketAddr = ([127, 0, 0, 1], free_port()).into();
        tokio::spawn(async move {
            serve(addr, compute, fingerprint, HealthReporter::full())
                .await
                .expect("server run")
        });

        let pre = canonical("dbc:GB:NWBK", 826, 12, 0, Direction::Debit, SECS_V1).unwrap();
        let (blinded, rhos) = fp_core::oprf::blind_batch(std::slice::from_ref(&pre));
        let client = pb2::EvaluationServiceClientBuilder::new("fp-eval")
            .address(addr)
            .build();
        let mut answer = None;
        let mut last_err = None;
        for _ in 0..50 {
            let req = pb2::EvaluateBlindedRequest {
                fs_epoch: EPOCH_V1,
                blinded: vec![pilota::Bytes::from(PsoFpV1::compress(&blinded[0]))],
                ..Default::default()
            };
            match client.evaluate_blinded(req).await {
                Ok(resp) => {
                    answer = Some(resp.into_inner());
                    break;
                }
                Err(e) => {
                    last_err = Some(e);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
        let resp = answer.unwrap_or_else(|| panic!("server never answered: {last_err:?}"));
        let evaluated = fp_core::oprf::decode_points(&resp.evaluated).expect("points");
        let f = fp_core::oprf::unblind_finalize(&evaluated, &rhos).unwrap();
        let want = reference
            .fingerprint_batch(EPOCH_V1, vec![pre])
            .await
            .unwrap();
        assert_eq!(fr_to_be32(&f[0]), fr_to_be32(&want[0]));
    }
}
