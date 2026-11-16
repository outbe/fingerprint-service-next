//! Production gRPC front door: bind the volo fingerprint services on a TCP socket.
//!
//! [`serve`] mounts the two v2 services — `EvaluationService` and `FingerprintService`, both
//! implemented by one [`FingerprintService`] value — and the standard `grpc.health.v1.Health`
//! (see [`crate::health`]) on one socket. The health service is fed by the [`HealthReporter`]
//! the caller passes in (and keeps a clone of to flip from its lifecycle).
//!
//! ## mTLS
//!
//! The public edge should be mutually authenticated. volo-grpc gates TLS behind its
//! `rustls` feature; enable this crate's `tls` feature and call [`serve_mtls`]
//! with a `ServerTlsConfig`. Cert provisioning (the SRA ↔ front-door PKI) is a
//! deployment concern outside this crate.

use std::net::SocketAddr;

use volo::net::Address;
use volo_grpc::server::{Server, ServiceBuilder};
use volo_grpc::BoxError;

use crate::dedup::DedupBackend;
use crate::grpc::health::v1::HealthServer;
use crate::health::HealthReporter;
use crate::net::pso::transaction_fingerprinting::fingerprint::v2::EvaluationServiceServer as EvaluationServer;
use crate::net::pso::transaction_fingerprinting::fingerprint::v2::FingerprintServiceServer as FingerprintServer;
use crate::oprf_backend::OprfBackend;
use crate::FingerprintService;

/// Serve the v2 services on `addr` (plaintext h2c) until the process exits, plus the
/// standard `grpc.health.v1.Health` fed by `health`. The caller keeps a clone of the
/// [`HealthReporter`] and flips it from its lifecycle. For the mutually-authenticated public
/// edge use [`serve_mtls`] (requires the `tls` feature).
pub async fn serve<B: OprfBackend, D: DedupBackend>(
    addr: SocketAddr,
    fingerprint: FingerprintService<B, D>,
    health: HealthReporter,
) -> Result<(), BoxError> {
    Server::new()
        .add_service(ServiceBuilder::new(EvaluationServer::new(fingerprint.clone())).build())
        .add_service(ServiceBuilder::new(FingerprintServer::new(fingerprint)).build())
        .add_service(ServiceBuilder::new(HealthServer::new(health)).build())
        .run(Address::from(addr))
        .await
}

/// Serve the v2 services (plus health) over (m)TLS on `addr`. Pass a `ServerTlsConfig`
/// holding the server cert/key and — for mutual auth — the client-CA roots. Only with
/// the `tls` feature (which enables `volo-grpc/rustls`).
#[cfg(feature = "tls")]
pub async fn serve_mtls<B: OprfBackend, D: DedupBackend>(
    addr: SocketAddr,
    fingerprint: FingerprintService<B, D>,
    health: HealthReporter,
    tls: volo::net::tls::ServerTlsConfig,
) -> Result<(), BoxError> {
    Server::new()
        .tls_config(tls)
        .add_service(ServiceBuilder::new(EvaluationServer::new(fingerprint.clone())).build())
        .add_service(ServiceBuilder::new(FingerprintServer::new(fingerprint)).build())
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

    use fp_canonical::{canonical, Direction};
    use fp_core::fr_to_be32;
    use fp_core::{FpSuite, PsoFpV1};
    use fp_state::management::dkg::LocalCommittee;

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

    /// The node's socket end to end: a blinded point sent over TCP comes back evaluated under
    /// the epoch key, and `grpc.health.v1` on the same socket reports the caller-held
    /// reporter's flips.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn evaluation_and_health_round_trip_over_tcp() {
        use crate::grpc::health::v1::health_check_response::ServingStatus;
        use crate::grpc::health::v1::{HealthCheckRequest, HealthClientBuilder};
        use crate::health::OVERALL;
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
        let fingerprint =
            FingerprintService::from_arc(backend, OpenClock).without_enclave_authentication();
        let addr: SocketAddr = ([127, 0, 0, 1], free_port()).into();
        let health = HealthReporter::full();
        let serve_health = health.clone();
        tokio::spawn(async move {
            serve(addr, fingerprint, serve_health)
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

        let probe = HealthClientBuilder::new("fp-health").address(addr).build();
        let check = |service: &str| HealthCheckRequest {
            service: FastStr::new(service),
        };
        let status = |service: &'static str| {
            let probe = probe.clone();
            async move {
                probe
                    .check(check(service))
                    .await
                    .expect("server up")
                    .into_inner()
                    .status
            }
        };
        assert_eq!(
            status(OVERALL).await,
            ServingStatus::NOT_SERVING,
            "before any flip"
        );
        health.set(OVERALL, true);
        assert_eq!(
            status(OVERALL).await,
            ServingStatus::SERVING,
            "the caller's flip"
        );
        assert_eq!(
            status("no.such.Service").await,
            ServingStatus::SERVICE_UNKNOWN
        );
    }
}
