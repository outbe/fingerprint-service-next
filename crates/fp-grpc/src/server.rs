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

    use fp_canonical::{bank_identifier_hash, canonical, Direction};
    use fp_core::fr_to_be32;
    use fp_core::PsoFpV1;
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

    /// The node's socket end to end, through the real client signing as an enclave: a
    /// transaction is fingerprinted and claimed over TCP, and `grpc.health.v1` on the same socket reports the caller-held
    /// reporter's flips.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn evaluation_and_health_round_trip_over_tcp() {
        use crate::grpc::health::v1::health_check_response::ServingStatus;
        use crate::grpc::health::v1::{HealthCheckRequest, HealthClientBuilder};
        use crate::health::OVERALL;
        use fp_types::dedup::{ClaimCheck, ClaimEntry, ClaimOutcome, LoaderContext};

        /// A dedup backend whose claim rule accepts every epoch and every claim.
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
                entries: Vec<ClaimEntry>,
            ) -> Result<Vec<ClaimOutcome>, crate::dedup::DedupBackendError> {
                Ok(entries
                    .iter()
                    .map(|e| ClaimOutcome {
                        f: e.f,
                        status: fp_types::dedup::ClaimStatus::Claimed,
                    })
                    .collect())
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
        const SEED: [u8; 32] = [0x5A; 32];
        const ATTESTER: [u8; 20] = [0xA7; 20];
        /// A registry that knows exactly the test enclave.
        struct OneEnclave;
        impl crate::EnclaveRegistry for OneEnclave {
            fn lookup<'a>(&'a self, enclave_pk: &'a [u8; 32]) -> crate::LookupFuture<'a> {
                let known = *enclave_pk == fp_core::enclave::enclave_public_key(&SEED);
                Box::pin(async move {
                    Ok(if known {
                        crate::EnclaveStatus::Active { attester: ATTESTER }
                    } else {
                        crate::EnclaveStatus::Unknown
                    })
                })
            }
        }

        let backend = std::sync::Arc::new(InProcessOprf::from_dealt(EPOCH_V1, &dealt));
        let reference = backend.clone();
        let fingerprint =
            FingerprintService::from_arc(backend, OpenClock).with_enclave_registry(OneEnclave);
        let addr: SocketAddr = ([127, 0, 0, 1], free_port()).into();
        let health = HealthReporter::full();
        let serve_health = health.clone();
        tokio::spawn(async move {
            serve(addr, fingerprint, serve_health)
                .await
                .expect("server run")
        });

        // The real client, signing as the registered enclave: blind → EvaluateBlinded →
        // unblind, with the epoch derived from the calendar, then ClaimBatch.
        let client = fp_client::BlindedClient::connect(
            "fp-test",
            addr,
            Some(fp_client::Signer {
                l2_chain_id: 7,
                attester: ATTESTER,
                seed: SEED,
            }),
        );
        let calendar = fp_canonical::Calendar::production(0);
        let tx = fp_client::Transaction {
            bank_identifier: "dbc:GB:NWBK",
            currency: 826,
            units: 12,
            atto: 0,
            direction: Direction::Debit,
            settlement_secs: SECS_V1,
        };
        let mut answer = None;
        let mut last_err = None;
        for _ in 0..50 {
            match client.fingerprint_transactions(&calendar, &[tx]).await {
                Ok(fps) => {
                    answer = Some(fps);
                    break;
                }
                Err(e) => {
                    last_err = Some(e);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
        let fps = answer.unwrap_or_else(|| panic!("server never answered: {last_err:?}"));
        let (epoch, f) = (fps[0].0, fps[0].1.expect("not refused"));
        assert_eq!(epoch, EPOCH_V1, "the calendar selects the key epoch");
        let pre = canonical(
            &bank_identifier_hash("dbc:GB:NWBK").unwrap(),
            826,
            12,
            0,
            Direction::Debit,
            SECS_V1,
        );
        let want = reference
            .fingerprint_batch(EPOCH_V1, vec![pre])
            .await
            .unwrap();
        assert_eq!(f, fr_to_be32(&want[0]));

        let claimed = client
            .claim([0x33; 32], epoch, &[("a", f)])
            .await
            .expect("claim");
        assert_eq!(claimed.results.len(), 1);
        assert_eq!(claimed.results[0].item_id, "a");

        // An unsigned client is refused by an authenticating node.
        let unsigned = fp_client::BlindedClient::connect("fp-test", addr, None);
        let status = unsigned
            .fingerprint_transactions(&calendar, &[tx])
            .await
            .expect_err("unsigned");
        assert_eq!(status.code(), volo_grpc::Code::InvalidArgument);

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
