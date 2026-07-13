//! Production gRPC front door: bind the volo [`FingerprintService`] on a TCP
//! socket. This is the public edge an SRA calls (`ComputeSingleFingerprint` /
//! `ComputeBatchFingerprint`); behind it the service drives whichever
//! [`OprfBackend`] it was built with — the in-process committee or the
//! distributed `GatewayClient` — so the wire API is identical to the deployed
//! `pso-transaction-fingerprinting` service.
//!
//! ## mTLS
//!
//! The public edge should be mutually authenticated. volo-grpc gates TLS behind
//! its `rustls` feature; enable this crate's `tls` feature (which turns it on)
//! and call [`serve_mtls`] with a `ServerTlsConfig` carrying the server cert/key
//! and the client-CA roots to require client certs. Cert provisioning (the SRA
//! ↔ front-door PKI) is a deployment concern and lives outside this crate.

use std::net::SocketAddr;

use volo::net::Address;
use volo_grpc::server::{Server, ServiceBuilder};
use volo_grpc::BoxError;

use fp_p2p::OprfBackend;

use crate::dedup::DedupBackend;
use crate::net::pso::transaction_fingerprinting::fingerprint::v1::FingerprintServiceServer;
use crate::FingerprintService;

/// Serve the `FingerprintService` (plaintext h2c) on `addr` until the process
/// exits. `service` may wrap any [`OprfBackend`] + [`DedupBackend`]. For the
/// mutually-authenticated public edge use [`serve_mtls`] (requires the `tls` feature).
pub async fn serve<B: OprfBackend, D: DedupBackend>(
    addr: SocketAddr,
    service: FingerprintService<B, D>,
) -> Result<(), BoxError> {
    Server::new()
        .add_service(ServiceBuilder::new(FingerprintServiceServer::new(service)).build())
        .run(Address::from(addr))
        .await
}

/// Serve the `FingerprintService` over (m)TLS on `addr`. Pass a `ServerTlsConfig`
/// holding the server cert/key and — for mutual auth — the client-CA roots. Only
/// available with the `tls` feature (which enables `volo-grpc/rustls`).
#[cfg(feature = "tls")]
pub async fn serve_mtls<B: OprfBackend, D: DedupBackend>(
    addr: SocketAddr,
    service: FingerprintService<B, D>,
    tls: volo::net::tls::ServerTlsConfig,
) -> Result<(), BoxError> {
    Server::new()
        .tls_config(tls)
        .add_service(ServiceBuilder::new(FingerprintServiceServer::new(service)).build())
        .run(Address::from(addr))
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    use pilota::FastStr;
    use rand::{rngs::StdRng, SeedableRng};

    use fp_canonical::{canonical_mandated, Direction};
    use fp_state::management::dkg::LocalCommittee;
    use fp_core::{FpSuite, PsoFpV1, N3f1};

    use crate::net::pso::transaction_fingerprinting::common::v1 as common;
    use crate::net::pso::transaction_fingerprinting::fingerprint::v1 as pb;
    use crate::net::pso::transaction_fingerprinting::fingerprint::v1::FingerprintServiceClientBuilder;
    use crate::dedup::NoDedup;
    use crate::oprf::InProcessOprf;
    use fp_core::fr_to_be32;

    // A V1-style settlement instant: 2025-09-23 00:00:00 UTC ⇒ key epoch 2907.
    const SECS_V1: u64 = 20_354 * 86_400;
    const EPOCH_V1: u32 = 2907;

    /// Grab a free localhost port (bind to :0, read it back, release it). A small
    /// TOCTOU window remains, acceptable for a test.
    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    /// The full public edge end to end: bind the volo server on a real TCP
    /// socket, call it with a volo gRPC client, and confirm the returned `F`
    /// equals the reference OPRF over the same committee.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn server_round_trip_over_tcp() {
        let mut rng = StdRng::seed_from_u64(0x5e);
        let dealt = LocalCommittee::<PsoFpV1>::generate(&mut rng, b"fp-grpc-dkg", 7).unwrap().dealt_key();

        // Reference F (rho = 1; F is blind-agnostic).
        let pre = canonical_mandated("dbc:GB:NWBK", 826, 12, 340_000_000_000_000_000, Direction::Debit, SECS_V1)
            .unwrap();
        let t = dealt.sharing.required::<N3f1>() as usize;
        let parts: Vec<_> =
            dealt.shares.iter().take(t).map(|s| PsoFpV1::node_eval(s, &PsoFpV1::h1(&pre))).collect();
        let f_ref =
            fr_to_be32(&PsoFpV1::finalize(&PsoFpV1::combine(&dealt.sharing, &parts).unwrap()).unwrap());

        let service = FingerprintService::new(InProcessOprf::from_dealt(EPOCH_V1, &dealt), NoDedup);
        let addr: SocketAddr = ([127, 0, 0, 1], free_port()).into();
        tokio::spawn(async move { serve(addr, service).await.expect("server run") });

        let client = FingerprintServiceClientBuilder::new("fp-front-door").address(addr).build();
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

        // The server binds asynchronously; retry the first call until it accepts.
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
        assert_eq!(fp.fingerprint.as_ref(), &f_ref[..], "TCP round-trip F != reference OPRF");
    }
}
