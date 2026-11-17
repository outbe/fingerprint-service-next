//! The gRPC-standard health service (`grpc.health.v1`) and the [`HealthReporter`] that feeds it.
//!
//! volo-grpc ships no built-in health implementation, so the standard `health.proto` is vendored
//! into this crate's proto tree (`proto/grpc/health/v1/health.proto`) and generated through the
//! same volo-build pipeline as the fingerprint services. The service is mounted on the SAME
//! socket as v1/v2 by [`serve`](crate::serve) / [`serve_compute`](crate::serve_compute), so a
//! stock health client (grpcurl, a Kubernetes gRPC probe, a supervisor's watcher) needs no extra
//! endpoint.
//!
//! The [`HealthReporter`] is BOTH the writer handle the engine lifecycle flips
//! (`docs/engine-state-machine.md` §2.3/§4: `NOT_SERVING` until `Serving`, back to `NOT_SERVING`
//! on `Halted(PlaneClosed)` before the process exits) and the served `Health` implementation —
//! one registry, no second type to keep in sync. The registry is a fixed map of tokio `watch`
//! channels: single writer, many readers, per the house actor rule (never `Arc<Mutex>`).

use std::collections::HashMap;
use std::sync::Arc;

use futures::StreamExt as _;
use tokio::sync::watch;
use volo_grpc::{BoxStream, Request, Response, Status};

use crate::grpc::health::v1::health_check_response::ServingStatus;
use crate::grpc::health::v1::{Health, HealthCheckRequest, HealthCheckResponse};

/// The overall-server health name — the empty string, per the gRPC health-checking standard.
pub const OVERALL: &str = "";
/// The v1 compute-only service's full name (what its generated server registers as).
pub const V1_COMPUTE: &str = "net.pso.transaction_fingerprinting.fingerprint.v1.FingerprintService";
/// The v2 trust-surface (dedup + seal) service's full name.
pub const V2_FINGERPRINT: &str =
    "net.pso.transaction_fingerprinting.fingerprint.v2.FingerprintService";
/// The v2 blinded-evaluation service's health name.
pub const V2_EVALUATION: &str =
    "net.pso.transaction_fingerprinting.fingerprint.v2.EvaluationService";

/// The health registry: the writer handle the engine lifecycle flips AND the served
/// `grpc.health.v1.Health` implementation.
///
/// Cloneable and cheap (an `Arc` over a fixed map): the lifecycle keeps one clone to [`set`]
/// with, the server owns another. Every registered service starts `NOT_SERVING` — the truthful
/// answer for the instant between the socket opening and the lifecycle's first flip.
///
/// [`set`]: HealthReporter::set
#[derive(Clone)]
pub struct HealthReporter {
    /// The fixed name → channel registry. The map itself is immutable after construction
    /// (services are known at build time — there is no runtime registration), so sharing it
    /// read-only needs no lock; all mutation flows through the `watch` senders, each a
    /// single-writer/many-reader channel.
    services: Arc<HashMap<&'static str, watch::Sender<bool>>>,
}

impl HealthReporter {
    /// The full-node registry: overall (`""`) + the v1 and v2 fingerprint services — everything
    /// [`serve`](crate::serve) mounts.
    pub fn full() -> Self {
        Self::with_services([OVERALL, V1_COMPUTE, V2_FINGERPRINT, V2_EVALUATION])
    }

    /// The compute-only registry: overall (`""`) + v1 only — everything
    /// [`serve_compute`](crate::serve_compute) mounts. v2 stays unregistered, so probing it
    /// answers `SERVICE_UNKNOWN` instead of a false `NOT_SERVING`.
    pub fn compute_only() -> Self {
        Self::with_services([OVERALL, V1_COMPUTE])
    }

    /// Build a registry over exactly `names`, all initially `NOT_SERVING`.
    fn with_services(names: impl IntoIterator<Item = &'static str>) -> Self {
        let services = names
            .into_iter()
            .map(|name| (name, watch::Sender::new(false)))
            .collect::<HashMap<_, _>>();
        Self {
            services: Arc::new(services),
        }
    }

    /// Flip one service's health. `serving = true` ⇒ `SERVING`, `false` ⇒ `NOT_SERVING`.
    /// Watchers are only woken on an actual change, so redundant flips are free. An
    /// unregistered `service` is a programming error on the writer side (the registry is fixed
    /// at construction) — logged, never fatal: health must not be able to take the node down.
    pub fn set(&self, service: &str, serving: bool) {
        match self.services.get(service) {
            Some(tx) => {
                tx.send_if_modified(|current| std::mem::replace(current, serving) != serving);
            }
            None => tracing::warn!(service, "health flip for an unregistered service — ignored"),
        }
    }

    /// Flip EVERY registered service at once — the `Halted(PlaneClosed)` path flips all names
    /// `NOT_SERVING` in one call before the process exits, so a supervisor's Watch sees the
    /// whole surface go down together.
    pub fn set_all(&self, serving: bool) {
        for tx in self.services.values() {
            tx.send_if_modified(|current| std::mem::replace(current, serving) != serving);
        }
    }
}

/// The wire response for a boolean health value.
fn response(serving: bool) -> HealthCheckResponse {
    let status = if serving {
        ServingStatus::SERVING
    } else {
        ServingStatus::NOT_SERVING
    };
    HealthCheckResponse { status }
}

impl Health for HealthReporter {
    /// One-shot probe: the queried service's current value; `SERVICE_UNKNOWN` for a name the
    /// registry does not carry (the enum names exactly this case, and an OK answer keeps a
    /// probe's "unknown service" distinguishable from a dead transport).
    async fn check(
        &self,
        req: Request<HealthCheckRequest>,
    ) -> Result<Response<HealthCheckResponse>, Status> {
        let reply = match self.services.get(req.get_ref().service.as_str()) {
            Some(tx) => response(*tx.borrow()),
            None => HealthCheckResponse {
                status: ServingStatus::SERVICE_UNKNOWN,
            },
        };
        Ok(Response::new(reply))
    }

    /// Streaming probe, per the standard: the current value immediately, then one message per
    /// change. An unregistered name gets a single `SERVICE_UNKNOWN` and the stream stays open
    /// (the standard says not to terminate the call) — with a fixed registry no later
    /// registration can ever arrive, so it simply pends until the client hangs up.
    async fn watch(
        &self,
        req: Request<HealthCheckRequest>,
    ) -> Result<Response<BoxStream<'static, Result<HealthCheckResponse, Status>>>, Status> {
        match self.services.get(req.get_ref().service.as_str()) {
            Some(tx) => {
                let mut rx = tx.subscribe();
                // A fresh receiver has already "seen" the current value; mark it changed so the
                // stream's first item is the current status, as the standard requires.
                rx.mark_changed();
                let stream = futures::stream::unfold(rx, |mut rx| async move {
                    match rx.changed().await {
                        Ok(()) => {
                            let serving = *rx.borrow_and_update();
                            Some((Ok(response(serving)), rx))
                        }
                        // Every sender dropped — the registry itself is gone, i.e. the process
                        // is already past its final NOT_SERVING flip. End the stream.
                        Err(_) => None,
                    }
                });
                Ok(Response::new(Box::pin(stream)))
            }
            None => {
                let unknown = HealthCheckResponse {
                    status: ServingStatus::SERVICE_UNKNOWN,
                };
                let stream = futures::stream::once(async move { Ok(unknown) })
                    .chain(futures::stream::pending());
                Ok(Response::new(Box::pin(stream)))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pilota::FastStr;

    fn req(service: &str) -> Request<HealthCheckRequest> {
        Request::new(HealthCheckRequest {
            service: FastStr::from_string(service.to_string()),
        })
    }

    async fn check_status(h: &HealthReporter, service: &str) -> ServingStatus {
        h.check(req(service))
            .await
            .expect("check answers")
            .into_inner()
            .status
    }

    /// The service-name constants match what the generated servers actually register as —
    /// a drifted constant would silently probe a name no service answers for.
    #[test]
    fn service_names_match_the_generated_servers() {
        use volo_grpc::server::NamedService;

        use crate::grpc::health::v1::HealthServer;
        use crate::net::pso::transaction_fingerprinting::fingerprint::v1::FingerprintServiceServer as V1Server;
        use crate::net::pso::transaction_fingerprinting::fingerprint::v2::EvaluationServiceServer as V2EvalServer;
        use crate::net::pso::transaction_fingerprinting::fingerprint::v2::FingerprintServiceServer as V2Server;

        assert_eq!(
            V1_COMPUTE,
            <V1Server<crate::ComputeService<crate::oprf::InProcessOprf>>>::NAME
        );
        assert_eq!(
            V2_FINGERPRINT,
            <V2Server<crate::FingerprintService<crate::oprf::InProcessOprf, crate::NoDedup>>>::NAME
        );
        assert_eq!(
            V2_EVALUATION,
            <V2EvalServer<crate::FingerprintService<crate::oprf::InProcessOprf, crate::NoDedup>>>::NAME
        );
        assert_eq!(
            "grpc.health.v1.Health",
            <HealthServer<HealthReporter>>::NAME
        );
    }

    /// Check semantics: everything starts NOT_SERVING, an unregistered name answers
    /// SERVICE_UNKNOWN, and a flip is visible on the next probe — per name, not globally.
    #[tokio::test]
    async fn check_answers_current_value_and_service_unknown() {
        let h = HealthReporter::full();
        for name in [OVERALL, V1_COMPUTE, V2_FINGERPRINT, V2_EVALUATION] {
            assert_eq!(
                check_status(&h, name).await,
                ServingStatus::NOT_SERVING,
                "{name:?} initial"
            );
        }
        assert_eq!(
            check_status(&h, "no.such.Service").await,
            ServingStatus::SERVICE_UNKNOWN
        );

        h.set(V1_COMPUTE, true);
        assert_eq!(check_status(&h, V1_COMPUTE).await, ServingStatus::SERVING);
        assert_eq!(
            check_status(&h, OVERALL).await,
            ServingStatus::NOT_SERVING,
            "flips are per name"
        );

        h.set_all(false);
        assert_eq!(
            check_status(&h, V1_COMPUTE).await,
            ServingStatus::NOT_SERVING
        );

        // The compute-only registry never carries v2 — SERVICE_UNKNOWN, not a false NOT_SERVING.
        let compute = HealthReporter::compute_only();
        assert_eq!(
            check_status(&compute, V2_FINGERPRINT).await,
            ServingStatus::SERVICE_UNKNOWN
        );
    }

    /// Watch semantics, per the standard: the CURRENT value first, then one message per change
    /// (redundant flips produce nothing).
    #[tokio::test]
    async fn watch_streams_initial_value_then_changes() {
        let h = HealthReporter::full();
        let mut stream = h
            .watch(req(OVERALL))
            .await
            .expect("watch opens")
            .into_inner();

        let first = stream.next().await.expect("initial value").expect("ok");
        assert_eq!(
            first.status,
            ServingStatus::NOT_SERVING,
            "current value streams first"
        );

        h.set(OVERALL, true);
        let second = stream.next().await.expect("flip streams").expect("ok");
        assert_eq!(second.status, ServingStatus::SERVING);

        // A redundant flip does not wake the stream; the NEXT real change is what arrives.
        h.set(OVERALL, true);
        h.set(OVERALL, false);
        let third = stream
            .next()
            .await
            .expect("real change streams")
            .expect("ok");
        assert_eq!(third.status, ServingStatus::NOT_SERVING);
    }

    /// Watch on an unregistered name: a single SERVICE_UNKNOWN, then the stream stays open.
    #[tokio::test]
    async fn watch_unregistered_answers_service_unknown_and_stays_open() {
        let h = HealthReporter::compute_only();
        let mut stream = h
            .watch(req("no.such.Service"))
            .await
            .expect("watch opens")
            .into_inner();
        let only = stream.next().await.expect("one message").expect("ok");
        assert_eq!(only.status, ServingStatus::SERVICE_UNKNOWN);
        // The stream must PEND (not end): give it one poll's worth of chance to wrongly close.
        let next = tokio::time::timeout(std::time::Duration::from_millis(50), stream.next()).await;
        assert!(
            next.is_err(),
            "the standard keeps the unregistered Watch open"
        );
    }
}
