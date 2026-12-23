//! TLS 1.3 transport with mutual FS-node ↔ BDP-enclave authentication (`fp-authorization`).
//!
//! # Protocol Flow
//! 1. **Server authentication (TLS 1.3 handshake)**:
//!    The FS node presents a self-signed Ed25519 X.509 certificate whose SPKI equals its
//!    `fs_node_pk` registered in `FsCommitteeRegistry` on Outbe. The TLS 1.3 `CertificateVerify`
//!    proves possession of `fs_node_sk`.
//! 2. **Challenge + TLS 1.3 exporter**:
//!    After the TLS 1.3 handshake completes, both sides derive a 32-byte `tls_exporter` via
//!    `export_keying_material(TLS_EXPORTER_LABEL, None)` (RFC 8446 / RFC 5705). The FS node
//!    issues a single-use random 32-byte `fs_nonce` and sends [`ServerChallenge`].
//! 3. **Client attestation + session PoP**:
//!    The BDP client sends [`ClientSessionAuth`] carrying its portable AMD SEV-SNP report,
//!    ARK/ASK/VCEK certificate chain, `(chain_id, block_height, block_hash, enclave_pk, rm_digest, attester)`,
//!    and `PoP = Ed25519_Sign(enclave_sk, "outbe-bdp-session-v1" || fs_node_pk || fs_nonce || tls_exporter || SHA-256(snp_report))`.
//! 4. **Server verification & nonce burn**:
//!    The FS node atomically burns `fs_nonce` (single-use), verifies the AMD SEV-SNP chain,
//!    TCB, policy flags, `REPORT_DATA`, Outbe block freshness & canonicality, `BdpEnclaveRegistry`
//!    `(measurement, binary_hash)` admission, and `PoP` bound to this TLS 1.3 session's
//!    `tls_exporter` and `fs_node_pk`.
//! 5. **Session-bound operations**:
//!    Subsequent operations on the TLS stream are bound to `AuthenticatedSession.enclave_pk`
//!    and re-check revocation + anti-rollback status before execution.

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rand_core::Rng as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::util::BoxCloneSyncService;
use tower::ServiceExt as _;
use tracing::{debug, warn};
use volo_grpc::body::BoxBody;
use volo_grpc::server::{MetaService, Router, ServiceBuilder};
use volo_grpc::tracing::DefaultProvider;
use volo_grpc::Status;

use fp_core::attestation::{
    compute_report_data, verify_session_pop, FS_NONCE_LEN, TLS_EXPORTER_LABEL, TLS_EXPORTER_LEN,
};
use fp_core::snp::{verify_snp_report, AmdCertChain, SnpPolicyRequirements, SNP_MEASUREMENT_LEN};
use fp_core::x509_ed25519::generate_ed25519_tls_identity;

use crate::dedup::DedupBackend;
use crate::enclave::RegistryUnavailable;
use crate::grpc::health::v1::HealthServer;
use crate::health::HealthReporter;
use crate::net::pso::transaction_fingerprinting::fingerprint::v2::EvaluationServiceServer as EvaluationServer;
use crate::net::pso::transaction_fingerprinting::fingerprint::v2::FingerprintServiceServer as FingerprintServer;
use crate::oprf_backend::OprfBackend;
use crate::FingerprintService;

/// Maximum wire frame size (256 KiB).
pub const MAX_AUTH_FRAME_BYTES: usize = 256 * 1024;

/// First 4 bytes of the standard 24-byte HTTP/2 client connection preface
/// (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`).
pub const HTTP2_PREFACE_PREFIX: [u8; 4] = *b"PRI ";

/// HTTP/2 header injected onto every gRPC request carrying the hex-encoded 32-byte
/// `enclave_pk` authenticated during the TLS 1.3 SNP/PoP prelude.
pub const AUTHENTICATED_ENCLAVE_PK_HEADER: &str = "x-outbe-enclave-pk";

/// Type-erased HTTP/2 gRPC router service served after `AuthResponse::Accepted` when the
/// client transitions the `TlsStream` to HTTP/2.
pub type GrpcHttpService =
    BoxCloneSyncService<hyper::Request<BoxBody>, hyper::Response<BoxBody>, Status>;

/// Build a Volo HTTP/2 gRPC [`GrpcHttpService`] mounting `EvaluationService`,
/// `FingerprintService`, and `grpc.health.v1.Health` for use with [`FsSessionAuthorizer`].
pub fn build_grpc_service<B: OprfBackend, D: DedupBackend>(
    fingerprint: FingerprintService<B, D>,
    health: HealthReporter,
) -> GrpcHttpService {
    let router = Router::new()
        .add_service(ServiceBuilder::new(EvaluationServer::new(fingerprint.clone())).build())
        .add_service(ServiceBuilder::new(FingerprintServer::new(fingerprint)).build())
        .add_service(ServiceBuilder::new(HealthServer::new(health)).build());
    BoxCloneSyncService::new(MetaService::new(router, DefaultProvider))
}

/// An `AsyncRead + AsyncWrite + Unpin` wrapper that replays an initial prefix buffer
/// (such as `b"PRI "`) before delegating reads to the inner stream `S`.
pub struct PrefixedIo<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixedIo<S> {
    /// Wrap `inner` so that `prefix` is yielded first before any bytes from `inner`.
    pub fn new(prefix: impl Into<Vec<u8>>, inner: S) -> Self {
        Self {
            prefix: prefix.into(),
            pos: 0,
            inner,
        }
    }

    /// Consume the wrapper and return the inner stream.
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let remaining = &self.prefix[self.pos..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            self.pos += to_copy;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Errors returned while verifying an Outbe block challenge `(chain_id, block_height, block_hash)`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BlockChallengeError {
    /// Chain ID does not match this FS deployment's Outbe network.
    #[error("chain_id mismatch: expected {expected}, got {actual}")]
    ChainIdMismatch {
        /// Expected Outbe chain ID.
        expected: u64,
        /// Chain ID supplied by client.
        actual: u64,
    },
    /// Block is older than the allowed freshness window or ahead of finalized head.
    #[error("Outbe block challenge is stale or not finalized: {0}")]
    StaleOrNotFinalized(String),
    /// Block hash does not match the canonical Outbe block at `block_height`.
    #[error("non-canonical Outbe block hash at height {height}")]
    NonCanonicalBlockHash {
        /// Claimed block height.
        height: u64,
    },
    /// Outbe RPC could not be reached to verify the block.
    #[error("Outbe block verification unavailable: {0}")]
    Unavailable(String),
}

/// Errors returned during TLS 1.3 session authorization.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SessionAuthError {
    /// Serving is blocked because Outbe anti-rollback detected rollback or shadow-fork.
    #[error("serving blocked by anti-rollback check")]
    ServingBlocked,
    /// `fs_nonce` is unknown, expired, or was already consumed (replay).
    #[error("invalid or replayed fs_nonce")]
    InvalidOrReplayedNonce,
    /// `pop_sig` is not 64 bytes.
    #[error("invalid PoP signature length: {0}")]
    InvalidPopLength(usize),
    /// AMD SEV-SNP report, certificate chain, policy, or TCB verification failed.
    #[error("SNP attestation verification failed: {0}")]
    SnpFailed(String),
    /// SNP `REPORT_DATA` did not match the canonical SHA-512 commitment.
    #[error("SNP REPORT_DATA mismatch")]
    ReportDataMismatch,
    /// Outbe block challenge verification failed.
    #[error("Outbe block challenge failed: {0}")]
    BlockChallenge(#[from] BlockChallengeError),
    /// `(measurement, binary_hash)` is not allowed or has been revoked in `BdpEnclaveRegistry`.
    #[error("enclave (measurement, binary_hash) is not allowed or revoked")]
    BinaryNotAllowed,
    /// `BdpEnclaveRegistry` on Outbe is currently unreachable.
    #[error("enclave registry unavailable: {0}")]
    RegistryUnavailable(String),
    /// `PoP` Ed25519 signature did not verify for this `(fs_node_pk, fs_nonce, tls_exporter, snp_report)`.
    #[error("invalid session PoP signature")]
    InvalidPopSignature,
}

/// Async Outbe admission seam used by [`FsSessionAuthorizer`] to check `BdpEnclaveRegistry`
/// `(measurement, binary_hash)` and Outbe block challenge freshness/canonicality.
pub trait BinaryAdmissionPolicy: Send + Sync + 'static {
    /// Returns `Ok(true)` iff `(Platform::Snp, measurement, binary_hash)` is currently allowed
    /// and not revoked on Outbe.
    fn is_binary_allowed<'a>(
        &'a self,
        measurement: &'a [u8; SNP_MEASUREMENT_LEN],
        binary_hash: &'a [u8; 32],
    ) -> Pin<Box<dyn Future<Output = Result<bool, RegistryUnavailable>> + Send + 'a>>;

    /// Verifies that `(chain_id, block_height, block_hash)` is canonical and fresh on Outbe.
    fn verify_outbe_block<'a>(
        &'a self,
        chain_id: u64,
        block_height: u64,
        block_hash: &'a [u8; 32],
    ) -> Pin<Box<dyn Future<Output = Result<(), BlockChallengeError>> + Send + 'a>>;
}

/// Single-use random `fs_nonce` store with TTL expiry (replay protection).
#[derive(Debug)]
pub struct NonceStore {
    ttl: Duration,
    pending: Mutex<HashMap<[u8; FS_NONCE_LEN], Instant>>,
}

impl NonceStore {
    /// Create a new nonce store where issued nonces expire after `ttl`.
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            pending: Mutex::new(HashMap::new()),
        }
    }

    /// Issue a fresh 32-byte cryptographically random `fs_nonce`.
    pub fn issue(&self) -> [u8; FS_NONCE_LEN] {
        let mut nonce = [0u8; FS_NONCE_LEN];
        fp_core::csprng().fill_bytes(&mut nonce);
        let now = Instant::now();
        let mut map = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        map.retain(|_, issued_at| now.saturating_duration_since(*issued_at) <= self.ttl);
        map.insert(nonce, now);
        nonce
    }

    /// Atomically consume (burn) `nonce`. Succeeds at most once and only while unexpired.
    pub fn consume(&self, nonce: &[u8; FS_NONCE_LEN]) -> Result<(), SessionAuthError> {
        let now = Instant::now();
        let mut map = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(issued_at) = map.remove(nonce) else {
            return Err(SessionAuthError::InvalidOrReplayedNonce);
        };
        if now.saturating_duration_since(issued_at) > self.ttl {
            return Err(SessionAuthError::InvalidOrReplayedNonce);
        }
        Ok(())
    }
}

/// Wire message sent by the FS node immediately after TLS 1.3 handshake completes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerChallenge {
    /// The FS node's Ed25519 public key (must match the TLS server certificate SPKI).
    pub fs_node_pk: [u8; 32],
    /// Single-use 32-byte random challenge nonce.
    pub fs_nonce: [u8; FS_NONCE_LEN],
}

/// Wire message sent by the BDP client to authenticate its TLS 1.3 session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientSessionAuth {
    /// Raw 1184-byte AMD SEV-SNP attestation report.
    pub snp_report: Vec<u8>,
    /// AMD Root Key DER certificate.
    pub ark_der: Vec<u8>,
    /// AMD SEV Signing Key DER certificate.
    pub ask_der: Vec<u8>,
    /// Versioned Chip Endorsement Key DER certificate.
    pub vcek_der: Vec<u8>,
    /// Outbe chain ID bound in `REPORT_DATA`.
    pub chain_id: u64,
    /// Outbe finalized block height bound in `REPORT_DATA`.
    pub block_height: u64,
    /// Outbe canonical block hash bound in `REPORT_DATA`.
    pub block_hash: [u8; 32],
    /// Enclave Ed25519 public key bound in `REPORT_DATA`.
    pub enclave_pk: [u8; 32],
    /// BDP binary SHA-256 hash (`rm_digest`) bound in `REPORT_DATA`.
    pub rm_digest: [u8; 32],
    /// Attester Ethereum address (20 bytes).
    pub attester: [u8; 20],
    /// 64-byte Ed25519 session `PoP` signature.
    pub pop_sig: Vec<u8>,
}

/// Wire response sent by the FS node after verifying [`ClientSessionAuth`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum AuthResponse {
    /// Session is authorized and bound to `enclave_pk`.
    Accepted {
        /// Authorized enclave public key bound to this TLS 1.3 connection.
        enclave_pk: [u8; 32],
    },
    /// Session authorization was rejected.
    Rejected {
        /// Machine-readable error code.
        code: String,
        /// Human-readable rejection reason.
        reason: String,
    },
}

/// Authenticated session state bound to one live TLS 1.3 connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedSession {
    /// Authorized BDP enclave Ed25519 public key.
    pub enclave_pk: [u8; 32],
    /// Authorized attester address.
    pub attester: [u8; 20],
    /// Verified 48-byte VM launch measurement.
    pub measurement: [u8; SNP_MEASUREMENT_LEN],
    /// Verified 32-byte BDP binary SHA-256 digest.
    pub rm_digest: [u8; 32],
    /// TLS 1.3 exporter value binding this session.
    pub tls_exporter: [u8; TLS_EXPORTER_LEN],
}

/// Operation request sent over an already-authenticated TLS 1.3 session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SessionRequest {
    /// Liveness + session binding check (returns the session's `enclave_pk`).
    Ping,
    /// Execute a signed enclave operation verified against the bound `enclave_pk`.
    SignedPayload {
        /// Enclave public key claiming this operation (must equal session's `enclave_pk`).
        enclave_pk: [u8; 32],
        /// Opaque operation payload bytes.
        payload: Vec<u8>,
        /// 64-byte Ed25519 signature by `enclave_sk` over `payload`.
        signature: Vec<u8>,
    },
}

/// Operation response returned over an authenticated TLS 1.3 session.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum SessionResponse {
    /// Reply to [`SessionRequest::Ping`].
    Pong {
        /// Bound enclave public key.
        enclave_pk: [u8; 32],
        /// FS node public key.
        fs_node_pk: [u8; 32],
    },
    /// Reply to [`SessionRequest::SignedPayload`].
    PayloadAccepted {
        /// Number of bytes processed.
        payload_len: usize,
    },
    /// Request refused (revocation, session key mismatch, bad signature, or anti-rollback).
    Error {
        /// Machine-readable error code.
        code: String,
        /// Human-readable reason.
        reason: String,
    },
}

/// Server-side TLS 1.3 + BDP session authorizer.
pub struct FsSessionAuthorizer {
    fs_node_pk: [u8; 32],
    expected_chain_id: u64,
    trusted_ark_der: Option<Vec<u8>>,
    snp_policy: SnpPolicyRequirements,
    admission: Arc<dyn BinaryAdmissionPolicy>,
    nonces: NonceStore,
    serving_blocked: Arc<AtomicBool>,
    tls_acceptor: TlsAcceptor,
    grpc_service: Option<GrpcHttpService>,
}

impl FsSessionAuthorizer {
    /// Build a TLS 1.3-only server authorizer for the FS node identified by `fs_node_sk_seed`.
    pub fn new(
        fs_node_sk_seed: &[u8; 32],
        expected_chain_id: u64,
        trusted_ark_der: Option<Vec<u8>>,
        snp_policy: SnpPolicyRequirements,
        admission: Arc<dyn BinaryAdmissionPolicy>,
        nonce_ttl: Duration,
        serving_blocked: Arc<AtomicBool>,
    ) -> Result<Arc<Self>, String> {
        Self::build(
            fs_node_sk_seed,
            expected_chain_id,
            trusted_ark_der,
            snp_policy,
            admission,
            nonce_ttl,
            serving_blocked,
            None,
        )
    }

    /// Build a TLS 1.3-only server authorizer with an attached HTTP/2 gRPC service router.
    ///
    /// After [`AuthResponse::Accepted`], if the client begins an HTTP/2 connection preface
    /// (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`), the same `TlsStream` transitions directly into
    /// HTTP/2 gRPC serving against `grpc_service` with per-request revocation and
    /// anti-rollback checks.
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_grpc(
        fs_node_sk_seed: &[u8; 32],
        expected_chain_id: u64,
        trusted_ark_der: Option<Vec<u8>>,
        snp_policy: SnpPolicyRequirements,
        admission: Arc<dyn BinaryAdmissionPolicy>,
        nonce_ttl: Duration,
        serving_blocked: Arc<AtomicBool>,
        grpc_service: GrpcHttpService,
    ) -> Result<Arc<Self>, String> {
        Self::build(
            fs_node_sk_seed,
            expected_chain_id,
            trusted_ark_der,
            snp_policy,
            admission,
            nonce_ttl,
            serving_blocked,
            Some(grpc_service),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build(
        fs_node_sk_seed: &[u8; 32],
        expected_chain_id: u64,
        trusted_ark_der: Option<Vec<u8>>,
        snp_policy: SnpPolicyRequirements,
        admission: Arc<dyn BinaryAdmissionPolicy>,
        nonce_ttl: Duration,
        serving_blocked: Arc<AtomicBool>,
        grpc_service: Option<GrpcHttpService>,
    ) -> Result<Arc<Self>, String> {
        let (cert_der, pkcs8_der, fs_node_pk) = generate_ed25519_tls_identity(fs_node_sk_seed);
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| format!("configure TLS 1.3 server: {e}"))?
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert_der)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_der)),
            )
            .map_err(|e| format!("install FS node Ed25519 TLS cert: {e}"))?;

        Ok(Arc::new(Self {
            fs_node_pk,
            expected_chain_id,
            trusted_ark_der,
            snp_policy,
            admission,
            nonces: NonceStore::new(nonce_ttl),
            serving_blocked,
            tls_acceptor: TlsAcceptor::from(Arc::new(server_cfg)),
            grpc_service,
        }))
    }

    /// This FS node's Ed25519 public key (`fs_node_pk`).
    pub fn fs_node_pk(&self) -> [u8; 32] {
        self.fs_node_pk
    }

    /// Issue a fresh single-use 32-byte `fs_nonce`.
    pub fn issue_nonce(&self) -> [u8; FS_NONCE_LEN] {
        self.nonces.issue()
    }

    /// Verify a [`ClientSessionAuth`] against `fs_nonce` (burned atomically) and `tls_exporter`.
    pub async fn authorize_session(
        &self,
        fs_nonce: &[u8; FS_NONCE_LEN],
        tls_exporter: &[u8; TLS_EXPORTER_LEN],
        auth: &ClientSessionAuth,
    ) -> Result<AuthenticatedSession, SessionAuthError> {
        if self.serving_blocked.load(Ordering::Acquire) {
            return Err(SessionAuthError::ServingBlocked);
        }

        // 1. Single-use nonce burn (always consumed first so replays cannot probe oracle).
        self.nonces.consume(fs_nonce)?;

        if auth.chain_id != self.expected_chain_id {
            return Err(SessionAuthError::BlockChallenge(
                BlockChallengeError::ChainIdMismatch {
                    expected: self.expected_chain_id,
                    actual: auth.chain_id,
                },
            ));
        }

        let pop_sig: [u8; 64] = auth
            .pop_sig
            .as_slice()
            .try_into()
            .map_err(|_| SessionAuthError::InvalidPopLength(auth.pop_sig.len()))?;

        // 2. Verify AMD SEV-SNP cert chain (ARK -> ASK -> VCEK), TCB, policy, report sig.
        let chain = AmdCertChain {
            ark_der: auth.ark_der.clone(),
            ask_der: auth.ask_der.clone(),
            vcek_der: auth.vcek_der.clone(),
        };
        let report = verify_snp_report(
            &auth.snp_report,
            &chain,
            self.trusted_ark_der.as_deref(),
            &self.snp_policy,
        )
        .map_err(|e| SessionAuthError::SnpFailed(e.to_string()))?;

        // 3. Verify REPORT_DATA canonical SHA-512 commitment.
        let expected_report_data = compute_report_data(
            auth.chain_id,
            auth.block_height,
            &auth.block_hash,
            &auth.enclave_pk,
            &auth.rm_digest,
        );
        if report.report_data != expected_report_data {
            return Err(SessionAuthError::ReportDataMismatch);
        }

        // 4. Verify Outbe block canonicality and freshness.
        self.admission
            .verify_outbe_block(auth.chain_id, auth.block_height, &auth.block_hash)
            .await?;

        // 5. Verify (measurement, rm_digest) is allowed and not revoked in BdpEnclaveRegistry.
        let allowed = self
            .admission
            .is_binary_allowed(&report.measurement, &auth.rm_digest)
            .await
            .map_err(|e| SessionAuthError::RegistryUnavailable(e.0))?;
        if !allowed {
            return Err(SessionAuthError::BinaryNotAllowed);
        }

        // 6. Verify session PoP bound to (fs_node_pk, fs_nonce, tls_exporter, hash(snp_report)).
        verify_session_pop(
            &auth.enclave_pk,
            &self.fs_node_pk,
            fs_nonce,
            tls_exporter,
            &auth.snp_report,
            &pop_sig,
        )
        .map_err(|_| SessionAuthError::InvalidPopSignature)?;

        Ok(AuthenticatedSession {
            enclave_pk: auth.enclave_pk,
            attester: auth.attester,
            measurement: report.measurement,
            rm_digest: auth.rm_digest,
            tls_exporter: *tls_exporter,
        })
    }

    /// Re-check revocation and anti-rollback status for an already-authenticated session.
    pub async fn check_session_still_allowed(
        &self,
        session: &AuthenticatedSession,
    ) -> Result<(), SessionAuthError> {
        if self.serving_blocked.load(Ordering::Acquire) {
            return Err(SessionAuthError::ServingBlocked);
        }
        let allowed = self
            .admission
            .is_binary_allowed(&session.measurement, &session.rm_digest)
            .await
            .map_err(|e| SessionAuthError::RegistryUnavailable(e.0))?;
        if !allowed {
            return Err(SessionAuthError::BinaryNotAllowed);
        }
        Ok(())
    }

    /// Serve TLS 1.3 mutually-authenticated sessions on `listener` until it closes.
    pub async fn serve_listener(self: Arc<Self>, listener: TcpListener) {
        loop {
            let Ok((tcp, peer)) = listener.accept().await else {
                break;
            };
            let authz = self.clone();
            tokio::spawn(async move {
                if let Err(e) = authz.handle_connection(tcp, peer).await {
                    debug!(peer = %peer, error = %e, "TLS 1.3 session ended");
                }
            });
        }
    }

    /// Bind `addr` and serve TLS 1.3 mutually-authenticated sessions.
    pub async fn serve(self: Arc<Self>, addr: SocketAddr) -> std::io::Result<()> {
        let listener = TcpListener::bind(addr).await?;
        self.serve_listener(listener).await;
        Ok(())
    }

    async fn handle_connection(
        self: Arc<Self>,
        tcp: tokio::net::TcpStream,
        peer: SocketAddr,
    ) -> Result<(), String> {
        let mut tls = self
            .tls_acceptor
            .accept(tcp)
            .await
            .map_err(|e| format!("TLS 1.3 handshake failed: {e}"))?;

        let mut tls_exporter = [0u8; TLS_EXPORTER_LEN];
        tls.get_ref()
            .1
            .export_keying_material(&mut tls_exporter, TLS_EXPORTER_LABEL, None)
            .map_err(|e| format!("export_keying_material failed: {e}"))?;

        let fs_nonce = self.issue_nonce();
        let challenge = ServerChallenge {
            fs_node_pk: self.fs_node_pk,
            fs_nonce,
        };
        write_frame(&mut tls, &challenge).await?;

        let client_auth: ClientSessionAuth = read_frame(&mut tls).await?;
        let session = match self
            .authorize_session(&fs_nonce, &tls_exporter, &client_auth)
            .await
        {
            Ok(session) => {
                write_frame(
                    &mut tls,
                    &AuthResponse::Accepted {
                        enclave_pk: session.enclave_pk,
                    },
                )
                .await?;
                session
            }
            Err(err) => {
                warn!(peer = %peer, error = %err, "rejected BDP TLS 1.3 session");
                let code = error_code(&err).to_string();
                let _ = write_frame(
                    &mut tls,
                    &AuthResponse::Rejected {
                        code,
                        reason: err.to_string(),
                    },
                )
                .await;
                return Err(err.to_string());
            }
        };

        // Peek the first 4 bytes after `Accepted`:
        // - `b"PRI "` begins the standard HTTP/2 client connection preface, so transition
        //   this same TLS 1.3 stream directly into HTTP/2 gRPC serving.
        // - Otherwise treat the 4 bytes as the `u32be` length of the first legacy JSON frame.
        let mut first_four = [0u8; 4];
        if tls.read_exact(&mut first_four).await.is_err() {
            return Ok(());
        }

        if first_four == HTTP2_PREFACE_PREFIX {
            let Some(grpc_service) = self.grpc_service.clone() else {
                return Err("HTTP/2 gRPC service not configured on TLS authorizer".into());
            };
            let prefixed = PrefixedIo::new(first_four, tls);
            return self
                .serve_http2_grpc(prefixed, peer, session, grpc_service)
                .await;
        }

        // Legacy u32be-framed JSON session-bound operation loop (`Ping` / `SignedPayload`).
        let mut pending_len = Some(first_four);
        loop {
            let req: SessionRequest = match pending_len.take() {
                Some(len_buf) => match read_frame_with_len(&mut tls, len_buf).await {
                    Ok(r) => r,
                    Err(_) => break,
                },
                None => match read_frame(&mut tls).await {
                    Ok(r) => r,
                    Err(_) => break,
                },
            };

            if let Err(err) = self.check_session_still_allowed(&session).await {
                let resp = SessionResponse::Error {
                    code: error_code(&err).to_string(),
                    reason: err.to_string(),
                };
                write_frame(&mut tls, &resp).await?;
                continue;
            }

            let resp = match req {
                SessionRequest::Ping => SessionResponse::Pong {
                    enclave_pk: session.enclave_pk,
                    fs_node_pk: self.fs_node_pk,
                },
                SessionRequest::SignedPayload {
                    enclave_pk,
                    payload,
                    signature,
                } => {
                    if enclave_pk != session.enclave_pk {
                        SessionResponse::Error {
                            code: "SESSION_ENCLAVE_MISMATCH".into(),
                            reason: "request enclave_pk does not match authenticated TLS session"
                                .into(),
                        }
                    } else if signature.len() != 64 {
                        SessionResponse::Error {
                            code: "INVALID_SIGNATURE".into(),
                            reason: "signature must be 64 bytes".into(),
                        }
                    } else {
                        let sig_arr: [u8; 64] = signature.try_into().expect("64 bytes");
                        match fp_core::verify_enclave_sig(&enclave_pk, &payload, &sig_arr) {
                            Ok(()) => SessionResponse::PayloadAccepted {
                                payload_len: payload.len(),
                            },
                            Err(e) => SessionResponse::Error {
                                code: "INVALID_SIGNATURE".into(),
                                reason: e.to_string(),
                            },
                        }
                    }
                }
            };
            write_frame(&mut tls, &resp).await?;
        }
        Ok(())
    }

    async fn serve_http2_grpc(
        self: Arc<Self>,
        io: PrefixedIo<tokio_rustls::server::TlsStream<tokio::net::TcpStream>>,
        peer: SocketAddr,
        session: AuthenticatedSession,
        grpc_service: GrpcHttpService,
    ) -> Result<(), String> {
        let peer_header = peer.to_string().parse::<http::HeaderValue>().ok();
        let enclave_pk_header = http::HeaderValue::from_str(&hex::encode(session.enclave_pk))
            .expect("hex-encoded enclave_pk is valid ASCII header value");

        let svc =
            hyper::service::service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
                let authz = self.clone();
                let session = session.clone();
                let mut grpc_service = grpc_service.clone();
                let peer_header = peer_header.clone();
                let enclave_pk_header = enclave_pk_header.clone();
                async move {
                    // Enforce live revocation & anti-rollback before every gRPC RPC.
                    if let Err(err) = authz.check_session_still_allowed(&session).await {
                        let status = match err {
                            SessionAuthError::RegistryUnavailable(msg) => {
                                Status::unavailable(format!("enclave registry unavailable: {msg}"))
                            }
                            SessionAuthError::ServingBlocked => {
                                Status::unavailable("serving blocked by anti-rollback check")
                            }
                            other => Status::permission_denied(other.to_string()),
                        };
                        return Ok::<hyper::Response<BoxBody>, std::convert::Infallible>(
                            status.to_http(),
                        );
                    }

                    // Propagate authenticated session identity (overwriting any untrusted header).
                    req.headers_mut().insert(
                        http::header::HeaderName::from_static(AUTHENTICATED_ENCLAVE_PK_HEADER),
                        enclave_pk_header,
                    );
                    if let Some(peer_val) = peer_header {
                        req.headers_mut()
                            .entry(volo_grpc::metadata::HEADER_TRANS_REMOTE_ADDR)
                            .or_insert(peer_val);
                    }
                    req.extensions_mut().insert(session);

                    let boxed_req = req.map(volo_grpc::body::boxed);
                    let resp = match grpc_service.ready().await {
                        Ok(ready_svc) => match tower::Service::call(ready_svc, boxed_req).await {
                            Ok(resp) => resp,
                            Err(status) => status.to_http(),
                        },
                        Err(status) => status.to_http(),
                    };
                    Ok(resp)
                }
            });

        let mut h2 = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
        h2.timer(TokioTimer::new())
            .initial_stream_window_size(1024 * 1024)
            .initial_connection_window_size(1024 * 1024)
            .max_header_list_size(16 << 20);

        h2.serve_connection(TokioIo::new(io), svc)
            .await
            .map_err(|e| format!("HTTP/2 gRPC connection error: {e}"))
    }
}

fn error_code(err: &SessionAuthError) -> &'static str {
    match err {
        SessionAuthError::ServingBlocked => "SERVING_BLOCKED",
        SessionAuthError::InvalidOrReplayedNonce => "INVALID_OR_REPLAYED_NONCE",
        SessionAuthError::InvalidPopLength(_) => "INVALID_POP_LENGTH",
        SessionAuthError::SnpFailed(_) => "SNP_VERIFICATION_FAILED",
        SessionAuthError::ReportDataMismatch => "REPORT_DATA_MISMATCH",
        SessionAuthError::BlockChallenge(_) => "INVALID_BLOCK_CHALLENGE",
        SessionAuthError::BinaryNotAllowed => "BINARY_NOT_ALLOWED",
        SessionAuthError::RegistryUnavailable(_) => "REGISTRY_UNAVAILABLE",
        SessionAuthError::InvalidPopSignature => "INVALID_POP_SIGNATURE",
    }
}

/// Write one length-prefixed JSON frame (`u32be(len) || payload`).
pub async fn write_frame<W: AsyncWrite + Unpin, T: Serialize>(
    w: &mut W,
    val: &T,
) -> Result<(), String> {
    let bytes = serde_json::to_vec(val).map_err(|e| format!("encode frame: {e}"))?;
    if bytes.len() > MAX_AUTH_FRAME_BYTES {
        return Err(format!("frame too large: {} bytes", bytes.len()));
    }
    w.write_all(&(bytes.len() as u32).to_be_bytes())
        .await
        .map_err(|e| format!("write frame len: {e}"))?;
    w.write_all(&bytes)
        .await
        .map_err(|e| format!("write frame body: {e}"))?;
    w.flush().await.map_err(|e| format!("flush frame: {e}"))
}

/// Read one length-prefixed JSON frame (`u32be(len) || payload`).
pub async fn read_frame<R: AsyncRead + Unpin, T: for<'de> Deserialize<'de>>(
    r: &mut R,
) -> Result<T, String> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf)
        .await
        .map_err(|e| format!("read frame len: {e}"))?;
    read_frame_with_len(r, len_buf).await
}

async fn read_frame_with_len<R: AsyncRead + Unpin, T: for<'de> Deserialize<'de>>(
    r: &mut R,
    len_buf: [u8; 4],
) -> Result<T, String> {
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_AUTH_FRAME_BYTES {
        return Err(format!("invalid frame length: {len}"));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)
        .await
        .map_err(|e| format!("read frame body: {e}"))?;
    serde_json::from_slice(&buf).map_err(|e| format!("decode frame: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn prefixed_io_replays_prefix_then_delegates_reads_and_writes() {
        let (mut client, server) = tokio::io::duplex(64);
        client
            .write_all(b"* HTTP/2.0\r\n\r\nSM\r\n\r\n")
            .await
            .unwrap();

        let mut prefixed = PrefixedIo::new(*b"PRI ", server);
        // Read smaller than prefix first (2 bytes).
        let mut head = [0u8; 2];
        prefixed.read_exact(&mut head).await.unwrap();
        assert_eq!(&head, b"PR");

        // Read remaining prefix + inner payload.
        let mut rest = [0u8; 22];
        prefixed.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"I * HTTP/2.0\r\n\r\nSM\r\n\r\n");

        // Writes pass straight through to the inner stream.
        prefixed.write_all(b"pong").await.unwrap();
        prefixed.flush().await.unwrap();
        let mut out = [0u8; 4];
        client.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"pong");
    }
}
