//! Client side of TLS 1.3 mutual authentication (`fp-authorization`).
//!
//! - [`CommitteeCertVerifier`] enforces **TLS 1.3 only** and checks that the server's
//!   Ed25519 TLS certificate SPKI (`fs_node_pk`) belongs to the active `FsCommitteeRegistry`
//!   set from L1, while verifying the TLS 1.3 `CertificateVerify` handshake signature.
//! - [`BdpAttestationBundle`] holds a portable AMD SEV-SNP report bound to an L1 finalized
//!   block challenge so the same report can authenticate against multiple FS committee nodes.
//! - [`TlsAuthClient`] establishes a mutually-authenticated TLS 1.3 session (`fs_nonce` +
//!   `tls_exporter` + `PoP`) and returns a [`TlsAuthSession`].

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::verify_tls13_signature;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use fp_core::attestation::{sign_session_pop, FS_NONCE_LEN, TLS_EXPORTER_LABEL, TLS_EXPORTER_LEN};
use fp_core::x509_ed25519::extract_ed25519_pubkey_from_cert;

const MAX_AUTH_FRAME_BYTES: usize = 256 * 1024;

/// Errors returned while connecting or calling an FS node over mutually-authenticated TLS 1.3.
#[derive(Debug, thiserror::Error)]
pub enum TlsAuthClientError {
    /// TCP connection failed.
    #[error("TCP connect failed: {0}")]
    Connect(String),
    /// TLS 1.3 handshake failed (including unknown/unauthorized `fs_node_pk`).
    #[error("TLS 1.3 handshake failed: {0}")]
    TlsHandshake(String),
    /// Could not extract TLS 1.3 exporter keying material.
    #[error("TLS 1.3 export_keying_material failed: {0}")]
    Exporter(String),
    /// Server's `ServerChallenge.fs_node_pk` did not match its TLS certificate key.
    #[error("server challenge fs_node_pk does not match TLS certificate key")]
    ServerKeyMismatch,
    /// Server rejected BDP session authorization.
    #[error("session authorization rejected ({code}): {reason}")]
    AuthRejected {
        /// Machine-readable server error code.
        code: String,
        /// Human-readable server reason.
        reason: String,
    },
    /// Wire framing or codec error.
    #[error("wire protocol error: {0}")]
    Wire(String),
}

/// Portable BDP enclave attestation evidence reusable across FS committee nodes while
/// `(block_height, block_hash)` remains fresh on L1.
#[derive(Debug, Clone)]
pub struct BdpAttestationBundle {
    /// Raw 1184-byte AMD SEV-SNP attestation report.
    pub snp_report: Vec<u8>,
    /// AMD Root Key DER certificate.
    pub ark_der: Vec<u8>,
    /// AMD SEV Signing Key DER certificate.
    pub ask_der: Vec<u8>,
    /// Versioned Chip Endorsement Key DER certificate.
    pub vcek_der: Vec<u8>,
    /// L1 chain ID bound in `REPORT_DATA`.
    pub chain_id: u64,
    /// L1 finalized block height bound in `REPORT_DATA`.
    pub block_height: u64,
    /// L1 canonical block hash bound in `REPORT_DATA`.
    pub block_hash: [u8; 32],
    /// Enclave Ed25519 private key seed (held inside TEE).
    pub enclave_sk_seed: [u8; 32],
    /// Enclave Ed25519 public key.
    pub enclave_pk: [u8; 32],
    /// BDP binary SHA-256 hash (`rm_digest`).
    pub rm_digest: [u8; 32],
    /// Attester Ethereum address (20 bytes).
    pub attester: [u8; 20],
}

/// Custom `rustls` TLS 1.3 server verifier backed by `FsCommitteeRegistry` active node keys.
#[derive(Debug)]
pub struct CommitteeCertVerifier {
    active_committee: Arc<RwLock<HashSet<[u8; 32]>>>,
    verified_peer_pk: Mutex<Option<[u8; 32]>>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl CommitteeCertVerifier {
    /// Create a verifier checking server Ed25519 certificates against `active_committee`.
    pub fn new(active_committee: Arc<RwLock<HashSet<[u8; 32]>>>) -> Arc<Self> {
        Arc::new(Self {
            active_committee,
            verified_peer_pk: Mutex::new(None),
            provider: Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        })
    }

    /// Returns the verified `fs_node_pk` from the completed TLS 1.3 handshake.
    pub fn verified_peer_pk(&self) -> Option<[u8; 32]> {
        *self
            .verified_peer_pk
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

impl ServerCertVerifier for CommitteeCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let fs_node_pk = extract_ed25519_pubkey_from_cert(end_entity.as_ref())
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        let allowed = self
            .active_committee
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&fs_node_pk);
        if !allowed {
            return Err(TlsError::InvalidCertificate(CertificateError::UnknownIssuer));
        }
        *self
            .verified_peer_pk
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(fs_node_pk);
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        // TLS 1.3 only.
        Err(TlsError::InappropriateHandshakeMessage {
            expect_types: vec![],
            got_type: rustls::HandshakeType::ServerKeyExchange,
        })
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ServerChallenge {
    fs_node_pk: [u8; 32],
    fs_nonce: [u8; FS_NONCE_LEN],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ClientSessionAuth {
    snp_report: Vec<u8>,
    ark_der: Vec<u8>,
    ask_der: Vec<u8>,
    vcek_der: Vec<u8>,
    chain_id: u64,
    block_height: u64,
    block_hash: [u8; 32],
    enclave_pk: [u8; 32],
    rm_digest: [u8; 32],
    attester: [u8; 20],
    pop_sig: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum AuthResponse {
    Accepted { enclave_pk: [u8; 32] },
    Rejected { code: String, reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum SessionRequest {
    Ping,
    SignedPayload {
        enclave_pk: [u8; 32],
        payload: Vec<u8>,
        signature: Vec<u8>,
    },
}

/// Response returned by an authenticated FS TLS 1.3 session.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum SessionResponse {
    /// Reply to [`TlsAuthSession::ping`].
    Pong {
        /// Enclave public key bound to this session.
        enclave_pk: [u8; 32],
        /// FS node public key.
        fs_node_pk: [u8; 32],
    },
    /// Reply to [`TlsAuthSession::send_signed_payload`].
    PayloadAccepted {
        /// Number of bytes processed.
        payload_len: usize,
    },
    /// Operation rejected by server.
    Error {
        /// Machine-readable error code.
        code: String,
        /// Human-readable reason.
        reason: String,
    },
}

/// An established, mutually-authenticated TLS 1.3 session between a BDP enclave and an FS node.
pub struct TlsAuthSession {
    stream: TlsStream<TcpStream>,
    fs_node_pk: [u8; 32],
    enclave_sk_seed: [u8; 32],
    enclave_pk: [u8; 32],
    tls_exporter: [u8; TLS_EXPORTER_LEN],
}

impl TlsAuthSession {
    /// Connect to `addr` over TLS 1.3, verifying the server's `fs_node_pk` against
    /// `active_committee`, then authenticating the BDP enclave with `bundle` + `PoP`.
    pub async fn connect(
        addr: SocketAddr,
        active_committee: Arc<RwLock<HashSet<[u8; 32]>>>,
        bundle: &BdpAttestationBundle,
    ) -> Result<Self, TlsAuthClientError> {
        Self::connect_with_exporter_override(addr, active_committee, bundle, None).await
    }

    /// Connect with an optional `tls_exporter` override (used in MITM security tests to prove
    /// that a mismatched exporter causes the FS server to reject the `PoP`).
    pub async fn connect_with_exporter_override(
        addr: SocketAddr,
        active_committee: Arc<RwLock<HashSet<[u8; 32]>>>,
        bundle: &BdpAttestationBundle,
        exporter_override: Option<[u8; TLS_EXPORTER_LEN]>,
    ) -> Result<Self, TlsAuthClientError> {
        let verifier = CommitteeCertVerifier::new(active_committee);
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let client_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| TlsAuthClientError::TlsHandshake(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(verifier.clone())
            .with_no_client_auth();

        let tcp = TcpStream::connect(addr)
            .await
            .map_err(|e| TlsAuthClientError::Connect(e.to_string()))?;
        let connector = TlsConnector::from(Arc::new(client_cfg));
        let server_name = ServerName::try_from("outbe-fs.local")
            .expect("static valid DNS name");
        let mut tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| TlsAuthClientError::TlsHandshake(e.to_string()))?;

        let peer_pk = verifier
            .verified_peer_pk()
            .ok_or(TlsAuthClientError::ServerKeyMismatch)?;

        let mut tls_exporter = [0u8; TLS_EXPORTER_LEN];
        tls.get_ref()
            .1
            .export_keying_material(&mut tls_exporter, TLS_EXPORTER_LABEL, None)
            .map_err(|e| TlsAuthClientError::Exporter(e.to_string()))?;

        let challenge: ServerChallenge = read_frame(&mut tls).await?;
        if challenge.fs_node_pk != peer_pk {
            return Err(TlsAuthClientError::ServerKeyMismatch);
        }

        let signing_exporter = exporter_override.unwrap_or(tls_exporter);
        let pop_sig = sign_session_pop(
            &bundle.enclave_sk_seed,
            &peer_pk,
            &challenge.fs_nonce,
            &signing_exporter,
            &bundle.snp_report,
        );

        let auth = ClientSessionAuth {
            snp_report: bundle.snp_report.clone(),
            ark_der: bundle.ark_der.clone(),
            ask_der: bundle.ask_der.clone(),
            vcek_der: bundle.vcek_der.clone(),
            chain_id: bundle.chain_id,
            block_height: bundle.block_height,
            block_hash: bundle.block_hash,
            enclave_pk: bundle.enclave_pk,
            rm_digest: bundle.rm_digest,
            attester: bundle.attester,
            pop_sig: pop_sig.to_vec(),
        };
        write_frame(&mut tls, &auth).await?;

        match read_frame::<_, AuthResponse>(&mut tls).await? {
            AuthResponse::Accepted { .. } => Ok(Self {
                stream: tls,
                fs_node_pk: peer_pk,
                enclave_sk_seed: bundle.enclave_sk_seed,
                enclave_pk: bundle.enclave_pk,
                tls_exporter,
            }),
            AuthResponse::Rejected { code, reason } => {
                Err(TlsAuthClientError::AuthRejected { code, reason })
            }
        }
    }

    /// The verified FS node public key (`fs_node_pk`) of the peer.
    pub fn fs_node_pk(&self) -> [u8; 32] {
        self.fs_node_pk
    }

    /// The 32-byte RFC 8446 TLS 1.3 exporter value bound to this session.
    pub fn tls_exporter(&self) -> [u8; TLS_EXPORTER_LEN] {
        self.tls_exporter
    }

    /// Send a liveness ping over the authenticated TLS 1.3 session.
    pub async fn ping(&mut self) -> Result<SessionResponse, TlsAuthClientError> {
        write_frame(&mut self.stream, &SessionRequest::Ping).await?;
        read_frame(&mut self.stream).await
    }

    /// Send an Ed25519-signed payload bound to this session's `enclave_pk`.
    pub async fn send_signed_payload(
        &mut self,
        payload: Vec<u8>,
    ) -> Result<SessionResponse, TlsAuthClientError> {
        let sig = fp_core::enclave::sign_as_enclave(&self.enclave_sk_seed, &payload);
        write_frame(
            &mut self.stream,
            &SessionRequest::SignedPayload {
                enclave_pk: self.enclave_pk,
                payload,
                signature: sig.to_vec(),
            },
        )
        .await?;
        read_frame(&mut self.stream).await
    }
}

async fn write_frame<W: AsyncWrite + Unpin, T: Serialize>(
    w: &mut W,
    val: &T,
) -> Result<(), TlsAuthClientError> {
    let bytes = serde_json::to_vec(val).map_err(|e| TlsAuthClientError::Wire(e.to_string()))?;
    if bytes.len() > MAX_AUTH_FRAME_BYTES {
        return Err(TlsAuthClientError::Wire("frame too large".into()));
    }
    w.write_all(&(bytes.len() as u32).to_be_bytes())
        .await
        .map_err(|e| TlsAuthClientError::Wire(e.to_string()))?;
    w.write_all(&bytes)
        .await
        .map_err(|e| TlsAuthClientError::Wire(e.to_string()))?;
    w.flush()
        .await
        .map_err(|e| TlsAuthClientError::Wire(e.to_string()))
}

async fn read_frame<R: AsyncRead + Unpin, T: for<'de> Deserialize<'de>>(
    r: &mut R,
) -> Result<T, TlsAuthClientError> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf)
        .await
        .map_err(|e| TlsAuthClientError::Wire(e.to_string()))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_AUTH_FRAME_BYTES {
        return Err(TlsAuthClientError::Wire(format!("invalid frame length {len}")));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)
        .await
        .map_err(|e| TlsAuthClientError::Wire(e.to_string()))?;
    serde_json::from_slice(&buf).map_err(|e| TlsAuthClientError::Wire(e.to_string()))
}
