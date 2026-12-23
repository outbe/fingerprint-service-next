//! The **enclave registry** seam — which enclave keys may claim and seal here, and for whom.
//!
//! Both writes on the v2 surface are signed by a BDP enclave (see [`fp_core::enclave`] for the
//! key and the bytes). A verified signature proves only that the holder of `enclave_pk` made
//! it; this seam answers the question that makes the key worth trusting: **is `enclave_pk` an
//! active deployment, and of which attester?**
//!
//! ## The source of truth is Outbe
//!
//! Outbe's `BdpEnclaveRegistry` records a deployment when an attester registers it, and only after
//! verifying the enclave's SEV-SNP report and that the report binds this key. Its `isActive`
//! then covers everything that can make a registered enclave untrustworthy later: the
//! deployment's status, its attester being active with the right permission, the provider,
//! the TCB floor, the measurement allowlist and revoked chips. The FS does not verify TEE
//! evidence itself — it asks Outbe, through the source in `fp-outbe`.
//!
//! There is deliberately no config-listed source. A key written into a config file would skip
//! every one of those checks and could only be revoked by editing every node; a deployment
//! without Outbe is a dev deployment and runs with authentication off.
//!
//! ## Why the lookup is async and fallible
//!
//! Enclave keys are many and change with every enclave upgrade, so the source looks a key up
//! when a request names it (and caches it) instead of mirroring the whole registry. That makes
//! the lookup an I/O call, and an I/O call can fail. A failure is **not** a verdict: it is
//! [`RegistryUnavailable`], which the front door returns as `UNAVAILABLE` — retryable — and
//! never as `PERMISSION_DENIED`. A producer treats a denial as final, and a denial caused by
//! this node's own view of Outbe being down would make it give up on requests that are fine.
//!
//! The trait is object-safe and used behind `Arc<dyn …>`, unlike the generic async seams
//! ([`OprfBackend`](crate::OprfBackend), [`DedupBackend`](crate::DedupBackend)) whose
//! futures stay monomorphic on the hot path: this is one lookup per request, mostly answered
//! from a cache, and threading a third type parameter through the service, the server and
//! every test would buy nothing. The boxed future is what object safety costs.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

/// What Outbe says about an enclave key right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnclaveStatus {
    /// A registered deployment that may be relied on now, registered by `attester`.
    Active {
        /// The deployment's attester address — the identity the request must declare.
        attester: [u8; 20],
    },
    /// A registered deployment that may NOT be relied on now (retiring past its grace, its
    /// attester suspended, its measurement or chip no longer allowed, …), registered by
    /// `attester`.
    Inactive {
        /// The deployment's attester address, for the refusal's log line.
        attester: [u8; 20],
    },
    /// No deployment under this key: never registered, or revoked (which clears the record).
    Unknown,
}

/// The registry could not answer: this node has no current view of Outbe. Not a statement about
/// the key — the same request may succeed once Outbe is reachable again.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct RegistryUnavailable(pub String);

/// The future [`BdpEnclaveRegistry::lookup`] returns.
pub type LookupFuture<'a> =
    Pin<Box<dyn Future<Output = Result<EnclaveStatus, RegistryUnavailable>> + Send + 'a>>;

/// The BDP enclave deployments this node accepts claims and seals from.
pub trait BdpEnclaveRegistry: Send + Sync + 'static {
    /// What Outbe says about `enclave_pk`, or why this node cannot currently tell.
    fn lookup<'a>(&'a self, enclave_pk: &'a [u8; 32]) -> LookupFuture<'a>;
}

/// A shared registry is a registry: the Outbe source arrives as an `Arc`, because the binary
/// keeps a handle to it for its boot log.
impl<T: BdpEnclaveRegistry + ?Sized> BdpEnclaveRegistry for Arc<T> {
    fn lookup<'a>(&'a self, enclave_pk: &'a [u8; 32]) -> LookupFuture<'a> {
        (**self).lookup(enclave_pk)
    }
}

/// A registry that knows no enclave — every claim and seal is refused.
///
/// The default, and the right answer for a node that was never told where its enclaves come
/// from: it cannot authenticate one, and a service that fails **open** on a missing config is
/// how an authenticated surface silently becomes an unauthenticated one. A node whose writes
/// all come back `PERMISSION_DENIED` names its own misconfiguration in the log at startup.
#[derive(Clone, Copy, Default, Debug)]
pub struct NoEnclaves;

impl BdpEnclaveRegistry for NoEnclaves {
    fn lookup<'a>(&'a self, _enclave_pk: &'a [u8; 32]) -> LookupFuture<'a> {
        Box::pin(std::future::ready(Ok(EnclaveStatus::Unknown)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn no_enclaves_knows_no_key() {
        assert_eq!(
            NoEnclaves.lookup(&[7; 32]).await,
            Ok(EnclaveStatus::Unknown)
        );
        let shared: Arc<dyn BdpEnclaveRegistry> = Arc::new(NoEnclaves);
        assert_eq!(shared.lookup(&[7; 32]).await, Ok(EnclaveStatus::Unknown));
    }
}
