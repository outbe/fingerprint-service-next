//! The **attester registry** seam — which organisations may seal a batch here.
//!
//! An attester is one per SRA infrastructure, identified by the Ethereum address of its
//! secp256k1 wallet key (see [`fp_core::attester`] for the identity and the signature rule).
//! The front door recovers the signer of a `SealBatch` request and asks this seam one
//! question: **is that address an active attester?**
//!
//! ## The source of truth is L2, and it is not in this repo yet
//!
//! The registry of record is L2's `AttesterRegistry` contract. This repo has no L2 read, so
//! the seam is here and the *source* behind it is config-provisioned
//! ([`ConfigAttesterRegistry`]) — the sealing plan's "config-provisioned first; the L2
//! registry read replaces the source later, **not the check**". An L2-backed implementation
//! drops in behind [`AttesterRegistry`] with no change at the call site, in `fp-grpc`, or on
//! the wire.
//!
//! ## Why the trait is a synchronous predicate
//!
//! `is_active` takes no `&mut`, does no I/O and returns `bool`, so it can be consulted inside
//! the seal handler without a round trip and without making the front door's error surface
//! depend on the registry's availability. An L2-backed implementation keeps a snapshot of the
//! address set current in the background and answers from it — the same shape every on-chain
//! allowlist read takes in practice. A registry that could fail would have to fail *closed*,
//! and a `bool` says that with fewer moving parts.
//!
//! It is also an object-safe trait used behind `Arc<dyn …>` rather than a generic parameter
//! (the shape [`OprfBackend`](crate::OprfBackend) and [`DedupBackend`](crate::DedupBackend)
//! take): those two are async seams whose futures must stay monomorphic on the hot path; this
//! one is a set-membership test per seal, and threading a third type parameter through the
//! service, the server and every test would buy nothing.

use std::collections::BTreeSet;
use std::sync::Arc;

/// The set of attesters this deployment accepts seals from.
///
/// Addresses only — the FS holds no public key for anyone, because it recovers the signer's
/// address from the signature instead of verifying against a stored key.
pub trait AttesterRegistry: Send + Sync + 'static {
    /// Whether `address` is a **registered, active** attester right now.
    ///
    /// `false` is a refusal, never an error: a caller cannot distinguish "not registered" from
    /// "registered but suspended", and neither may seal.
    fn is_active(&self, address: &[u8; 20]) -> bool;
}

/// A shared registry is a registry.
///
/// The L2-backed source ([`fp_l2::L2AttesterRegistry`](https://docs.rs/fp-l2)) is held by
/// two owners — the service that asks it, and the background task that refreshes it — so it
/// arrives here as an `Arc`. Without this impl every such source would need a newtype whose
/// only content is this forward.
impl<T: AttesterRegistry + ?Sized> AttesterRegistry for Arc<T> {
    fn is_active(&self, address: &[u8; 20]) -> bool {
        (**self).is_active(address)
    }
}

/// A registry that accepts nobody — every seal is refused.
///
/// The default, and the right answer for a compute-only or dev deployment that configures no
/// `attesters { }` section: a node that does not know who its attesters are cannot
/// authenticate one, and a service that fails **open** on a missing config is how an
/// authenticated surface silently becomes an unauthenticated one. A node whose seals all come
/// back `PERMISSION_DENIED` names its own misconfiguration in the log at startup.
#[derive(Clone, Copy, Default, Debug)]
pub struct NoAttesters;

impl AttesterRegistry for NoAttesters {
    fn is_active(&self, _address: &[u8; 20]) -> bool {
        false
    }
}

/// A registry provisioned from configuration (`attesters { addresses = ["0x…", …] }`) — the
/// interim source, until the L2 `AttesterRegistry` read lands behind the same trait.
///
/// Immutable for the life of the process: the address set is validated at startup (see
/// `fp_config::AttestersConfig`), so a malformed address is a boot failure rather than a
/// per-request surprise. Every listed address is active; the config has no suspension state,
/// which is one of the things the L2 source brings.
#[derive(Clone, Debug, Default)]
pub struct ConfigAttesterRegistry {
    addresses: BTreeSet<[u8; 20]>,
}

impl ConfigAttesterRegistry {
    /// Build the registry from parsed 20-byte addresses.
    pub fn new(addresses: impl IntoIterator<Item = [u8; 20]>) -> Self {
        Self {
            addresses: addresses.into_iter().collect(),
        }
    }

    /// How many attesters this node accepts (for the startup log — an operator should be able
    /// to see that the number is not zero).
    pub fn len(&self) -> usize {
        self.addresses.len()
    }

    /// Whether the registry is empty, i.e. behaves exactly like [`NoAttesters`].
    pub fn is_empty(&self) -> bool {
        self.addresses.is_empty()
    }
}

impl AttesterRegistry for ConfigAttesterRegistry {
    fn is_active(&self, address: &[u8; 20]) -> bool {
        self.addresses.contains(address)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: [u8; 20] = [0xA7; 20];
    const B: [u8; 20] = [0xB0; 20];

    #[test]
    fn the_config_registry_holds_exactly_what_it_was_given() {
        let reg = ConfigAttesterRegistry::new([A]);
        assert!(reg.is_active(&A));
        assert!(!reg.is_active(&B), "an unlisted address is not an attester");
        assert_eq!(reg.len(), 1);
        assert!(!reg.is_empty());
    }

    /// An `Arc`-shared registry answers exactly like the registry it wraps — the shape the
    /// background-refreshed L2 source is wired in as.
    #[test]
    fn a_shared_registry_forwards_to_its_inner_one() {
        let shared: Arc<dyn AttesterRegistry> = Arc::new(ConfigAttesterRegistry::new([A]));
        assert!(shared.is_active(&A));
        assert!(!shared.is_active(&B));
    }

    /// An empty configured registry behaves exactly like [`NoAttesters`] — fail closed.
    #[test]
    fn an_empty_registry_refuses_everyone() {
        let reg = ConfigAttesterRegistry::new([]);
        assert!(!reg.is_active(&A));
        assert!(reg.is_empty());
        assert!(!NoAttesters.is_active(&A));
    }
}
