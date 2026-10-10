//! The gRPC front door's **in-process** OPRF backend ([`DirectGateway`]) — the production
//! eval path, over the host's own [`CombineHandle`]. The front door's `OprfBackend` seam
//! (co-located with `DedupBackend` in fp-grpc) adapts over [`DirectGateway::fingerprint_batch`].
//! (Its remote, test-support twin [`GatewayClient`](crate::GatewayClient) lives in `client.rs`.)

use std::time::Instant;

use ark_bn254::Fr;
use commonware_cryptography::ed25519::PublicKey;
use commonware_p2p::Sender;
use commonware_runtime::{Clock, Spawner};
use fp_core::{csprng, FpSuite, GroupKey, Point};

use crate::eval::CombineHandle;
use crate::oprf::{blind_batch, unblind_finalize};
use crate::{OprfError, Suite};

/// The gRPC front door's **in-process** OPRF backend: blind → gather+combine → **verify σ vs
/// `PK_e`** → unblind → finalize, over this host's own [`CombineHandle`]. Its inherent
/// [`fingerprint_batch`](Self::fingerprint_batch) mirrors the remote-`"C"` [`GatewayClient`]
/// path, so the gRPC service wraps either one identically.
///
/// Epoch-agnostic (D3): it holds no `epoch`/`PK_e` pin — each round's `PK_e` is the one
/// `combine` returns from the pinned view, so this one backend serves every epoch the host
/// holds. An epoch the host doesn't hold fails [`OprfError::UnknownEpoch`] inside `combine`.
///
/// [`GatewayClient`]: crate::GatewayClient
pub struct DirectGateway<S, E> {
    gateway: CombineHandle<S, E>,
}

impl<S, E> DirectGateway<S, E> {
    /// Build the backend over a `gateway` handle that gathers the committee's shards.
    pub fn new(gateway: CombineHandle<S, E>) -> Self {
        Self { gateway }
    }
}

impl<S: Clone, E: Spawner> DirectGateway<S, E> {
    /// A second backend over the same actor (see [`CombineHandle::fork`]).
    pub fn fork(&self, label: &'static str) -> Self {
        Self {
            gateway: self.gateway.fork(label),
        }
    }
}

impl<S, E> DirectGateway<S, E>
where
    // `S: Sender` already implies `Clone + Send + Sync + 'static` (LimitedSender), so many
    // concurrent rounds share `&self` with no lock anywhere.
    S: Sender<PublicKey = PublicKey>,
    E: Spawner + Clock + Send + Sync + 'static,
{
    /// Fingerprint a batch of canonical preimages keyed by `epoch` to their `F` values.
    /// One OPRF round: blind → gather+combine → verify σ vs `PK_e` → unblind → finalize.
    pub async fn fingerprint_batch(
        &self,
        epoch: u32,
        preimages: Vec<Vec<u8>>,
    ) -> Result<Vec<Fr>, OprfError> {
        let batch_start = Instant::now();
        let (blinded, rhos) = blind_batch(&preimages);
        let blind_ms = batch_start.elapsed().as_millis() as u64;
        // The gather round (fan-out + collect `t` verified shards + Lagrange) — its own detailed
        // breakdown is logged inside the gather round; here we bound the whole combine step. The
        // pinned view's `PK_e` rides back with the combined points (per-epoch keys, D3); an
        // unheld epoch fails UnknownEpoch here.
        let combine_t0 = Instant::now();
        let (combined, pk_e) = self.gateway.combine(epoch, &blinded).await?;
        let combine_ms = combine_t0.elapsed().as_millis() as u64;
        // Trust anchor: every σ_j MUST verify e(σ_j,g₂)==e(B_j,PK_e) — batched into one
        // pairing. Preserved even though the aggregator is now co-resident with a share
        // holder: it is precisely what makes the aggregator untrusted, and one of the shards
        // it combined is its own. Offloaded to the runtime's blocking pool via `.shared(true)`
        // (a CPU-bound MSM must not starve the Simplex timers / gRPC handler on a cooperative
        // worker); the verify LOGIC is unchanged. A spawn failure is treated as verify-fail
        // (reject) — the safe default.
        let verify_t0 = Instant::now();
        let (verified, combined) = self
            .gateway
            .clock
            .child("combine_verify")
            .shared(true)
            .spawn(move |_| async move {
                let ok = Suite::verify_combined_batch(&pk_e, &blinded, &combined, &mut csprng());
                (ok, combined)
            })
            .await
            .unwrap_or((false, Vec::new()));
        let verify_ms = verify_t0.elapsed().as_millis() as u64;
        if !verified {
            return Err(OprfError::VerificationFailed);
        }
        let out = unblind_finalize(&combined, &rhos);
        // The client-side OPRF cost split for one epoch's fan-out: blind + gather(=combine) +
        // the final combined-σ MSM verify. `combine_ms` here should ≈ the gather round's
        // `total_ms`; the gap is p2p/scheduling around the gather.
        tracing::debug!(
            epoch,
            points = preimages.len(),
            blind_ms,
            combine_ms,
            verify_ms,
            total_ms = batch_start.elapsed().as_millis() as u64,
            "DirectGateway fingerprint_batch complete"
        );
        out
    }

    /// The epoch this host would sign a seal handle under right now (see
    /// [`CombineHandle::signing_epoch`](crate::CombineHandle::signing_epoch)). `None` when it
    /// holds no live share — a light front door, or a node before its first epoch opens.
    pub async fn signing_epoch(&self) -> Option<u32> {
        self.gateway.signing_epoch().await
    }

    /// Threshold-sign the **seal handle** of the cursor `ctx` for `epoch` over this host's own
    /// committee: gather the attestation shards, combine, and **verify the result against
    /// `PK_att`** before returning it.
    ///
    /// Only `ctx`, `pool_epoch` (which of the cursor's seals) and `seal_id` (which attempt at
    /// it) travel; `message` is this
    /// host's own rendering of the handle, rebuilt from
    /// the seal record it holds, and is what the gathered shards are verified against. Every
    /// signer rebuilds the same bytes from its own state, so a disagreement about the batch
    /// shows up as shards that do not verify rather than as a signature over the wrong thing.
    ///
    /// The verify is the same trust anchor `fingerprint_batch` applies to σ, for the same
    /// reason — the aggregator is untrusted even when it is co-resident with a share holder
    /// — and here it is also the last line of defence for a cross-repo artefact: an
    /// unverifiable certificate must never leave this process, because downstream it is the
    /// BDP enclave that would refuse it, one network hop and one settlement attempt later.
    ///
    /// Returns the signature (`[s_e]·H_seal(message)`, a G1 point) and the `PK_att` it
    /// verifies under — the two values the seal response carries, compressed by the caller.
    pub async fn sign_seal_handle(
        &self,
        epoch: u32,
        ctx: &[u8; 32],
        pool_epoch: u32,
        seal_id: &[u8; 32],
        message: &[u8],
    ) -> Result<(Point<Suite>, GroupKey<Suite>), OprfError> {
        let started = Instant::now();
        let (signature, pk_att) = self
            .gateway
            .sign_handle(epoch, ctx, pool_epoch, seal_id, message)
            .await?;
        if !Suite::verify_handle(&pk_att, message, &signature) {
            return Err(OprfError::VerificationFailed);
        }
        tracing::debug!(
            epoch,
            msg_len = message.len(),
            total_ms = started.elapsed().as_millis() as u64,
            "DirectGateway sign_seal_handle complete"
        );
        Ok((signature, pk_att))
    }

    /// Threshold-sign the canonical directory entry of epoch `target` under this host's
    /// `epoch` share (the outgoing committee certifying its successor), and **verify the
    /// result against `PK_att`** before returning it — the same trust anchor as
    /// [`sign_seal_handle`](Self::sign_seal_handle), for the same reason. Only `target`
    /// travels; `digest` is this host's reading of the entry and is what the shards are
    /// verified against.
    pub async fn sign_epoch_entry(
        &self,
        epoch: u32,
        target: u32,
        digest: &[u8; 32],
    ) -> Result<(Point<Suite>, GroupKey<Suite>), OprfError> {
        let (signature, pk_att) = self.gateway.sign_epoch_entry(epoch, target, digest).await?;
        if !Suite::verify_handle(&pk_att, digest, &signature) {
            return Err(OprfError::VerificationFailed);
        }
        Ok((signature, pk_att))
    }
}
