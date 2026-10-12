//! Shared TEST adapters implementing the keyring's §3.5 seams over the REAL fp-p2p
//! primitives — the same adapter shape `bin`'s wiring uses in production: the live suites
//! keep exercising the true `EvalMailbox` install path and the true `Ceremony` (spawned
//! `.shared(true)`), just through the [`GenerationSink`] / [`DkgRound`] traits the
//! [`KeyringDriver`](fp_consensus::KeyringDriver) is now generic over.
#![allow(dead_code)] // each integration-test binary uses its own subset

use std::sync::{Arc, Mutex};

use commonware_cryptography::ed25519::PublicKey;
use commonware_p2p::Sender;
use commonware_runtime::{Clock, Spawner};

use fp_consensus::keyring::{
    DkgRound, EpochSigner, GenerationSink, RoundError, RoundOutput, RoundParams, SinkClosed,
};
use fp_consensus::FsMailbox;
use fp_core::{FpSuite, Point, PsoFpV1, Share, Sharing};
use fp_p2p::{Ceremony, DirectGateway, DkgOutput, DkgShare, EvalMailbox, SealLookup, ShareStore};
use fp_state::dedup::{LoaderContext, SealRecord};
use fp_state::management::DkgAgreement;
use futures::future::BoxFuture;

type Var = <PsoFpV1 as FpSuite>::Variant;

/// In-memory [`ShareStore`] for the live suites: the [`Ceremony`]'s REQUIRED durability
/// seam (it persists each round's dealer-log transcripts and the completed share itself —
/// production impl is `fp_bin::sharefile::ShareFileStore`). The `Mutex` models the disk the
/// same way fp-p2p's own test store does — a test oracle, not production actor style.
/// round → digest → raw signed-log bytes.
type LogsByRound = std::collections::BTreeMap<u64, std::collections::BTreeMap<[u8; 32], Vec<u8>>>;

#[derive(Clone, Default)]
pub struct MemShareStore {
    logs: Arc<Mutex<LogsByRound>>,
}

impl ShareStore for MemShareStore {
    fn persist(
        &self,
        _epoch: u32,
        _generation: u32,
        _share: &Share,
        _output: &DkgOutput,
        _att_share: &Share,
        _att_output: &DkgOutput,
        _keep: usize,
    ) -> Result<(), String> {
        Ok(())
    }

    fn persist_log(&self, round: u64, digest: &[u8; 32], raw: &[u8]) -> Result<(), String> {
        self.logs
            .lock()
            .unwrap()
            .entry(round)
            .or_default()
            .insert(*digest, raw.to_vec());
        Ok(())
    }

    fn load_logs(&self, round: u64) -> Vec<([u8; 32], Vec<u8>)> {
        self.logs
            .lock()
            .unwrap()
            .get(&round)
            .map(|m| m.iter().map(|(d, r)| (*d, r.clone())).collect())
            .unwrap_or_default()
    }

    fn prune_round(&self, round: u64) {
        self.logs.lock().unwrap().remove(&round);
    }
}

/// [`EpochSigner`] over the host's real [`DirectGateway`] — the production adapter shape:
/// one `"N"` round under the epoch-`e` attestation share, verified against `PK_att` inside the gateway.
pub struct EntrySigner<S, E>(pub DirectGateway<S, E>);

impl<S, E> EpochSigner for EntrySigner<S, E>
where
    S: Sender<PublicKey = PublicKey>,
    E: Spawner + Clock + Send + Sync + 'static,
{
    async fn sign_epoch_entry(
        &self,
        epoch: u32,
        target: u32,
        digest: [u8; 32],
    ) -> Result<Point<PsoFpV1>, String> {
        self.0
            .sign_epoch_entry(epoch, target, &digest)
            .await
            .map(|(sig, _)| sig)
            .map_err(|e| e.to_string())
    }
}

/// [`SealLookup`] over a host's FS mailbox for the directory half only: a `"N"` frame is
/// answered from the entry this host's consensus directory holds (no seal state in these
/// gates, so no `"H"` is answered).
pub struct DirEntries(pub FsMailbox<PsoFpV1>);

impl SealLookup for DirEntries {
    fn attempt_of(
        &self,
        _ctx: LoaderContext,
        _pool_epoch: u32,
        _seal_id: [u8; 32],
    ) -> BoxFuture<'_, Option<SealRecord>> {
        Box::pin(async { None })
    }

    fn entry_digest(&self, epoch: u32) -> BoxFuture<'_, Option<[u8; 32]>> {
        Box::pin(async move { self.0.epoch_entry(epoch).await?.map(|r| r.entry.digest()) })
    }
}

/// [`GenerationSink`] over the host's real Evaluate actor mailbox.
pub struct EvalSink(pub EvalMailbox);

impl GenerationSink for EvalSink {
    async fn install_generation(
        &mut self,
        epoch: u32,
        generation: u32,
        share: Share,
        att_share: Share,
    ) -> Result<(), SinkClosed> {
        self.0
            .install_generation(epoch, generation, share, att_share)
            .await
            .map_err(|_| SinkClosed)
    }

    fn install_view(
        &mut self,
        epoch: u32,
        generation: u32,
        sharing: Sharing<Var>,
        att_sharing: Sharing<Var>,
    ) {
        self.0.install_view(epoch, generation, sharing, att_sharing);
    }
}

/// [`DkgRound`] over the real [`Ceremony`]: constructs it field-for-field from the round
/// params — plus the store/keep pair, the ceremony's required durability seam — and spawns
/// it `.shared(true)` (BLS work off the cooperative pool), exactly as the production
/// adapter does. The ceremony persists for itself; this adapter never does (one owner).
pub struct CeremonyRound<E> {
    pub ctx: E,
    pub store: MemShareStore,
    pub keep: usize,
}

impl<E> DkgRound for CeremonyRound<E>
where
    E: Spawner + Clock + Send + Sync + 'static,
{
    async fn run<S, A>(&mut self, params: RoundParams<S, A>) -> Result<RoundOutput, RoundError>
    where
        S: Sender<PublicKey = PublicKey>,
        A: DkgAgreement + 'static,
    {
        let RoundParams {
            sender,
            receiver,
            my_key,
            dealer_set,
            player_set,
            prior_share,
            prior_att_share,
            round,
            namespace,
            previous,
            previous_att,
            phase_timeout,
            agreement,
            min_acks,
        } = params;
        let store = self.store.clone();
        let keep = self.keep;
        let handle = self.ctx.child("keyring_dkg").shared(true).spawn(move |c| {
            Ceremony {
                sender,
                receiver,
                context: c,
                my_key,
                dealer_set,
                player_set,
                prior_share,
                prior_att_share,
                round,
                namespace,
                previous,
                previous_att,
                phase_timeout,
                agreement,
                store,
                keep,
                min_acks,
            }
            .run()
        });
        match handle.await {
            Ok(Ok(s)) => Ok(to_round_output(s)),
            Ok(Err(e)) => Err(RoundError::Ceremony(e.to_string())),
            Err(e) => Err(RoundError::Task(format!("{e:?}"))),
        }
    }
}

/// Convert an externally-run ceremony's [`DkgShare`] into the seam's [`RoundOutput`]
/// (field-identical mirror) — for seeding [`KeyringDriver::initial`].
pub fn to_round_output(s: DkgShare) -> RoundOutput {
    RoundOutput {
        sharing: s.sharing,
        share: s.share,
        output: s.output,
        att_sharing: s.att_sharing,
        att_share: s.att_share,
        att_output: s.att_output,
    }
}
