//! Shared TEST adapters implementing the keyring's §3.5 seams over the REAL fp-p2p
//! primitives — the same adapter shape `bin`'s wiring uses in production: the live suites
//! keep exercising the true `EvalMailbox` install path and the true `Ceremony` (spawned
//! `.shared(true)`), just through the [`GenerationSink`] / [`DkgRound`] traits the
//! [`KeyringDriver`](fp_consensus::KeyringDriver) is now generic over.
#![allow(dead_code)] // each integration-test binary uses its own subset

use commonware_cryptography::ed25519::PublicKey;
use commonware_p2p::Sender;
use commonware_runtime::{Clock, Spawner};

use fp_consensus::keyring::{
    DkgRound, GenerationSink, RoundError, RoundOutput, RoundParams, SinkClosed,
};
use fp_core::{FpSuite, PsoFpV1, Share, Sharing};
use fp_p2p::{Ceremony, DkgShare, EvalMailbox};
use fp_state::management::DkgAgreement;

type Var = <PsoFpV1 as FpSuite>::Variant;

/// [`GenerationSink`] over the host's real Evaluate actor mailbox.
pub struct EvalSink(pub EvalMailbox);

impl GenerationSink for EvalSink {
    async fn install_generation(
        &mut self,
        epoch: u32,
        generation: u32,
        share: Share,
    ) -> Result<(), SinkClosed> {
        self.0.install_generation(epoch, generation, share).await.map_err(|_| SinkClosed)
    }

    fn install_view(&mut self, epoch: u32, generation: u32, sharing: Sharing<Var>) {
        self.0.install_view(epoch, generation, sharing);
    }
}

/// [`DkgRound`] over the real [`Ceremony`]: constructs it field-for-field from the round
/// params and spawns it `.shared(true)` (BLS work off the cooperative pool), exactly as
/// the production adapter does.
pub struct CeremonyRound<E> {
    pub ctx: E,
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
            round,
            namespace,
            previous,
            phase_timeout,
            agreement,
            min_acks,
        } = params;
        let handle = self.ctx.child("keyring_dkg").shared(true).spawn(move |c| {
            Ceremony {
                sender,
                receiver,
                context: c,
                my_key,
                dealer_set,
                player_set,
                prior_share,
                round,
                namespace,
                previous,
                phase_timeout,
                agreement,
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
    RoundOutput { sharing: s.sharing, share: s.share, output: s.output }
}
