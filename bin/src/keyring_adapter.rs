//! Production adapters for the keyring driver's two §3.5 seams — [`GenerationSink`] over the
//! host's real Evaluate-actor mailbox ([`EvalMailbox`]) and [`DkgRound`] over the real
//! [`Ceremony`] — the same adapter move [`crate::fs_adapter`] makes for `FsMailbox` →
//! `DedupBackend`. The [`KeyringDriver`](fp_consensus::KeyringDriver) is generic over these
//! traits, so `fp-consensus` carries no fp-p2p dependency; this module (assembled in
//! `engine/wiring.rs`) is where the two crates actually meet.

use commonware_cryptography::ed25519::PublicKey;
use commonware_p2p::Sender;
use commonware_runtime::{Clock, Spawner};

use fp_consensus::keyring::{
    DkgRound, GenerationSink, RoundError, RoundOutput, RoundParams, SinkClosed,
};
use fp_core::{FpSuite, PsoFpV1, Share, Sharing};
use fp_p2p::{Ceremony, EvalMailbox};
use fp_state::management::DkgAgreement;

type Var = <PsoFpV1 as FpSuite>::Variant;

/// [`GenerationSink`] over the host's ONE Evaluate actor: `install_generation` is the
/// reliable share-ring install (`Err` only when the actor is gone → [`SinkClosed`]),
/// `install_view` the fire-and-forget pinned-view publish.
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
/// params and spawns it `.shared(true)` on the adapter's own context (the ceremony's BLS
/// work must stay off the cooperative pool). Rounds are serialized by the driver, so one
/// spawned ceremony at a time.
pub struct CeremonyRound<E> {
    /// The adapter-owned spawn context (a child of the engine's, labeled at wiring).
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
            Ok(Ok(s)) => Ok(RoundOutput { sharing: s.sharing, share: s.share, output: s.output }),
            Ok(Err(e)) => Err(RoundError::Ceremony(e.to_string())),
            Err(e) => Err(RoundError::Task(format!("{e:?}"))),
        }
    }
}
