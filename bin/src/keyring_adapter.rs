//! Production adapters for the keyring driver's two §3.5 seams — [`GenerationSink`] over the
//! host's real Evaluate-actor mailbox ([`EvalMailbox`]) and [`DkgRound`] over the real
//! [`Ceremony`] — the same adapter move [`crate::fs_adapter`] makes for `FsMailbox` →
//! `DedupBackend`. The [`KeyringDriver`](fp_consensus::KeyringDriver) is generic over these
//! traits, so `fp-consensus` carries no fp-p2p dependency; this module (assembled in
//! `engine/wiring.rs`) is where the two crates actually meet.
//!
//! # Share durability (P2) lives on the round executor, not the sink
//!
//! [`CeremonyRound`] persists every completed round's `(share, output)` through
//! [`fp_p2p::ShareStore`] (bin's [`ShareFileStore`]) **before returning it to the driver** —
//! and the driver only ever submits the round's `Finalize` and installs/serves the share
//! AFTER `run` returns. So the invariant *a share is durable before it is ever served* holds
//! transitively, with the strongest ordering available: durable before the `Finalize` is
//! even submitted. The persist sits here rather than on [`EvalSink`] because the
//! [`GenerationSink`] seam deliberately carries only `(epoch, generation, share)` — the full
//! transcript (`DkgOutput`) the durable record needs (the reshare driver feeds it forward as
//! `previous`) is visible bin-side only at the round executor. A persist failure fails the
//! round (retryable at the driver's next trigger): serving a share that would not survive a
//! restart is exactly the state P2 exists to prevent.

use commonware_cryptography::ed25519::PublicKey;
use commonware_p2p::Sender;
use commonware_runtime::{Clock, Spawner};

use fp_consensus::keyring::{
    DkgRound, GenerationSink, RoundError, RoundOutput, RoundParams, SinkClosed,
};
use fp_core::{FpSuite, PsoFpV1, Share, Sharing};
use fp_p2p::{Ceremony, EvalMailbox, ShareStore as _};
use fp_state::management::DkgAgreement;

use crate::sharefile::ShareFileStore;

type Var = <PsoFpV1 as FpSuite>::Variant;

/// [`GenerationSink`] over the host's ONE Evaluate actor: `install_generation` is the
/// reliable share-ring install (`Err` only when the actor is gone → [`SinkClosed`]),
/// `install_view` the fire-and-forget pinned-view publish. By the time either is called for
/// a freshly-dealt generation, its durable record is already on disk (see the module doc —
/// [`CeremonyRound`] persisted it before the driver got the round back).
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
///
/// **P2 persist-before-return invariant.** A completed round's `(share, output)` is written
/// through [`ShareFileStore`] ([`fp_p2p::ShareStore::persist`]: 0600-at-open, atomic
/// tmp+fsync+rename, zeroizing codec, best-effort prune to the newest `keep` generations)
/// before `run` returns `Ok` — the driver installs and serves only what `run` returned, so
/// no share is ever served that a restart would lose. A persist failure is a failed round.
pub struct CeremonyRound<E> {
    /// The adapter-owned spawn context (a child of the engine's, labeled at wiring).
    pub ctx: E,
    /// The durable share store — one per node, rooted at the node's storage directory (the
    /// same directory the FS partitions live in, `Config::storage_dir`).
    pub store: ShareFileStore,
    /// `N = active_generations` — the one retention number, here the DISK window: after each
    /// persist, generations of the epoch older than the newest `keep` are pruned
    /// (best-effort; see the [`fp_p2p::ShareStore`] contract).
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
            Ok(Ok(s)) => {
                // The inverse of `fp_types::key_round(epoch, generation)` — the round number
                // IS the packed pair (epoch in the high 32 bits), pinned collision-free by
                // fp-types' own test.
                let (epoch, generation) = ((round >> 32) as u32, round as u32);
                // DURABLE FIRST (P2): the driver serves nothing until this `Ok` lands, so a
                // crash at any later point leaves a share that survives the restart. Failing
                // the round on a persist error is deliberate — see the type doc.
                self.store.persist(epoch, generation, &s.share, &s.output, self.keep).map_err(
                    |e| RoundError::Ceremony(format!("persisting the DKG share to disk: {e}")),
                )?;
                tracing::info!(
                    epoch,
                    generation,
                    "persisted this host's DKG share (durable on disk BEFORE the driver \
                     submits Finalize or installs it)"
                );
                Ok(RoundOutput { sharing: s.sharing, share: s.share, output: s.output })
            }
            Ok(Err(e)) => Err(RoundError::Ceremony(e.to_string())),
            Err(e) => Err(RoundError::Task(format!("{e:?}"))),
        }
    }
}
