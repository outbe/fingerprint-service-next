//! Production adapters for the keyring driver's two §3.5 seams — [`GenerationSink`] over the
//! host's real Evaluate-actor mailbox ([`EvalMailbox`]) and [`DkgRound`] over the real
//! [`Ceremony`] — the same adapter move [`crate::fs_adapter`] makes for `FsMailbox` →
//! `DedupBackend`. The [`KeyringDriver`](fp_consensus::KeyringDriver) is generic over these
//! traits, so `fp-consensus` carries no fp-p2p dependency; this module (assembled in
//! `engine/wiring.rs`) is where the two crates actually meet.
//!
//! # Share durability (P2) is structural — the ceremony persists, the adapter supplies the store
//!
//! Durability has exactly ONE owner: [`Ceremony::run`] itself persists the round's dealer-log
//! transcripts (proposable/pinned/fetched — so a pinned agreement is completable from disk on
//! any retry) and the completed `(share, output)` through its **required**
//! [`fp_p2p::ShareStore`] seam, all **before `run` returns `Ok`**. [`CeremonyRound`] only
//! passes bin's [`ShareFileStore`] (plus the `keep` retention window) into the construction;
//! it must NOT persist the returned share again (idempotent, but one owner). The driver only
//! ever submits the round's `Finalize` and installs/serves the share AFTER `run` returns, so
//! the invariant *a share is durable before it is ever served* holds with the strongest
//! ordering available: durable before the `Finalize` is even submitted. The store rides the
//! round executor rather than [`EvalSink`] because the [`GenerationSink`] seam deliberately
//! carries only `(epoch, generation, share)` — the full transcript (`DkgOutput`) the durable
//! record needs is visible bin-side only here. A persist failure fails the round loudly
//! (`DkgError::Persistence`, retryable at the driver's next trigger): serving a share — or
//! pinning an agreement over logs — that would not survive a restart is exactly the state
//! this seam exists to prevent.

use commonware_cryptography::ed25519::PublicKey;
use commonware_p2p::Sender;
use commonware_runtime::{Clock, Spawner};

use fp_consensus::keyring::{
    DkgRound, GenerationSink, RoundError, RoundOutput, RoundParams, SinkClosed,
};
use fp_core::{FpSuite, PsoFpV1, Share, Sharing};
use fp_p2p::{Ceremony, EvalMailbox};
use fp_state::management::DkgAgreement;

use crate::sharefile::ShareFileStore;

type Var = <PsoFpV1 as FpSuite>::Variant;

/// [`GenerationSink`] over the host's ONE Evaluate actor: `install_generation` is the
/// reliable share-ring install (`Err` only when the actor is gone → [`SinkClosed`]),
/// `install_view` the fire-and-forget pinned-view publish. By the time either is called for
/// a freshly-dealt generation, its durable record is already on disk (see the module doc —
/// the [`Ceremony`] persisted it before the driver got the round back).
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
/// params — plus this adapter's [`store`](Self::store) and [`keep`](Self::keep), the
/// ceremony's required durability seam — and spawns it `.shared(true)` on the adapter's own
/// context (the ceremony's BLS work must stay off the cooperative pool). Rounds are
/// serialized by the driver, so one spawned ceremony at a time.
///
/// **P2 persist-before-return is the ceremony's own invariant now** (see the module doc):
/// `Ceremony::run` persists the round's dealer-log transcripts and the completed
/// `(share, output)` through [`ShareFileStore`] (0600-at-open, atomic tmp+fsync+rename,
/// zeroizing codec for the share record, best-effort prune to the newest `keep`
/// generations) before it returns `Ok` — the driver installs and serves only what `run`
/// returned, so no share is ever served that a restart would lose, and no pinned agreement
/// exists whose transcripts a retry could not fetch. This adapter therefore does NOT
/// persist anything itself (one owner); a persist failure inside the ceremony is a failed
/// round (`DkgError::Persistence`, flattened into [`RoundError::Ceremony`]).
pub struct CeremonyRound<E> {
    /// The adapter-owned spawn context (a child of the engine's, labeled at wiring).
    pub ctx: E,
    /// The durable share store, handed INTO each [`Ceremony`] — one per node, rooted at the
    /// node's storage directory (the same directory the FS partitions live in,
    /// `Config::storage_dir`).
    pub store: ShareFileStore,
    /// `N = active_generations` — the one retention number, here the DISK window the
    /// ceremony hands [`fp_p2p::ShareStore::persist`]: after the completed-share persist,
    /// generations of the epoch older than the newest `keep` are pruned (best-effort; see
    /// the [`fp_p2p::ShareStore`] contract).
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
        // The ceremony persists for itself (transcripts at the propose/pin/fetch points, the
        // completed share before returning — see the module doc), so the adapter's only job
        // is handing it the store and the retention window.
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
                round,
                namespace,
                previous,
                phase_timeout,
                agreement,
                store,
                keep,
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
