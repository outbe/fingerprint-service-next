//! Distributed Key Generation **and resharing** for the FS committee
//! (spec-0004 §4 "Birth" / "Resharing").
//!
//! Drives commonware's synchronous **Feldman–Desmedt** protocol to mint a
//! per-epoch key `k_e` as Shamir shares — `k_e` is **never reconstructed** (S1).
//! One round helper serves both:
//!
//! - **Initial DKG** ([`LocalCommittee::generate`]): `previous = None`, every
//!   participant deals a fresh random polynomial.
//! - **Resharing** ([`LocalCommittee::reshare`]): `previous = Some(output)` and
//!   each **continuing** member deals from its *existing* share, so the new
//!   committee receives fresh shares of the **same** `k_e` — `PK_e` is unchanged
//!   and **live fingerprints stay stable** (spec-0004 §4). A quorum (`t`) of the
//!   old committee must continue to carry the key forward.
//!
//! # Test support only — this module is a simulation
//!
//! **[`LocalCommittee`], [`Ceremony`], and [`MemberSpec`] are a single-process,
//! trusted-dealer SIMULATION** — every dealer and player runs in one process, all
//! honest, with secrets co-located — used by tests and fixtures. Production key
//! birth is the distributed path: `fp_p2p::Ceremony` over the real p2p mesh, with
//! the qualified set settled by fp-consensus' `FsConsensusAgreement` on the
//! unified FS log — no party ever holds `k_e`.

use std::collections::BTreeMap;

use commonware_cryptography::bls12381::{
    dkg::feldman_desmedt::{Dealer, Info, Logs, Output, Player, Verdict},
    primitives::{group::Share, sharing::Mode},
};
use commonware_cryptography::Signer;
use commonware_math::algebra::Random;
use commonware_parallel::Sequential;
use commonware_utils::{ordered::Set, TryCollect};
use fp_core::{FpSuite, IdentityPublic, Sharing};
use rand_core::CryptoRng;

use super::error::CommitteeError;

/// The commonware DKG output for a suite's variant + identity scheme.
type Out<S> = Output<<S as FpSuite>::Variant, IdentityPublic<S>>;

/// The finalized **public** view of a committee round: the network-wide sharing
/// (`PK_e` + each `Y_{e,i}`) and the per-node shares. Co-locating the shares is a
/// simulation convenience; in a real committee each node holds exactly one.
pub struct DealtKey<S: FpSuite> {
    /// `PK_e` (`sharing.public()`) and each `Y_{e,i}` (`sharing.partial_public(i)`).
    pub sharing: Sharing<S::Variant>,
    /// Per-node secret shares `s_{e,i}`, sorted by participant index.
    pub shares: Vec<Share>,
    /// The committee member identities (ordered).
    pub members: Set<IdentityPublic<S>>,
}

/// How a member of the new committee is sourced during a [`reshare`](LocalCommittee::reshare).
pub enum MemberSpec {
    /// Reuse the current committee member at this index — a **continuing** node;
    /// it deals from its existing share (carrying `k_e` forward).
    Continuing(usize),
    /// A freshly-generated identity **joining** the committee (player only, no
    /// prior share).
    New,
}

/// One node's secret state (identity key + share). Secrets are co-located only
/// because this is an in-process simulation.
struct Node<S: FpSuite> {
    key: S::Identity,
    share: Share,
}

/// The local simulation state of a committee after a DKG / reshare round —
/// retains the commonware [`Output`] and per-node secrets, so it can reshare.
pub struct LocalCommittee<S: FpSuite> {
    output: Out<S>,
    nodes: Vec<Node<S>>,
}

impl<S: FpSuite> LocalCommittee<S> {
    /// Run the **initial** DKG across `n` freshly-generated identities (every
    /// participant is both dealer and player, all honest). `k_e` is random and
    /// never reconstructed (S1).
    pub fn generate<R: CryptoRng>(
        rng: &mut R,
        namespace: &[u8],
        n: usize,
    ) -> Result<Self, CommitteeError> {
        let keys: Vec<S::Identity> = (0..n).map(|_| S::Identity::random(&mut *rng)).collect();
        let dealers: Vec<(S::Identity, Option<Share>)> =
            keys.iter().cloned().map(|k| (k, None)).collect();
        Self::run_round(rng, namespace, 0, None, &dealers, &keys)
    }

    /// **Reshare** the same `k_e` to a new committee described by `spec`:
    /// [`Continuing`](MemberSpec::Continuing) members deal from their existing
    /// shares; [`New`](MemberSpec::New) members join with freshly-generated
    /// identities. `PK_e` is preserved, so already-issued fingerprints remain
    /// valid. `round` must increase. Requires `≥ t` continuing members.
    pub fn reshare<R: CryptoRng>(
        &self,
        rng: &mut R,
        namespace: &[u8],
        round: u64,
        spec: &[MemberSpec],
    ) -> Result<Self, CommitteeError> {
        let mut player_keys: Vec<S::Identity> = Vec::with_capacity(spec.len());
        let mut dealers: Vec<(S::Identity, Option<Share>)> = Vec::new();
        for m in spec {
            match m {
                MemberSpec::Continuing(i) => {
                    let node = self.nodes.get(*i).ok_or_else(|| {
                        CommitteeError::Dkg(format!("reshare: no current member at index {i}"))
                    })?;
                    player_keys.push(node.key.clone());
                    dealers.push((node.key.clone(), Some(node.share.clone())));
                }
                MemberSpec::New => player_keys.push(S::Identity::random(&mut *rng)),
            }
        }
        let need = self.output.quorum::<S::Faults>() as usize;
        if dealers.len() < need {
            return Err(CommitteeError::NotEnoughContinuingMembers { have: dealers.len(), need });
        }
        Self::run_round(rng, namespace, round, Some(self.output.clone()), &dealers, &player_keys)
    }

    /// The full commonware round [`Output`] — the transcript half of a durable share
    /// record (`fp_p2p::ShareStore::persist` takes it beside the secret share; the next
    /// reshare consumes it as `previous`). **Test support only**, like the whole module:
    /// fp-bin's share-persistence tests use it to persist fixture rounds through the
    /// production store, exactly the shape the real `fp_p2p::Ceremony` would hand over.
    pub fn output(&self) -> &Out<S> {
        &self.output
    }

    /// The public [`DealtKey`] view (sharing + shares + members).
    pub fn dealt_key(&self) -> DealtKey<S> {
        DealtKey {
            sharing: self.output.public().clone(),
            shares: self.nodes.iter().map(|n| n.share.clone()).collect(),
            members: self.output.players().clone(),
        }
    }

    /// One Feldman–Desmedt round: deal → ack → signed logs → player finalize.
    /// `dealers` carries each dealer's prior share (`Some` for a reshare, `None`
    /// for the initial DKG); `players` is the new committee.
    fn run_round<R: CryptoRng>(
        rng: &mut R,
        namespace: &[u8],
        round: u64,
        previous: Option<Out<S>>,
        dealers: &[(S::Identity, Option<Share>)],
        players: &[S::Identity],
    ) -> Result<Self, CommitteeError> {
        let dealer_set: Set<IdentityPublic<S>> = dealers
            .iter()
            .map(|(k, _)| k.public_key())
            .try_collect()
            .map_err(|_| CommitteeError::Dkg("duplicate dealer identity".into()))?;
        let player_set: Set<IdentityPublic<S>> = players
            .iter()
            .map(|k| k.public_key())
            .try_collect()
            .map_err(|_| CommitteeError::Dkg("duplicate player identity".into()))?;

        let info = Info::<S::Variant, IdentityPublic<S>>::new::<S::Faults>(
            namespace,
            round,
            previous,
            Mode::default(),
            dealer_set,
            player_set,
        )
        .map_err(|e| CommitteeError::Dkg(format!("info: {e:?}")))?;

        let mut player_map: BTreeMap<IdentityPublic<S>, Player<S::Variant, S::Identity>> =
            BTreeMap::new();
        for k in players {
            let player = Player::new(info.clone(), k.clone())
                .map_err(|e| CommitteeError::Dkg(format!("player init: {e:?}")))?;
            player_map.insert(k.public_key(), player);
        }

        let mut logs = Logs::<S::Variant, IdentityPublic<S>, S::Faults>::new(info.clone());
        for (dealer_key, share) in dealers {
            let (mut dealer, pub_msg, priv_msgs) =
                Dealer::<S::Variant, S::Identity>::start::<S::Faults>(
                    &mut *rng,
                    info.clone(),
                    dealer_key.clone(),
                    share.clone(),
                )
                .map_err(|e| CommitteeError::Dkg(format!("dealer start: {e:?}")))?;
            for (player_pk, priv_msg) in priv_msgs {
                if let Some(player) = player_map.get_mut(&player_pk) {
                    // `Verdict::Valid` is exactly commonware 2026.5's `Some`: that API returned
                    // `None` for every case 2026.7 now splits into `Skip` (already have this
                    // dealer's view) and `Fault` (unknown dealer / bad pub_msg / bad priv_msg), so
                    // ignoring both preserves the prior behaviour precisely. This is a
                    // single-process trusted-dealer simulation, so neither is reachable here;
                    // penalising a `Fault` belongs to the real DKG in `fp_p2p::Ceremony`.
                    if let Verdict::Valid(ack) = player.dealer_message::<S::Faults>(
                        dealer_key.public_key(),
                        pub_msg.clone(),
                        priv_msg,
                    ) {
                        dealer
                            .receive_player_ack(player_pk, ack)
                            .map_err(|e| CommitteeError::Dkg(format!("receive ack: {e:?}")))?;
                    }
                }
            }
            let signed = dealer.finalize::<S::Faults>();
            if let Some((dealer_pk, log)) = signed.check(&info) {
                logs.record(dealer_pk, log);
            }
        }

        let mut output: Option<Out<S>> = None;
        let mut share_by_pk: BTreeMap<IdentityPublic<S>, Share> = BTreeMap::new();
        for (pk, player) in player_map {
            let (out, share) = player
                .finalize::<S::Faults, S::IdentityBatch>(&mut *rng, logs.clone(), &Sequential)
                .map_err(|e| CommitteeError::Dkg(format!("player finalize: {e:?}")))?;
            if output.is_none() {
                output = Some(out);
            }
            share_by_pk.insert(pk, share);
        }
        let output = output.ok_or_else(|| CommitteeError::Dkg("no players finalized".into()))?;

        let mut nodes: Vec<Node<S>> = players
            .iter()
            .filter_map(|k| {
                share_by_pk
                    .get(&k.public_key())
                    .map(|s| Node { key: k.clone(), share: s.clone() })
            })
            .collect();
        nodes.sort_by_key(|n| n.share.index);

        Ok(Self { output, nodes })
    }
}

/// Convenience entry for the common "just mint a fresh epoch key" case.
pub struct Ceremony<S: FpSuite>(core::marker::PhantomData<S>);

impl<S: FpSuite> Ceremony<S> {
    /// Run the initial DKG and return the public [`DealtKey`].
    pub fn run_local<R: CryptoRng>(
        rng: &mut R,
        namespace: &[u8],
        n: usize,
    ) -> Result<DealtKey<S>, CommitteeError> {
        Ok(LocalCommittee::<S>::generate(rng, namespace, n)?.dealt_key())
    }
}
