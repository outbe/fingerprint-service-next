//! **Reshare, then restart**: a node that comes back after a proactive reshare installs a
//! generation the committee still serves — proved through the real write→read→decide→serve chain,
//! on one deterministic runtime + a simulated p2p network (no OS processes, no wall-clock waits).
//!
//! Every step is the production code path, not a re-implementation:
//!
//! 1. `fp_p2p::ShareStore::persist` on `fp_bin::sharefile::ShareFileStore` — the exact call
//!    `Ceremony::run` makes for each completed round, through the store the keyring driver's
//!    `CeremonyRound` hands it — writes generation 0 and then generation 1 to a real
//!    directory (and `persist_log`, the ceremony's other write, leaves each round's
//!    dealer-log transcripts beside them).
//! 2. `fp_bin::sharefile::load_epoch` reads them back **off disk**, through the permission check
//!    and the codec, with no in-memory shortcut.
//! 3. `fp_bin::boot::BootPlan::decide` runs against the restored `EpochDirectory` and must choose
//!    the rejoin path at the generation the directory still records.
//! 4. Every committee host is then rebuilt from the FILES — its `EvalActor` share ring installed
//!    from the decoded records, the pinned view rolled to that generation via `install_view`
//!    (exactly the engine's rejoin path: ring installs from disk, view from the directory's
//!    latest generation) — and a `DirectGateway` fingerprint over that committee must equal the
//!    one the pre-reshare committee produces. That last step is the part a "load a share file and
//!    assert its own fields" test cannot reach: `k_e` is preserved across the reshare, so the
//!    same transaction must still yield the same `F`.
//!
//! The disk asserts also cover the round-transcript half of the `ShareStore` seam: the
//! dealer-log transcripts a completed round leaves behind (persisted through the exact trait
//! calls `Ceremony::run` makes) are present on disk beside the share files — and inert to the
//! share loader — until the S4 epoch erase (`sharefile::delete_epoch`, the same call
//! `boot::Expiry` drives) sweeps shares and transcripts together.
//!
//! The real-network counterpart — the reshare actually completing over a 4-process cluster,
//! first-attempt failures healed by the retry-from-durable-transcripts path — is
//! `bin/tests/reshare_multiprocess.rs`; this file stays the deterministic, no-wall-clock half.

use std::num::{NonZeroU32, NonZeroUsize};
use std::path::PathBuf;
use std::time::Duration;

use commonware_cryptography::Signer;
use commonware_math::algebra::Random as _;
use commonware_p2p::simulated::{Config as NetConfig, Link, Network};
use commonware_runtime::{deterministic, Quota, Runner, Supervisor};

use fp_core::{ed25519, EpochStatus, FpSuite, PsoFpV1};
use fp_node::FpNode;
use fp_p2p::{DirectGateway, EvalActor, EvalConfig, ShareStore as _};
use fp_state::management::dkg::{LocalCommittee, MemberSpec};
use fp_state::management::{canonical_window, EpochDirectory};

use fp_bin::boot::{Artifacts, BootPlan};
use fp_bin::sharefile::{self, ShareFileStore};

type Suite = PsoFpV1;

const N: usize = 4;
const EPOCH: u32 = 11;
const EVAL_CH: u64 = 1;
/// `N = active_generations`, the one retention number — here also the disk window.
const KEEP: usize = 3;
const PROBE: &[u8] = b"PSO-FP-v1 rejoin-after-reshare probe";

/// A per-test storage root, one subdirectory per node (the binary's `$FP_STORAGE_DIR/node{i}`).
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fp-rejoin-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch");
    dir
}

/// Deterministic runtime + simulated p2p, but the DKG + reshare + N gather actors are real BLS
/// work, which is slow in a debug build — `#[ignore]`d so it runs with its heavy siblings
/// (`cargo test -p fp-bin --test rejoin_after_reshare -- --ignored`).
#[test]
#[ignore = "share-durability gate (real DKG + reshare + a 4-host gather); run with --ignored"]
fn a_node_restarted_after_a_reshare_rejoins_at_a_generation_the_committee_serves() {
    let root = scratch("reshare");
    let executor = deterministic::Runner::timed(Duration::from_secs(300));
    executor.start(move |mut context| {
        let root = root.clone();
        async move {
            // ---- a real DKG, then a real reshare of the SAME k_e to generation 1 ----
            let gen0 = LocalCommittee::<Suite>::generate(&mut context, b"rejoin-dkg", N).unwrap();
            let spec: Vec<MemberSpec> = (0..N).map(MemberSpec::Continuing).collect();
            let gen1 = gen0.reshare(&mut context, b"rejoin-dkg", 1, &spec).unwrap();
            let d0 = gen0.dealt_key();
            let d1 = gen1.dealt_key();
            assert_eq!(
                d1.sharing.public(),
                d0.sharing.public(),
                "a reshare must preserve PK_e"
            );
            let need = d1.sharing.required() as usize;

            // ---- p2p identities: host `i` owns share index `d0.shares[i].index` ----
            let node_pks: Vec<ed25519::PublicKey> = (0..N)
                .map(|_| ed25519::PrivateKey::random(&mut context).public_key())
                .collect();

            // ---- 1. persist BOTH generations through the ceremony's own ShareStore ----
            // Alongside each completed round's share, the ceremony leaves the round's
            // dealer-log transcripts (`persist_log`, at the propose/pin/fetch points). The
            // bytes here stand in for raw `SignedDealerLog` encodings — the store treats the
            // digest as an opaque name and the body as opaque bytes (the ceremony re-verifies
            // on load), so opaque fixtures exercise the same write path. Persisting them for
            // every node ALSO proves the share loader below ignores transcript files.
            let round_g0 = fp_types::key_round(EPOCH, 0);
            let round_g1 = fp_types::key_round(EPOCH, 1);
            for i in 0..N {
                let store = ShareFileStore::new(root.join(format!("node{i}")));
                store
                    .persist(
                        EPOCH,
                        0,
                        &d0.shares[i],
                        gen0.output(),
                        &d0.att_shares[i],
                        gen0.att_output(),
                        KEEP,
                    )
                    .expect("persist generation 0");
                store
                    .persist(
                        EPOCH,
                        1,
                        &d1.shares[i],
                        gen1.output(),
                        &d1.att_shares[i],
                        gen1.att_output(),
                        KEEP,
                    )
                    .expect("persist generation 1");
                store
                    .persist_log(round_g0, &[0xD0; 32], b"gen-0 pinned dealer log")
                    .expect("persist a generation-0 transcript");
                store
                    .persist_log(round_g1, &[0xD1; 32], b"gen-1 pinned dealer log")
                    .expect("persist a generation-1 transcript");
            }

            // The transcripts of both completed rounds are ON DISK, owner-only, and read back
            // byte-for-byte through the same loader the ceremony's resume/serve paths use.
            for i in 0..N {
                let node_dir = root.join(format!("node{i}"));
                for (round, digest, raw) in [
                    (round_g0, [0xD0u8; 32], &b"gen-0 pinned dealer log"[..]),
                    (round_g1, [0xD1u8; 32], &b"gen-1 pinned dealer log"[..]),
                ] {
                    let path = sharefile::transcript_path(&node_dir, round, &digest);
                    assert!(
                        path.exists(),
                        "node {i} lost the transcript of a completed round: {path:?}"
                    );
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt as _;
                        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
                        assert_eq!(mode, 0o600, "node {i}'s transcript must be owner-only");
                    }
                    assert_eq!(
                        sharefile::load_transcripts(&node_dir, round),
                        vec![(digest, raw.to_vec())],
                        "node {i}: the round's transcripts must load back byte-for-byte"
                    );
                }
            }

            // ---- the restored management directory: generations 0 and 1 finalized ----
            let (opens, expires) = canonical_window(EPOCH);
            let members: Vec<(u32, String, ed25519::PublicKey)> = node_pks
                .iter()
                .zip(d0.shares.iter())
                .map(|(pk, s)| {
                    (
                        s.index.get(),
                        format!("node-{}.fp:9000", s.index.get()),
                        pk.clone(),
                    )
                })
                .collect();
            let mut dir = EpochDirectory::<Suite>::new().with_keep_generations(KEEP);
            assert!(dir
                .finalize_epoch(
                    EPOCH,
                    0,
                    &d0.sharing,
                    &d0.att_sharing,
                    &members,
                    opens,
                    expires
                )
                .expect("finalize 0")
                .is_yes());
            assert!(dir
                .finalize_epoch(
                    EPOCH,
                    1,
                    &d1.sharing,
                    &d1.att_sharing,
                    &members,
                    opens,
                    expires
                )
                .expect("finalize 1")
                .is_yes());
            assert_eq!(dir.list_generations(EPOCH), vec![0, 1]);

            // ---- 2 + 3. every host reads its shares back OFF DISK and takes the real boot
            // decision. It must rejoin at generation 1 — the reshared one the directory records —
            // and NOT at 0, whose Y_i the committee ages out. The three cross-checks (PK_e,
            // Y_i-of-the-secret, our-own-p2p-key-at-our-index) all run on this path. ----
            let mut restored = Vec::with_capacity(N);
            for (i, pk) in node_pks.iter().enumerate() {
                let node_dir = root.join(format!("node{i}"));
                let artifacts = Artifacts::new(node_dir.clone(), i as u32);
                let persisted =
                    sharefile::load_epoch(&node_dir, EPOCH, N).expect("read the share files back");
                assert_eq!(
                    persisted.iter().map(|r| r.generation).collect::<Vec<_>>(),
                    vec![0, 1],
                    "node {i} must hold both generations on disk"
                );
                match BootPlan::decide(&persisted, &dir, EPOCH, pk, opens, &artifacts) {
                    BootPlan::Rejoin {
                        generations,
                        install_view,
                        reshare_from,
                    } => {
                        assert_eq!(generations, vec![0, 1], "both generations go into the ring");
                        assert_eq!(install_view, 1, "node {i} must pin the RESHARED generation");
                        assert_eq!(reshare_from, 1, "the reshare chain resumes from max(P)");
                    }
                    other => panic!("node {i} must rejoin, got {other:?}"),
                }
                restored.push(persisted);
            }

            // ---- 4. rebuild the whole committee FROM THE FILES and serve ----
            let (network, oracle) = Network::new_with_peers(
                context.child("net"),
                NetConfig {
                    max_size: 1 << 20,
                    disconnect_on_block: true,
                    tracked_peer_sets: NonZeroUsize::new(1).unwrap(),
                    max_peers_per_set: commonware_utils::NZUsize!(64),
                },
                node_pks.clone(),
            )
            .await;
            network.start();
            let quota = Quota::per_second(NonZeroU32::MAX);
            let committee: Vec<(ed25519::PublicKey, u32)> = node_pks
                .iter()
                .cloned()
                .zip(d0.shares.iter().map(|s| s.index.get()))
                .collect();

            let mut mailboxes = Vec::with_capacity(N);
            let mut gatherer = None;
            for (i, pk) in node_pks.iter().enumerate() {
                let (tx, rx) = oracle
                    .control(pk.clone())
                    .register(EVAL_CH, quota)
                    .await
                    .unwrap();
                // Exactly the engine's rejoin path: every persisted generation goes into the
                // share ring, the actor is seeded on the generation-0 view, and the pinned view
                // then rolls to the one the directory still records via `install_view`.
                let mut node = FpNode::<Suite>::with_generations_retained(KEEP);
                let mut view_sharing = None;
                for record in &restored[i] {
                    node.install_epoch(
                        EPOCH,
                        record.generation,
                        record.share.clone(),
                        EpochStatus::Live,
                    );
                    node.install_att_share(EPOCH, record.generation, record.att_share.clone());
                    if record.generation == 1 {
                        view_sharing =
                            Some((record.sharing().clone(), record.att_sharing().clone()));
                    }
                }
                let seed = restored[i]
                    .iter()
                    .find(|r| r.generation == 0)
                    .expect("generation 0 was loaded");
                let seed_sharing = seed.sharing().clone();
                let seed_att_sharing = seed.att_sharing().clone();
                let (mailbox, combine, _erased_rx) = EvalActor::start(
                    context.child("node"),
                    EvalConfig {
                        sender: tx,
                        receiver: rx,
                        me: pk.clone(),
                        node,
                        epoch: EPOCH,
                        sharing: seed_sharing,
                        att_sharing: seed_att_sharing,
                        members: committee.clone(),
                        need,
                        timeout: Duration::from_secs(5),
                        active_generations: KEEP,
                        seals: None, // no seal state in this gate; no `"H"` is answered
                    },
                );
                // The restored generation, NOT 0 — the gather must pin the reshared view.
                let (view_sharing, view_att_sharing) =
                    view_sharing.expect("generation 1 was loaded");
                mailbox.install_view(EPOCH, 1, view_sharing, view_att_sharing);
                mailboxes.push(mailbox);
                if i == 0 {
                    gatherer = Some(combine);
                }
            }
            let link = Link {
                latency: Duration::from_millis(10),
                jitter: Duration::from_millis(1),
                success_rate: commonware_utils::Probability::new(1, 1).unwrap(),
            };
            for a in &node_pks {
                for b in &node_pks {
                    if a != b {
                        oracle
                            .add_link(a.clone(), b.clone(), link.clone())
                            .await
                            .unwrap();
                    }
                }
            }

            let backend = DirectGateway::new(gatherer.expect("host 0"));
            let f_after = backend
                .fingerprint_batch(EPOCH, vec![PROBE.to_vec()])
                .await
                .expect("a committee rebuilt from its persisted shares must serve");

            // `k_e` is generation-invariant, so the F this disk-restored generation-1 committee
            // produces must equal the one the ORIGINAL generation-0 committee produces. Only a
            // genuinely correct share of the same secret gets here; a plausible-but-wrong decode
            // would fail the σ-vs-PK_e verify inside the gather.
            let p = Suite::h1(PROBE);
            let parts: Vec<_> = d0
                .shares
                .iter()
                .take(need)
                .map(|s| Suite::node_eval(s, &p))
                .collect();
            let sigma = Suite::combine(&d0.sharing, &parts).expect("combine the reference shards");
            let f_ref = Suite::finalize(&sigma).expect("finalize the reference σ");
            assert_eq!(
                f_after[0], f_ref,
                "the disk-restored generation-1 committee computes a DIFFERENT F than the \
                 pre-reshare committee — k_e did not survive the reshare + restart"
            );

            // ---- the disk retention window is the same N ----
            let node0 = root.join("node0");
            let store = ShareFileStore::new(node0.clone());
            store
                .persist(
                    EPOCH,
                    2,
                    &d1.shares[0],
                    gen1.output(),
                    &d1.att_shares[0],
                    gen1.att_output(),
                    1,
                )
                .expect("persist generation 2");
            assert_eq!(
                sharefile::list_shares(&node0, EPOCH).expect("list"),
                vec![2],
                "a keep of 1 must prune every superseded generation from DISK"
            );
            // …and the generation prune deliberately does NOT touch transcripts: they retire
            // with their EPOCH, never with a generation (a straggler retrying the pinned
            // generation-1 round still fetches from them).
            assert!(
                sharefile::transcript_path(&node0, round_g1, &[0xD1; 32]).exists(),
                "pruning superseded share generations must leave the round transcripts alone"
            );

            // ---- S4: the epoch erase sweeps shares AND transcripts together ----
            // `sharefile::delete_epoch` is the exact call `boot::Expiry` drives on an Expired
            // verdict; the transcript rounds' epoch is parsed back out of the packed round id.
            sharefile::delete_epoch(&node0, EPOCH).expect("the S4 epoch erase");
            assert!(
                sharefile::list_shares(&node0, EPOCH)
                    .expect("list")
                    .is_empty(),
                "no share generation of the expired epoch may remain on disk"
            );
            for round in [round_g0, round_g1] {
                assert!(
                    sharefile::load_transcripts(&node0, round).is_empty(),
                    "no transcript of the expired epoch's rounds may remain on disk"
                );
            }

            let _ = std::fs::remove_dir_all(&root);
        }
    });
}
