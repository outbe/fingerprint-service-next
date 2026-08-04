# Channel registry

Every channel in the system: the nine registered p2p channels, every internal
mailbox construction site (bound + overflow policy), and the three
communication flows they compose. Companion to `docs/actors.md` (the actor
convention and inventory). Line references are a snapshot of branch
`refactor/phase-4-engine-boot-unification` (2026-08-04); symbols are the stable
anchor if lines drift.

Registry rule: **no new p2p channels.** A new wire payload is a new frame kind
on an existing channel, documented here.

## 1. P2P channels

Constants, quotas, `MAX_MSG` (1 MiB) and `BACKLOG` (256) all live in one block
in `crates/fp-types/src/lib.rs` (ids `:27-47`, framing `:50-58`, quotas
`:69-83`). Registration happens exactly twice, both in
`bin/src/engine/channels.rs`: `NodeChannels::register_all` (a full node — all
nine) and `LightChannels::register` + `drain_fs_plane` (a light node —
Evaluate + directory, plus the five FS-plane drain sinks).

| id | const (`fp-types`) | purpose | payload / frame codec | quota (msgs/s/peer) | backlog | producer → consumer | registered |
|---|---|---|---|---|---|---|---|
| 0 | `DKG_CHANNEL` | Gen-0 boot DKG ceremonies (one serialized round per in-window epoch, D5) | DKG tag frames `P`/`V`/`A`/`L`/`Q`/`R` — the `DkgFrame` enum codec (`dkg/frame.rs:57`; 1-byte tag + commonware-codec payload, byte-identical to the retired hand framing, pinned by that module's golden-vector tests), demuxed by `dkg_reader` (`dkg/ceremony.rs:113-142`) | 1,024 (`DKG_QUOTA_PER_S`) | 256 | committee full nodes ↔ each other (dealers and players); the keyring driver's BOOT half owns the single registration (`BootParams`, `keyring/driver.rs`) through a `KeyringDkgChannel` handing each serialized gen-0 round a fresh receiver | `engine/channels.rs` (`NodeChannels::register_all`) |
| 1 | `EVAL_CHANNEL` | OPRF `Evaluate` — the hot data plane | OPRF `Frame` `Q`/`S`/`C`/`R`/`E` (`fp-p2p/src/frame.rs:36-40`, commonware-codec; `C`/`R`/`E` remote-combine sub-protocol is test-support topology) | 10,000 (`EVAL_QUOTA_PER_S`) | 256 | every host's one Evaluate actor ↔ committee peers (`Q` fan-out, `S` shard replies) | `engine/channels.rs` (`NodeChannels::register_all`, `LightChannels::register`) |
| 2 | `DIRECTORY_CHANNEL` | `GetEpoch` directory serve/fetch (light-node bootstrap) | `DirFrame` `G`/`F`/`N` (`fp-p2p/src/directory/ingress.rs:148`, commonware-codec) | 128 (`DIRECTORY_QUOTA_PER_S`) | 256 | light `DirectoryClient` → full node's refreshing `DirectoryServer` (replies `Recipients::One`) | `engine/channels.rs` (`NodeChannels::register_all`, `LightChannels::register`) |
| 5 | `FS_VOTE_CHANNEL` | Simplex votes — unified FS plane | commonware-internal (Simplex vote types) | 128 (`VOTE_QUOTA_PER_S`) | 256 | Simplex engine ↔ Simplex engine on every full node (`Recipients::All`) | `engine/channels.rs`; drained on light (`drain_fs_plane`) |
| 6 | `FS_CERT_CHANNEL` | Simplex certificates | commonware-internal | 128 (`CERT_QUOTA_PER_S`) | 256 | same | `engine/channels.rs`; drained on light |
| 7 | `FS_RESOLVER_CHANNEL` | Simplex resolver (catch-up fetch) | commonware-internal | 128 (`RESOLVER_QUOTA_PER_S`) | 256 | Simplex resolver ↔ peers drawn from the p2p oracle `Provider` | `engine/channels.rs`; drained on light |
| 8 | `FS_BACKFILL_CHANNEL` | Marshal block backfill (ancestry repair) | commonware-internal (marshal resolver) | 32 (`BACKFILL_QUOTA_PER_S`) | 256 | marshal resolver ↔ peers (consumed at `FsEngine::new` assembly, `Engine::start_fs_engine`) | `engine/channels.rs`; drained on light |
| 9 | `FS_BROADCAST_CHANNEL` | Buffered block broadcast (~1/block) | commonware-internal (buffered broadcast of `FsBlk`) | 16 (`BROADCAST_QUOTA_PER_S`) | 256 | leader's buffered-broadcast engine → all connected peers | `engine/channels.rs`; drained on light |
| 10 | `DKG_RESHARE_CHANNEL` | Recurring keyring rounds: epoch rollover + proactive reshare | DKG tag frames `P`/`V`/`A`/`L`/`Q`/`R` (same `DkgFrame` codec as channel 0) | 1,024 (`DKG_QUOTA_PER_S`) | 256 | committee ↔ committee; owned for the process lifetime by the keyring driver's `KeyringDkgChannel` (spawned by the engine, `engine/wiring.rs`; `keyring/driver.rs`) | `engine/channels.rs` (`NodeChannels::register_all`) |

Ids 3–4 are a historical gap: the pre-unification management plane used them;
they were retired by the unified-plane migration and never reused.

### The constantinople mapping (why five consensus channels are not a dedup smell)

The five `FS_*` channels (5–9) are the **Simplex + marshal transport of the
ONE unified FS plane** — one-to-one with constantinople's channel set
(PENDING/RECOVERED/RESOLVER ↔ vote/cert/resolver; BROADCASTER/MARSHAL ↔
broadcast/backfill). They are not dedup-specific: dedup has no consensus
identity of its own — `Claim`/`Seal`/`Evict` are generic `FsCommand`s inside
blocks, applied by every participant as ordinary state application. The
pre-unification `DEDUP_` prefix (and `DEDUP_NAMESPACE`) was renamed to `FS_*`
(and `FS_NAMESPACE`, `fp-types/src/lib.rs:22`) in Phase 2 under the
fresh-genesis freedom.

### Tag-letter reuse is namespace-scoped

The OPRF frames use `Q`(Evaluate) / `S`(Shards) / `C`(Combine) / `R`(Combined)
/ `E`(Failed) on channel 1; the DKG frames use `P`(dealer pub) / `V`(dealer
priv) / `A`(player ack) / `L`(signed log) / `Q`(fetch-by-digest request) /
`R`(fetch reply) on channels 0 and 10. `Q` and `R` appearing in both sets is
**not** accidental reuse: a tag byte is only ever interpreted by the reader of
its own channel (`EvalActor::run` for 1, `dkg_reader` for 0/10), so the letter
spaces are disjoint by construction.

### Quota and BACKLOG semantics (verified against commonware-p2p 2026.7.0)

What actually happens at the limits, per the `authenticated::lookup` peer
actor (`commonware-p2p-2026.7.0/src/authenticated/lookup/actors/peer/actor.rs`,
receive handler):

- **Quota exceeded** (per peer, per channel): the peer's receive loop
  `sleep`s until the rate limiter admits the frame — inbound from that one
  connection stalls (all channels of that peer, since one loop reads the
  connection). Backpressure at the transport, no drop.
- **BACKLOG full** (256 queued frames a registered channel's owner hasn't
  drained): the frame is **silently dropped** — not blocked, not a
  disconnect. The channel mailbox is an unreliable bounded mailbox whose
  overflow policy rejects (`UnreliablePolicy for Inbound` returns `false`,
  `.../lookup/channels.rs`), and the source comments the intent: "We
  intentionally drop messages when the application buffer is full rather
  than blocking" (blocking would also stall Ping processing and kill the
  connection).
- **Unregistered channel**: `Error::InvalidChannel` tears down the **whole
  connection**. This is why a light node registers channels 5–9 as no-op
  drain sinks (`drain_fs_plane`, `bin/src/engine/channels.rs`): Simplex/marshal emit to
  `Recipients::All`, which includes light peers, and a single stray vote
  frame would otherwise take the Evaluate link down at the vote rate,
  forever.

## 2. Internal mailboxes

Channel-primitive rule: production code uses `futures::channel::{mpsc,
oneshot}` (fp-p2p, bin) or `commonware_utils::channel::{mpsc, oneshot}`
(fp-consensus) — both run under the deterministic runtime. Never
`tokio::sync` (zero uses in the tree).

Every production mpsc construction site, keyed by site. "unbounded (…)" means
the bound is enforced elsewhere; the parenthetical is the real cap.

| construction site | message type | bound | overflow policy | producer | consumer |
|---|---|---|---|---|---|
| `fp-p2p/src/eval/actor.rs:173` (`EvalActor::start`) | `EvalMessage` (`eval/ingress.rs:58`) | unbounded | Deliberate: `install_generation` is one-shot and reliable — it must never be refused for capacity (`EvalMailbox::install_generation`, `eval/ingress.rs:138`); all other arms are idempotent/re-sent. Send to a dead actor is dropped. | `EvalMailbox` clones (lifecycle bridge, keyring driver) + `CombineHandle::combine` (`BeginRound`) | `EvalActor::run` (`eval/actor.rs:207`) |
| `fp-p2p/src/eval/ingress.rs:195` (`CombineHandle::combine`, per round) | `(PublicKey, Bytes)` shard frames | unbounded | Deliberate DoS stance: a bounded inbox would let one flooding peer evict honest shards below `need` — a liveness DoS. Growth is bounded by the round `timeout` and per-peer p2p quotas; junk dies at per-shard verify. Drop-based cleanup: round ends ⇒ receiver drops ⇒ actor reaps. | eval actor forwards inbound `S` by rid | `GatherRound::run` (`gather.rs`) on the caller's task |
| `fp-p2p/src/eval/actor.rs:362` (remote-`C` arm, per round) | `(PublicKey, Bytes)` | unbounded | Same rationale (the comment is written at this twin). | eval actor | `EvalActor::combine_round` task |
| `fp-p2p/src/eval/actor.rs:161` (erased-share feed, inside `EvalActor::start`; receiver returned to the caller) | `(epoch, node_id)` | unbounded | Fire-and-forget; volume is ≤ 1 event per `(epoch, node)` per process life. `node-light` and the tests drop the returned receiver (nothing to ack — sends into a closed channel are ignored). | eval actor (`apply_verdicts` erasures) | `DestructionAckForwarder` (`bin/src/engine/wiring.rs`) / dropped (light, tests) |
| `fp-p2p/src/client.rs:73` (`GatewayClient::start`) | `FrontdoorMessage::Combine` (`client.rs:25`) | unbounded | The serial actor is the effective bound: one round in flight, callers await their oneshot. | `GatewayClient::fingerprint_batch` | `gateway_client_actor` (`client.rs:86`) |
| `fp-p2p/src/directory/ingress.rs:319` (`DirectoryClient::start`) | `DirectoryMessage::Fetch` (`directory/ingress.rs:285`) | unbounded | Same: serial actor, one lookup at a time. | `DirectoryClient::fetch` | `DirectoryClient::client_actor` (`directory/ingress.rs:343`) |
| `fp-p2p/src/directory/ingress.rs:278` (`directory_refresh_channel`) | `EpochDirectory` snapshot | **bounded 4** (`REFRESH_CAPACITY`, `:255`) | `try_send`; on full the offer is refused and the caller re-offers on its next height ping (refreshes are idempotent-latest). The template mailbox. | the `DirectoryServerBridge`'s refresh feed (`bin/src/engine/wiring.rs`) | `DirectoryServer::run` (`directory/actor.rs:79`) |
| `fp-p2p/src/dkg/ceremony.rs:96-107` (`dkg_channels`, ×6) | typed `(PublicKey, msg)` per DKG message kind | unbounded | Out-of-phase buffering is the point: a phase-3 frame arriving during phase 2 waits in its channel instead of being dropped. Real cap lives upstream: p2p quota 1,024/s on channels 0/10 × the per-phase deadlines. | `dkg_reader` (`dkg/ceremony.rs:113`) demuxes on the decoded `DkgFrame` variant | the `Ceremony`'s phases (`dkg/phases.rs`) drain per phase |
| `fp-consensus/src/keyring/channel.rs:96` (set-inbox) | `UnboundedSender<ChannelMessage>` (round-inbox installs) | unbounded | ~1 message per round; rounds are strictly serialized by the driver. | `KeyringDkgChannel::round` (`keyring/channel.rs:104`) | `keyring_reader` (`keyring/channel.rs:47`) |
| `fp-consensus/src/keyring/channel.rs:108` (per-round inbox) | `ChannelMessage = (PublicKey, IoBuf)` | unbounded | Quota-bounded upstream (1,024/s); between rounds `current` is `None` and stray traffic is dropped at the reader. | `keyring_reader` forwards the live round's frames | `RoundReceiver` → the `Ceremony`'s inner reader |
| `fp-consensus/src/fs_store/ingress.rs:142` (`FsMailbox::channel`, from `FsStore::new`, `fs_store/actor.rs:79`) | `FsStoreMessage` (`fs_store/ingress.rs:67`) | unbounded (contract below) | Per-arm contract: client-facing `Claim`/`Seal` shed at `MAX_PENDING_COMMANDS = 4096` (`ingress.rs:59`) — the mempool is the real queue, `Busy` → `ResourceExhausted` at the gRPC seam; `Apply` is capped at 1 in flight by marshal's `MAX_PENDING_ACKS = 1` (`engine.rs:103`); internal `Submit`s are low-rate and never shed; queries are uncapped (each carries its own oneshot). | `FsMailbox` clones (gRPC `FsBackendAdapter`, keyring driver, lifecycle/directory bridges, agreement seam) + Simplex `Application` + marshal `Reporter` | `FsStore::run` (`fs_store/actor.rs:163`) |
| `fp-consensus/src/fs_store/applier.rs:71` (`ApplierMailbox::channel`) | `ApplierMessage` (`fs_store/applier.rs:30`) | unbounded | `Apply` is bound-1 by the marshal ack protocol (block `H+1` is never dispatched before `H` is acked durable); reads drain FIFO behind the in-flight apply. | `FsStore` front actor routes | `FsApplier::run` (`fs_store/applier.rs:143`) |
| `fp-consensus/src/engine.rs:399` (`to_front`/`from_applier`, built in `FsEngine::new`, handed to `FsStore::new`) | `ApplyDone` (`fs_store/applier.rs:48`) | unbounded | ≤ 1 outstanding, by the same ack protocol. | `FsApplier` after each durable block | `FsStore::run` (waiter replies + subscriber pings) |
| `fp-consensus/src/fs_store/actor.rs:238` (`FsStoreMessage::Subscribe` arm) | `u64` applied-height pings | **bounded 256** (`SUBSCRIBER_BUFFER`, `ingress.rs:64`) | `try_send_lossy`; a subscriber a full buffer behind is dropped from the list (`fs_store/actor.rs:260`) — lag ⇒ unsubscribe, never blocking the front actor. | `FsStore` on each `ApplyDone` | keyring driver, lifecycle bridge, directory refresh feed, DKG agreement poller |

Not in the table:

- **Oneshot reply slots** (~15 sites) — every request/response arm above
  carries a `oneshot::Sender` built at the call site (`FsMailbox` methods
  `fs_store/ingress.rs:149-261`, `EvalMessage::BeginRound` `eval/ingress.rs:196`,
  `GatewayClient` `client.rs:175`, `DirectoryClient` `directory/ingress.rs:334`).
  Bound 1 by construction; a dropped receiver means the caller cancelled and
  the reply is discarded (`send_lossy` / `let _ =`). The claim/seal waiter
  maps fan one result out to N waiters of the same command-id
  (`drain_waiters`, `fs_store/actor.rs:34`).
- **Commonware engine mailboxes** — `FsEngine::new` (`engine.rs:286`)
  configures the buffer/resolver/marshal/Simplex component mailboxes at
  `FsEngineTuning::mailbox_size` (default 1024, `engine.rs:139`); their
  overflow behavior is commonware-internal.

Phase 3 note — the one construction-site change in this registry: the
erased-share feed's `mpsc::unbounded()` moved from its former caller-side
sites (the two binaries / the fp-grpc wiring test) to a single
site inside `EvalActor::start`, which now returns the receiver as its third
tuple element. The construction site IS that row's identity, so its key
changed; every other cell of the row (payload, bound, policy,
producer/consumer roles) is unchanged.

## 3. The three flows

Every arrow is a p2p channel (§1), an internal mailbox (§2), or a synchronous
call inside one subsystem.

### OPRF evaluate (hot path): gRPC → gather → committee → combine

```mermaid
flowchart LR
  SRA["SRA client"] -->|"gRPC v1/v2 (one socket)"| SVC["ComputeService / FingerprintService"]
  SVC -->|"OprfBackend::fingerprint_batch (trait call)"| FD["frontdoor (DirectGateway)"]
  FD -->|"EvalMessage::BeginRound (mailbox)"| EV["eval actor (rid table, share ring)"]
  EV -->|"ch1 EVAL: Q frames to committee"| PEERS(("committee peers"))
  PEERS -->|"ch1 EVAL: S shards"| EV
  EV -->|"per-round inbox (unbounded, DoS rationale)"| G["gather: verify shards, Lagrange combine"]
  G -->|"oneshot reply"| FD --> SVC
```

The round's rid is allocated *inside* the actor and returned on the
`BeginRound` reply, so registered-before-fan-out is structural. The host's own
shard is produced in-process and injected into the round inbox (a
self-addressed p2p send is silently discarded). `DirectGateway` verifies every
combined σ against `PK_e` — the aggregator stays untrusted.

### Claim/Seal (consensus path): gRPC → FsStore → Simplex → FsApplier

```mermaid
flowchart LR
  SVC["v2 FingerprintService"] -->|"DedupBackend (fs_adapter)"| FH["FsMailbox"]
  FH -->|"Claim/Seal (shed at 4096 pending)"| FS["fs_store actor: mempool + waiters"]
  FS -->|"propose: block-budget policy"| SX["Simplex + marshal (ch5-9)"]
  SX -->|"finalized block + ack"| FS
  FS -->|"Apply (bound 1 via ack)"| AP["applier actor: sole FsState owner"]
  AP -->|"freezer put/get + atomic sync-before-ack"| DISK[("freezer + mgmt sidecar")]
  AP -->|"ApplyDone: outcomes + height"| FS
  FS -->|"oneshot replies + height pings (bounded 256, lag = dropped)"| SUBS["subscribers: keyring driver / directory server / lifecycle bridge / agreement poller"]
```

The mempool command-id (`sha256(encode(cmd))`) is the only dedup key for
in-flight commands — N identical submissions (e.g. every node's byte-identical
gen-0 `Finalize`) collapse to one. Everything downstream of finalization flows
through the applier's `ApplyDone`: sync waiters, height subscribers, and
thereby the keyring driver, directory refresh, and lifecycle verdicts — one
event, four consumer classes.

### Keyring lifecycle: heights → schedule → DKG round → generations

```mermaid
flowchart LR
  FS["fs_store height pings"] --> KD["keyring driver"]
  KD -->|"pure trigger math: rollover due? reshare due?"| KD
  KD -->|"KeyringDkgChannel round (ch10; ch0 at boot)"| DKG["Ceremony (DKG round)"]
  DKG -->|"agreement via DkgAgreement: FsCommand::AgreeQualifiedLogs"| FS
  KD -->|"GenerationSink: install_generation / install_view (EvalMailbox)"| EV["eval actor"]
  DIR["directory server"] -->|"ch2: GetEpoch"| LIGHT["light nodes: DirectoryClient -> light_sync -> own eval actor"]
```

Every trigger is a pure function of finalized height through the `TimeAnchor`
(never wall clock), so all nodes pick identical rounds in identical order;
round numbers are the packed `key_round(epoch, generation)` namespace. A share
generation exists in exactly one authority — the eval actor's ring, installed
only via the driver (reliably), verdict-gated by the directory's
`EpochStatus`; the pinned view rolls only after the crossover grace.
