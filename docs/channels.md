# Channel registry

Every channel in the system: the nine registered p2p channels, every internal
mailbox construction site (bound + overflow policy), and the three
communication flows they compose. Companion to `docs/actors.md` (the actor
convention and inventory). Line references are a snapshot of branch
`refactor/phase-1-registry-and-docs` (2026-08-03); symbols are the stable
anchor if lines drift.

Registry rule: **no new p2p channels.** A new wire payload is a new frame kind
on an existing channel, documented here.

## 1. P2P channels

Constants, quotas, `MAX_MSG` (1 MiB) and `BACKLOG` (256) all live in one block
in `crates/fp-types/src/lib.rs` (ids `:24-44`, framing `:47-49`, quotas
`:60-74`). Registration happens exactly twice: `node-full.rs`
(`start_node_peer`, `:336-348` — all nine) and `node-light.rs` (`:122-123`
Evaluate + directory, `:137-148` the five FS-plane drain sinks).

| id | const (`fp-types`) | purpose | payload / frame codec | quota (msgs/s/peer) | backlog | producer → consumer | registered |
|---|---|---|---|---|---|---|---|
| 0 | `DKG_CHANNEL` | Gen-0 boot DKG ceremonies (one serialized round per in-window epoch, D5) | DKG tag frames `P`/`V`/`A`/`L`/`Q`/`R` (`fp-p2p/src/dkg.rs:199-240`; 1-byte tag + commonware-codec payload, `frame()` at `dkg.rs:145`) | 1,024 (`DKG_QUOTA_PER_S`) | 256 | committee full nodes ↔ each other (dealers and players); the boot path owns the single registration through a `KeyringDkgChannel` (`node-full.rs:521`) handing `dkg_run` a fresh receiver per round | `node-full.rs:336` |
| 1 | `EVAL_CHANNEL` | OPRF `Evaluate` — the hot data plane | OPRF `Frame` `Q`/`S`/`C`/`R`/`E` (`fp-p2p/src/frame.rs:24-28`, commonware-codec; `C`/`R`/`E` remote-combine sub-protocol is test-support topology) | 10,000 (`EVAL_QUOTA_PER_S`) | 256 | every host's one Evaluate actor ↔ committee peers (`Q` fan-out, `S` shard replies) | `node-full.rs:341`, `node-light.rs:122` |
| 2 | `DIRECTORY_CHANNEL` | `GetEpoch` directory serve/fetch (light-node bootstrap) | `DirFrame` `G`/`F`/`N` (`fp-p2p/src/directory.rs:44-48`, commonware-codec) | 128 (`DIRECTORY_QUOTA_PER_S`) | 256 | light `DirectoryClient` → full node's refreshing directory server (replies `Recipients::One`) | `node-full.rs:342`, `node-light.rs:123` |
| 5 | `DEDUP_VOTE_CHANNEL` | Simplex votes — unified FS plane | commonware-internal (Simplex vote types) | 128 (`VOTE_QUOTA_PER_S`) | 256 | Simplex engine ↔ Simplex engine on every full node (`Recipients::All`) | `node-full.rs:344`; drained `node-light.rs:144` |
| 6 | `DEDUP_CERT_CHANNEL` | Simplex certificates | commonware-internal | 128 (`CERT_QUOTA_PER_S`) | 256 | same | `node-full.rs:345`; drained on light |
| 7 | `DEDUP_RESOLVER_CHANNEL` | Simplex resolver (catch-up fetch) | commonware-internal | 128 (`RESOLVER_QUOTA_PER_S`) | 256 | Simplex resolver ↔ peers drawn from the p2p oracle `Provider` | `node-full.rs:346`; drained on light |
| 8 | `DEDUP_BACKFILL_CHANNEL` | Marshal block backfill (ancestry repair) | commonware-internal (marshal resolver) | 32 (`BACKFILL_QUOTA_PER_S`) | 256 | marshal resolver ↔ peers (consumed at `FsEngine::new` assembly, `node-full.rs:413`) | `node-full.rs:347`; drained on light |
| 9 | `DEDUP_BROADCAST_CHANNEL` | Buffered block broadcast (~1/block) | commonware-internal (buffered broadcast of `FsBlk`) | 16 (`BROADCAST_QUOTA_PER_S`) | 256 | leader's buffered-broadcast engine → all connected peers | `node-full.rs:348`; drained on light |
| 10 | `DKG_RESHARE_CHANNEL` | Recurring keyring rounds: epoch rollover + proactive reshare | DKG tag frames `P`/`V`/`A`/`L`/`Q`/`R` (same codec as channel 0) | 1,024 (`DKG_QUOTA_PER_S`) | 256 | committee ↔ committee; owned for the process lifetime by the keyring driver's `KeyringDkgChannel` (`node-full.rs:226`, `keyring.rs:149`) | `node-full.rs:340` |

Ids 3–4 are a historical gap: the pre-unification management plane used them;
they were retired by the unified-plane migration and never reused.

### The constantinople mapping (why five consensus channels are not a dedup smell)

The five `DEDUP_*` channels (5–9) are the **Simplex + marshal transport of the
ONE unified FS plane** — one-to-one with constantinople's channel set
(PENDING/RECOVERED/RESOLVER ↔ vote/cert/resolver; BROADCASTER/MARSHAL ↔
broadcast/backfill). They are not dedup-specific: dedup has no consensus
identity of its own — `Claim`/`Seal`/`Evict` are generic `FsCommand`s inside
blocks, applied by every participant as ordinary state application. The
`DEDUP_` prefix (and `DEDUP_NAMESPACE`, `fp-types/src/lib.rs:19`) is a
pre-unification name the constants still carry; the rustdoc already says
"Unified FS".

### Tag-letter reuse is namespace-scoped

The OPRF frames use `Q`(Evaluate) / `S`(Shards) / `C`(Combine) / `R`(Combined)
/ `E`(Failed) on channel 1; the DKG frames use `P`(dealer pub) / `V`(dealer
priv) / `A`(player ack) / `L`(signed log) / `Q`(fetch-by-digest request) /
`R`(fetch reply) on channels 0 and 10. `Q` and `R` appearing in both sets is
**not** accidental reuse: a tag byte is only ever interpreted by the reader of
its own channel (`eval_serve` for 1, `dkg_reader` for 0/10), so the letter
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
  connection**. This is why `node-light` registers channels 5–9 as no-op
  drain sinks (`node-light.rs:137-148`): Simplex/marshal emit to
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
| `fp-p2p/src/eval.rs:465` (`eval_spawn`) | `EvalControl` (`eval.rs:74`) | unbounded | Deliberate: `install_generation` is one-shot and reliable — it must never be refused for capacity (`EvalMailbox::install_generation`, `eval.rs:506`); all other arms are idempotent/re-sent. Send to a dead actor is dropped. | `EvalMailbox` clones (lifecycle bridge, keyring driver) + `CombineHandle::combine` (`BeginRound`) | `eval_serve` actor (`eval.rs:185`) |
| `fp-p2p/src/eval.rs:563` (`CombineHandle::combine`, per round) | `(PublicKey, Bytes)` shard frames | unbounded | Deliberate DoS stance: a bounded inbox would let one flooding peer evict honest shards below `need` — a liveness DoS. Growth is bounded by the round `timeout` and per-peer p2p quotas; junk dies at per-shard verify. Drop-based cleanup: round ends ⇒ receiver drops ⇒ actor reaps. | eval actor forwards inbound `S` by rid | `gather` on the caller's task |
| `fp-p2p/src/eval.rs:339` (remote-`C` arm, per round) | `(PublicKey, Bytes)` | unbounded | Same rationale (the comment is written at this twin). | eval actor | `combine_round` task |
| `bin/src/bin/node-full.rs:725`, `bin/src/bin/node-light.rs:197` (erased-share feed) | `(epoch, node_id)` | unbounded | Fire-and-forget; volume is ≤ 1 event per `(epoch, node)` per process life. Light node drops the receiver (nothing to ack). | eval actor (`apply_verdicts` erasures) | `destruction_ack` forwarder (`node-full.rs:756`) / dropped (light) |
| `fp-p2p/src/client.rs:67` (`GatewayClient::start`) | `CombineRequest` tuple (`client.rs:25`) | unbounded | The serial actor is the effective bound: one round in flight, callers await their oneshot. | `GatewayClient::fingerprint_batch` | `gateway_client_actor` (`client.rs:80`) |
| `fp-p2p/src/directory.rs:393` (`DirectoryClient::start`) | `FetchRequest` tuple (`directory.rs:365`) | unbounded | Same: serial actor, one lookup at a time. | `DirectoryClient::fetch` | `directory_client_actor` (`directory.rs:418`) |
| `fp-p2p/src/directory.rs:288` (`directory_refresh_channel`) | `EpochDirectory` snapshot | **bounded 4** (`REFRESH_CAPACITY`, `:265`) | `try_send`; on full the offer is refused and the caller re-offers on its next height ping (refreshes are idempotent-latest). The template mailbox. | node-full's refresh feed (`node-full.rs:649`) | `directory_serve_refreshing` (`directory.rs:325`) |
| `fp-p2p/src/dkg.rs:184-189` (`dkg_channels`, ×6) | typed `(PublicKey, msg)` per DKG message kind | unbounded | Out-of-phase buffering is the point: a phase-3 frame arriving during phase 2 waits in its channel instead of being dropped. Real cap lives upstream: p2p quota 1,024/s on channels 0/10 × the per-phase deadlines. | `dkg_reader` (`dkg.rs:199`) demuxes by tag | `dkg_run`'s phases drain per phase |
| `fp-consensus/src/keyring.rs:166` (set-inbox) | `UnboundedSender<ChannelMessage>` (round-inbox installs) | unbounded | ~1 message per round; rounds are strictly serialized by the driver. | `KeyringDkgChannel::round` (`keyring.rs:174`) | `keyring_reader` (`keyring.rs:117`) |
| `fp-consensus/src/keyring.rs:178` (per-round inbox) | `ChannelMessage = (PublicKey, IoBuf)` | unbounded | Quota-bounded upstream (1,024/s); between rounds `current` is `None` and stray traffic is dropped at the reader. | `keyring_reader` forwards the live round's frames | `RoundReceiver` → `dkg_run`'s inner reader |
| `fp-consensus/src/marshal.rs:755` (`FsStore::new`) | `StoreMessage` (`marshal.rs:259`) | unbounded (contract below) | Per-arm contract: client-facing `Claim`/`Seal` shed at `MAX_PENDING_COMMANDS = 4096` (`:198`) — the mempool is the real queue, `Busy` → `ResourceExhausted` at the gRPC seam; `Apply` is capped at 1 in flight by marshal's `MAX_PENDING_ACKS = 1` (`:235`); internal `Submit`s are low-rate and never shed; queries are uncapped (each carries its own oneshot). | `FsHandle` clones (gRPC `FsBackendAdapter`, keyring driver, lifecycle/directory bridges, agreement seam) + Simplex `Application` + marshal `Reporter` | `FsStore::run` (`marshal.rs:881`) |
| `fp-consensus/src/marshal.rs:544` (`ApplierMailbox::channel`) | `ApplierMsg` (`marshal.rs:503`) | unbounded | `Apply` is bound-1 by the marshal ack protocol (block `H+1` is never dispatched before `H` is acked durable); reads drain FIFO behind the in-flight apply. | `FsStore` front actor routes | `FsApplier::run` (`marshal.rs:604`) |
| `fp-consensus/src/marshal.rs:760` (`to_front`/`from_applier`) | `ApplyDone` (`marshal.rs:521`) | unbounded | ≤ 1 outstanding, by the same ack protocol. | `FsApplier` after each durable block | `FsStore::run` (waiter replies + subscriber pings) |
| `fp-consensus/src/marshal.rs:960` (`StoreMessage::Subscribe` arm) | `u64` applied-height pings | **bounded 256** (`SUBSCRIBER_BUFFER`, `:203`) | `try_send_lossy`; a subscriber a full buffer behind is dropped from the list (`marshal.rs:982`) — lag ⇒ unsubscribe, never blocking the front actor. | `FsStore` on each `ApplyDone` | keyring driver, lifecycle bridge, directory refresh feed, DKG agreement poller |

Not in the table:

- **Oneshot reply slots** (~15 sites) — every request/response arm above
  carries a `oneshot::Sender` built at the call site (`FsHandle` methods
  `marshal.rs:316-441`, `EvalControl::BeginRound` `eval.rs:564`,
  `GatewayClient` `client.rs:169`, `DirectoryClient` `directory.rs:408`).
  Bound 1 by construction; a dropped receiver means the caller cancelled and
  the reply is discarded (`send_lossy` / `let _ =`). The claim/seal waiter
  maps fan one result out to N waiters of the same command-id
  (`drain_waiters`, `marshal.rs`).
- **Commonware engine mailboxes** — `FsEngine::new` (`marshal.rs:1051`)
  configures the buffer/resolver/marshal/Simplex component mailboxes at
  `ENGINE_MAILBOX_SIZE = 1024` (`marshal.rs:209`); their overflow behavior is
  commonware-internal.

## 3. The three flows

Every arrow is a p2p channel (§1), an internal mailbox (§2), or a synchronous
call inside one subsystem.

### OPRF evaluate (hot path): gRPC → gather → committee → combine

```mermaid
flowchart LR
  SRA["SRA client"] -->|"gRPC v1/v2 (one socket)"| SVC["ComputeService / FingerprintService"]
  SVC -->|"OprfBackend::fingerprint_batch (trait call)"| FD["frontdoor (DirectGateway)"]
  FD -->|"EvalControl::BeginRound (mailbox)"| EV["eval actor (rid table, share ring)"]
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
  SVC["v2 FingerprintService"] -->|"DedupBackend (fs_adapter)"| FH["FsHandle (mailbox)"]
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
  KD -->|"KeyringDkgChannel round (ch10; ch0 at boot)"| DKG["dkg_run ceremony"]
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
