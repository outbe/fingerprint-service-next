# Consensus time: block timestamps replace the height→time proxy

Status: SETTLED design — all open questions resolved (§11); implementation
not started.

## 1. Problem

All calendar-driven behavior in the FS plane — key-epoch rollover, directory
status (Pending/Live/Expired), dedup bucket eviction, share erasure (S4) — is
driven by a "day" number that is currently **derived from finalized height**,
not from time:

```rust
// crates/fp-state/src/dedup/window.rs
current_secs(height) = height * block_interval_secs   // block_interval_secs = 1 (config)
current_day(height)  = current_secs(height) / 86_400
```

This makes every trigger a pure function of the finalized chain (good — no
wall clock enters state transitions), but the mapping is a **fixed-rate proxy**
that is wrong whenever real block production deviates from
`block_interval_secs`:

- Block production is not paced to 1 block/s. Idle heartbeat blocks are paced
  at 700 ms (`fs_store/policy.rs::IDLE_PACE_INTERVAL`), so an idle chain runs
  its calendar ~1.43× fast. A loaded chain finalizes as fast as consensus
  allows and runs the calendar faster still; a stalled chain runs it slow.
- Consequence: an epoch effectively has a **height budget** (604 800 heights at
  the 1 s default). A fast chain burns through it early — epochs rotate, keys
  expire, and buckets evict long before 7 real days have passed. A slow chain
  holds keys past their intended calendar window.
- A second wart: consensus day-math never reads `genesis_secs` (day 0 is height
  0), while the gRPC boundary computes the client-visible epoch as
  `(settlement_secs − genesis_secs) / EPOCH_LEN_SECS`. Two epoch clocks, glued
  together only by the assumption that the chain produces exactly 1 block/s
  starting exactly at `genesis_secs`.

## 2. Design in one paragraph

Put a **timestamp in every block**, stamped by the leader and validated by
verifiers (monotone, bounded ahead-drift). The timestamp of the block being
applied **is** consensus time: `now_secs = block.timestamp`,
`current_day = (now_secs − genesis_secs) / 86_400`. (That index stays internal, and no
client is ever told consensus time: a seal states no day (RFC-0019), and the network's
`YYYYMMDD` day of an instant, `fp_canonical::worldwide_day(now_secs)`, appears only as an
epoch directory entry's `start_wwd`.) Everything downstream is
unchanged in shape — the existing reaction chain already does exactly what we
want, it just reads a better clock:

```
loop 1: consensus finalizes blocks (leader stamps timestamp, quorum verifies it)
   └─► loop 2: on each finalized block, the keyring driver re-evaluates
              rollover_due / reshare_due against the block's day
              → runs DKG round → records FsCommand::Finalize through consensus
   └─► loop 3: on each applied block, evict_expired(block.timestamp) drops
              claim/seal buckets whose retention window closed; the lifecycle
              bridge derives Pending→Live→Expired and drives share erasure
```

The invariant *"time is a deterministic function of the finalized chain, never
of a node's local clock"* is preserved: the timestamp is **in** the block, so
every honest node derives the identical day from the identical chain. What
changes is that the chain's clock now tracks real time regardless of block
rate.

## 3. The block timestamp

### 3.1 Field

`FsBlock` (`crates/fp-consensus/src/block.rs:27-38`) gains one field:

```rust
pub struct FsBlock<S, D, C> {
    pub context: C,
    pub parent: D,
    pub height: Height,
    pub timestamp_secs: u64,     // NEW — Unix seconds, leader-stamped
    pub commands: Vec<FsCommand<S>>,
    digest: D,                   // now binds timestamp_secs too
}
```

- Unit: whole seconds. All consumers operate at day granularity; sub-second
  resolution buys nothing and invites false precision.
- Folded into `compute_digest` and the codec (canonical position: after
  `height`, before `commands`).

### 3.2 Stamping rule (leader, in `FsStore::build`)

```
timestamp_secs = max(parent.timestamp_secs, clock.current().unix_secs)
```

The build path already holds a clock (`fs_store/actor.rs:50-51`). `max` with
the parent guarantees monotone non-decreasing time by construction on the
honest path.

### 3.3 Verification rule (all verifiers, in `Deferred::verify`)

A proposal is valid only if:

1. `timestamp_secs >= parent.timestamp_secs` (monotone **non-decreasing** —
   deliberately not strictly increasing: consecutive blocks may share a
   second, so second granularity puts no ceiling on block rate. Ordering
   comes from height/parent linkage, never from the timestamp; a
   strict-increase rule would cap proposals at 1 block/s or force leaders to
   stamp ahead of their clock), and
2. `timestamp_secs <= local_clock + MAX_AHEAD_DRIFT_SECS`
   (**decided**: 5 s ≈ 2× the Simplex `certification_timeout`; assumes
   NTP-disciplined validator clocks — a host skewed ahead by more than ~5 s
   will start rejecting honest proposals).

No lower bound against the verifier's wall clock: a lagging timestamp
(`ts = parent.ts`, clock "frozen" by a lazy or Byzantine leader) is always
valid and is corrected by the next honest leader's `max(parent, now)`. An
explicit lower bound would let a node with a fast local clock veto honest
proposals — a liveness risk for no gain.

Note: `verify()` is structural-only today
(`docs/unified-plane-architecture.md:337`); rule 2 is the first *semantic*
verification and the first place a verifier's wall clock is consulted. It is
consulted only to bound the leader, never to compute state.

### 3.4 Adversarial bounds

With quorum `2f+1` of `3f+1` verifying rule 2 against their own clocks:

- **Forward bias**: a Byzantine leader can stamp at most
  `honest_wall + δ + skew` (δ = `MAX_AHEAD_DRIFT_SECS`, skew = honest clock
  dispersion, NTP-order). Anything beyond that cannot finalize: a 2f+1 quorum
  contains ≥ f+1 honest verifiers, each enforcing rule 2 against its own
  clock, so the proposal is rejected — and Simplex treats verification failure
  as immediate timeout expiry (instant `nullify(v)`, no 2 s wait), so the view
  passes to the next leader within a network round-trip. Repeatedly silent
  leaders are skipped even faster (`t_l = 0` after `r` inactive views). The bias does **not compound**: every block is re-bounded against
  verifiers' live wall clocks, so consensus time can never run more than
  `δ + skew` ahead of real time — vs. the current design where an idle chain
  runs 43 % fast *forever*. Nor can an ahead-stamped block that *does* land
  (within δ) wedge the chain: rule 1 is `>=`, so subsequent honest leaders
  stamp `max(parent_ts, now) = parent_ts` and keep proposing — the calendar
  plateaus for a few seconds until real time catches up, while blocks flow
  normally.
- **Stalling**: a Byzantine leader can freeze time for its own views only;
  Simplex leader rotation hands the next view to an honest leader who
  re-anchors to real time. Sustained lag requires a sustained Byzantine leader
  streak.
- **Regression**: impossible — rule 1 is verified by quorum, so
  `evict_expired` (monotone in its clock) can never see time move backwards
  and re-open a dropped bucket. This is the invariant that makes
  timestamp-driven eviction safe (flagged in the exploration of
  `dedup/state.rs:1040-1060`).

Day-granularity consumers make these bounds comfortable: a 5-second bias is
noise against 7-day epochs and 21-day retention windows.

### 3.5 Genesis

- `genesis_secs` (config, already exists) becomes the epoch-0 anchor for
  **both** boundaries: consensus day = `(ts − genesis_secs) / 86_400`, and the
  gRPC settlement mapping keeps its existing
  `epoch_of(settlement_secs, genesis_secs)`. One clock, one formula — the
  "consensus never reads `genesis_secs`" split disappears.
- Additional verify rule at genesis: `timestamp_secs >= genesis_secs`
  (combined with rule 1 this holds for every descendant; day math still
  saturates defensively).

## 4. What changes, module by module

| Site | Today | After |
|---|---|---|
| `TimeAnchor` (`window.rs:19-43`) | `current_day(height)` = `height × interval / 86400` | Deleted (or reduced to `day_of(ts, genesis_secs)`); callers pass the block timestamp |
| Keyring driver ping (`keyring/driver.rs:362-532`) | Ping carries applied height; `day = anchor.current_day(height)` | Ping carries `(height, timestamp_secs)`; `day = day_of(ts)`. `rollover_due` / window pruning unchanged in form |
| Rollover origin (`schedule.rs:17-19`) | `first_height_of_day(anchor, day)` — inverse of the proxy | Deleted. `EpochChain.origin_height` := the height of the finalized block whose day first crossed the threshold — chain-deterministic, identical on every node, no inverse needed |
| Reshare cadence (`schedule.rs:32-34`) | `(height − origin) / reshare_interval_blocks` | **Unchanged** — reshare is a cadence ("every R blocks of activity"), not a calendar event. Stays height-based |
| Eviction (`applier.rs:239` → `state.rs:1040-1060`) | `evict_expired(height)` | `evict_expired(block.timestamp_secs)`; `is_expired` / `bucket_expires_day` unchanged in form |
| Claim/seal apply (`state.rs:861, 972, 1008, 1028`) | `current_day` from height | from the applying block's timestamp |
| Directory status / lifecycle bridge (`wiring.rs:915-943`) | `epoch_statuses(day-from-height)` | `epoch_statuses(day-from-ts)`; `derive_status` unchanged |
| `crossover_grace` (`wiring.rs:83-88, 640-644`) | Derived from the anchor, clamped `[1 s, 10 s]` to survive compressed anchors | A plain real-seconds constant; the clamp hack dies |
| Config: `dedup.block_interval_secs` | Feeds the anchor | **Removed.** No remaining role (idle pace is a code constant) |
| Config: `dedup.blocks_per_epoch` / `FixedEpocher` | Consensus-epoch partitioning | **Untouched** here; per-epoch rotation landed separately (`unified-plane-architecture.md` step 7, `fp-consensus/src/rotation.rs`); unrelated to key epochs |
| gRPC boundary (`fp-grpc/convert.rs`, `service.rs`, `compute.rs`) | `epoch_of(settlement, genesis_secs)` | **Unchanged** — and now provably consistent with the consensus clock |

## 5. Ordering within one applied block

For a single finalized block, apply order is (unchanged, now with one clock):

1. `state.apply_block(cmds, height)` — claims/seals validated against
   `day_of(block.ts)`.
2. `state.evict_expired(block.ts)` — drop buckets whose window closed *as of
   this block*.
3. Sync, ack, then the applied-height ping fans out → keyring driver
   (rollover/reshare) and lifecycle bridge (status, share erasure).

A rollover triggered by block *N* lands as `FsCommand::Finalize` in some later
block *N+k*; promotion to Live is then derived from *that* block's day. This
is exactly today's two-step (trigger → consensus-recorded Finalize → derived
status) and needs no change.

### 5.1 The rotation pipeline (unchanged, for reference)

Epoch rotation is already a prepare-ahead pipeline (same shape as Ethereum's
current/next-epoch mechanic); the design only swaps its clock:

1. **Prepare during the current epoch.** `rollover_due` fires
   `rollover_lead_days` (default 2) before epoch e+1's window opens, while
   epoch e is fully live. The driver runs the DKG for (e+1, gen 0).
2. **The chain carries the next epoch.** The DKG outcome is recorded through
   consensus as `FsCommand::Finalize { epoch, opens_day, expires_day, … }`,
   so the replicated directory holds current *and* next epoch records.
3. **The switch is free.** Status is derived, never transitioned:
   `day < opens → Pending`, `opens ≤ day ≤ expires → Live`, else `Expired`
   (`management/directory.rs:387-393`). At the boundary the Pending record
   simply reads as Live — no handoff protocol. `next_epoch` was already
   bumped, so e+2's preparation becomes due 2 days before its window: a
   continuous pipeline.
4. **Lead = retry budget.** Unlike Ethereum's next-epoch info (a pure local
   function of the RANDAO seed), the next epoch here is a threshold DKG — a
   multi-round network protocol that can fail a round. The driver retries on
   subsequent pings; the lead window exists so e+1 is Live long before it
   opens.

The clock swap fixes this pipeline's one weakness: today the lead is 2 days
of *height-math*, which a fast chain compresses into far less real
preparation/retry time. With block timestamps the lead is 2 real days
regardless of block rate.

## 6. Liveness coupling: time halts when the chain halts

If consensus stops finalizing, consensus time freezes: no rollover, no
eviction, no share erasure. This is mostly the right behavior (a halted chain
mutates no state, so nothing *new* outlives its window), with one exception
worth an explicit decision:

- **S4 share erasure** is a compliance action on local disk. Under the current
  design it is driven by lifecycle-bridge pings, so a long chain halt delays
  erasure of shares whose calendar window has genuinely closed.

**Decided: add a local wall-clock backstop for erasure only.** Disk deletion
is not a state transition, so consulting the wall clock there does not break
determinism. Design:

- Each installed epoch gets a real-time erasure deadline computable from its
  finalized directory record:
  `wall_deadline(e) = genesis_secs + (expires_day(e) + 1) × 86_400 + BACKSTOP_MARGIN`
  (margin ≈ 1 h — vastly larger than δ + clock skew).
- Every node arms a local timer per epoch. If the share material still exists
  on disk at `wall_deadline` (chain halted, node partitioned), the node erases
  it through the same disk-before-memory path (`boot::Expiry`), without
  waiting for a lifecycle ping.
- **Safety argument** (why the backstop can never destroy a share the chain
  still considers live): consensus time is bounded by `wall + δ + skew`
  (§3.4), and on resume the first finalized block stamps
  `max(parent_ts, now)` — real current time, which at that point is already
  past the deadline. So a resumed chain *necessarily* reads the epoch as
  Expired; there is no schedule on which consensus still wants the erased
  share. With `BACKSTOP_MARGIN ≫ δ + skew`, wall-triggered erasure is always
  behind (never ahead of) the epoch's true calendar expiry.
- A node with a pathologically fast local clock could erase early — that
  degrades only that node for that epoch (it can no longer serve it); the
  threshold quorum is unaffected, and the same NTP assumption already
  underpins verify rule 2.
- The consensus-driven verdict/`DestructionAck` flow is unchanged — the
  backstop guarantees only the *disk* material's calendar bound; erasure is
  idempotent, so the normal lifecycle simply catches up on resume.

The idle-pace heartbeat (700 ms empty blocks while consensus is live)
guarantees the clock keeps ticking on a quiet-but-healthy network, so
"chain live but no transactions" never stalls the calendar.

## 7. Bounding future-dated claims

With the consensus clock trustworthy, a claim's `fs_epoch` is bounded from
above at apply (the gap where a future-dated claim could outlive its seal
bucket is closed):

```
reject claim unless fs_epoch <= epoch_of(block day) + FUTURE_EPOCH_SLACK   // slack: 1
```

`DedupError::ClaimEpochFuture`, checked beside `ClaimEpochExpired` in
`apply_claim_batch`; the one-epoch slack covers a settlement landing just past
an epoch boundary a hair before the chain's clock crosses it.

Both bounds are one pure function, `fp_state::dedup::claim_refusal(fs_epoch, day)`,
and they are per epoch: a `ClaimBatch` names one epoch, so a refusal rejects that
command whole and nothing else. The front door answers it per record
(`ComputeBatchFingerprintResponse.ItemFingerprint.refusal`): before an epoch's OPRF
round it asks the same function against the last applied block's day
(`FsMailbox::claim_refusal`). That day lags the applying block's, so only an
*expired* verdict is final there; an *ahead* verdict answers the epoch's items
only when the committee holds no key for it, and otherwise the epoch is claimed
and the apply decides. A refusal the apply itself returns — a later block, whose
day crossed the bound — is answered the same way. The page's other epochs are
claimed normally.

A node has no applied day between starting and the first block it applies
(the applier keeps none across a restart), and in that window the read cannot
tell a claimable epoch from an erased one. It says so —
`ClaimCheck::NoAppliedDay`, through `fp_state::dedup::claim_check` — rather
than reporting the epoch claimable, and the front door answers the page
`UNAVAILABLE` (`ConsensusClockUnavailableError`) before any OPRF round. Going
on to the OPRF instead would turn a claim into an erased epoch into
`KeyUnavailable` (`FAILED_PRECONDITION`), which a producer treats as final. The
window closes with the first block the node applies — on a live network, within
about one idle-pace heartbeat (§6).

## 8. Testing strategy (replacing the compressed anchor)

Today's tests compress the *mapping* (`block_interval_secs = 7200` → 12
blocks/day) while block production stays real-time. That lever dies with the
anchor. Replacements, by test tier:

- **Deterministic library tests** (`rollover_live.rs`, `boot_live.rs`, unit
  tests): the commonware deterministic runtime owns the clock, and the leader
  stamps from that clock. Tests advance simulated time directly — days pass
  in simulated seconds, block *timestamps* jump while block *production* is
  scheduler-driven. Strictly cleaner than the compressed anchor: the ratio
  between block rate and calendar rate is no longer load-bearing, which is the
  entire point of the design.
- **Multiprocess e2e** (`multiprocess.rs` rollover gate, real processes, real
  clocks): real time cannot be compressed, so compress the *calendar* instead:
  make `EPOCH_LEN_SECS` a config-overridable parameter
  (`dedup.epoch_len_secs`, default 604 800, test harness sets e.g. 60–120 s).
  It must be threaded consistently to both the window math and the
  `fp-canonical::epoch_of` boundary (it already takes `genesis_secs` the same
  way). `WINDOW_DAYS`-derived margins scale with it.
- The `MAX_AHEAD_DRIFT_SECS` verify bound needs one dedicated test: a leader
  stamping too far ahead is rejected; stamping `parent.ts` (frozen) is
  accepted and healed by the next proposal.

## 9. Rollout

**Clean start — decided.** No migration path, no mixed-version chain support.
Adding `timestamp_secs` to `FsBlock` changes the digest preimage and the
codec; the pinned block golden vectors (`block.rs:151-174`) are simply
re-pinned to the new layout, and deployments start from a fresh genesis.

- Config: `block_interval_secs` removed; `epoch_len_secs` added (default
  604 800 preserves current semantics); `genesis_secs` gains its consensus
  role (operators must set it to the real launch time — it is no longer
  gRPC-only).
- **Calendar config is consensus-binding, gated at join.** `epoch_len_secs`
  is open config, but a node running a divergent value (or `genesis_secs`)
  must never participate: fold the calendar parameters
  (`genesis_secs`, `epoch_len_secs`, `MAX_AHEAD_DRIFT_SECS`) into the genesis
  digest / handshake namespace, so a mismatched node fails the consensus
  handshake at announce time and is rejected outright — rather than joining
  and diverging silently at the first rollover or eviction. The clean start
  makes this free to introduce.
- Docs to update on acceptance (source-artifact fixes, per docs policy):
  `unified-plane-architecture.md` invariant "time is height-driven
  (TimeAnchor)" → "time is block-timestamp-driven"; `channels.md:219-224`
  same; `default.conf` §dedup; `HANDOFF.md` compressed-clock notes.

## 10. Rejected alternatives

- **Pace block production to `block_interval_secs`** (make the proxy true):
  caps throughput at 1 block/s and couples consensus latency to the calendar —
  backwards. The calendar should not constrain the chain.
- **Finer-grained interval (`block_interval_millis`)**: changes the unit of
  the proxy, not the model. The mapping is open-loop — it predicts elapsed
  time from block count at an assumed fixed rate, and the real rate varies
  (700 ms idle pace, near-zero pacing under load, 2 s view timeouts under
  faults). Any constant is correct at exactly one operating point, and the
  error *integrates* with no correction: a 5 % average mismatch drifts the
  calendar ~1 day over the 21-day retention window. `millis = 700` would fix
  the idle case only; a loaded chain still runs the calendar 2–7× fast. The
  block timestamp is the closed-loop fix: each block carries elapsed time,
  re-anchored to real clocks every proposal, so drift is bounded (~5 s)
  regardless of block rate.
- **Recalibrate the anchor periodically** (e.g. checkpoint height↔wall-time
  pairs): keeps two clocks and adds a calibration protocol; strictly more
  machinery than carrying 8 bytes per block.
- **Median-of-votes time (Tendermint-style BFT time)**: stronger bias bounds
  (median of 2f+1 clocks vs. leader-stamp-with-cap), but requires threading
  per-vote timestamps through Simplex certificates — an invasive change to
  vendored commonware types. Leader-stamp + quorum-verified drift cap gives
  day-granularity consumers everything they need at ~zero protocol cost.
  Revisit only if a future consumer needs sub-minute honesty.

## 11. Resolved decisions

1. `MAX_AHEAD_DRIFT_SECS = 5` — **confirmed** (§3.3). Validator hosts are
   assumed NTP-disciplined; a clock more than ~5 s fast rejects honest
   proposals.
2. The applied-height ping **carries the timestamp** — `(height,
   timestamp_secs)` — so the keyring driver and lifecycle bridge never
   re-read the block (§4).
3. `epoch_len_secs` is **open config, consensus-gated**: folded into the
   genesis digest / handshake namespace so a node with a divergent calendar
   configuration is rejected at announce/join, never admitted to diverge
   later (§9).
4. S4 erasure gets a **local wall-clock backstop now**, designed in §6
   (per-epoch real-time deadline, disk-before-memory path, margin ≫ drift
   bound; safe because a resumed chain necessarily reads the epoch Expired).
