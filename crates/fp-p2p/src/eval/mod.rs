//! The **Evaluate-channel actor** — ONE p2p identity per host, one actor on it.
//!
//! The actor owns the host's single `EVAL` receiver and serves every role on it: it answers a
//! peer's `"Q"` and a peer's `"H"` (the seal-handle signature — same share, same channel, same
//! quota; one message per seal), routes inbound `"S"` to the round that asked for them, runs a
//! peer's remote `"C"`, and gathers this host's own rounds.
//!
//! **`"Q"` vs `"H"`.** They are the same threshold math on the same key: a shard is `[s_i]·P`.
//! What differs is who picks `P`. The OPRF must let the caller pick it (that is what makes it
//! oblivious); the seal must not, or the seal path would be an oracle for signatures over
//! arbitrary points. So `"H"` carries neither a point nor a message but the batch CURSOR: each
//! node looks it up in its own finalized seal state ([`SealLookup`]), rebuilds the handle
//! message from the record it finds, and hashes THAT under
//! [`FpSuite::DST_SEAL`](fp_core::FpSuite::DST_SEAL) — a domain used for nothing else, which
//! is why one epoch key `k_e` can safely serve both. A peer can therefore obtain a partial
//! only over a statement this node's own state establishes; no record, no reply.
//!
//! **Why one actor is forced, not chosen.** `commonware_p2p::Receiver::recv` takes `&mut self`
//! and `Receiver` is not `Clone`, while `Sender` is — so a channel has exactly one possible
//! reader. One identity ⇒ one receiver ⇒ one loop.
//!
//! **The in-process self-shard.** The host *is* a committee member of the rounds it gathers,
//! and a p2p send addressed to oneself is silently discarded (this host is never in the
//! router's connections map, yet `Sender::send` still reports it accepted). So a round's own
//! shard is produced in-process and injected into the round's inbox — see
//! [`RoundStart::local`] and [`GatherRound`](crate::gather::GatherRound)'s `local` field.
//! Without it a host loses one answerer, which is fatal at `n = 4, t = 3`.
//!
//! **The epoch axis.** A host serves every epoch whose window is open, each with its own key
//! (`k_e`, so a distinct `PK_e` and its own reshare-generation chain) — the views map is
//! `epoch → generation → view`, and `combine`/`"C"`/`"Q"` all carry the epoch on the wire
//! already ([`crate::frame::peek_eval_header`] / [`crate::frame::peek_combine_epoch`]). An
//! unknown or retired epoch is a normal typed miss (`None` from `EvalActor::begin_round`) —
//! never a panic — mapped to [`OprfError`](crate::OprfError)`::UnknownEpoch` for the
//! in-process path and a `"E"` `Failed` frame for a peer's remote `"C"`.
//!
//! **What the actor owns, with no lock and no `Arc<Mutex>` anywhere:** the `receiver`, the
//! [`FpNode`](fp_node::FpNode) share ring, the `epoch → generation → view` map, the
//! `rid → inbox` routing table, and the single `rid` counter. Everything else talks to it by
//! mailbox.
//!
//! **What the actor must never do:** run BLS, or run a gather. Each `"Q"` is offloaded to
//! the blocking pool (`.shared(true)`) and each round runs on its own task, so a slow round
//! never blocks the routing of another round's shards — and a gather on the actor's task
//! would deadlock instantly, since only the actor can deliver the frames it awaits.
//!
//! Layout (the house `<name>/{actor.rs, ingress.rs}` convention): [`actor`] holds the
//! [`EvalActor`] struct (the loop and its helpers as methods); [`ingress`] holds the
//! [`EvalConfig`] start-up configuration, the [`EvalMessage`] protocol and the two typed
//! handles, [`EvalMailbox`] and [`CombineHandle`].

pub mod actor;
pub mod ingress;

pub use actor::EvalActor;
pub use ingress::{CombineHandle, EvalConfig, EvalMailbox, EvalMessage, RoundStart, SealLookup};
