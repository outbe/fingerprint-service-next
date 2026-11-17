//! # engine — THE assembly layer (refactoring plan §6)
//!
//! `bin/src/engine/` is the only place two subsystems may meet: everything else in the
//! workspace communicates through mailboxes or trait seams injected here at wiring time.
//! `node-full` reduces to CLI/config parsing plus one call into this module:
//! [`Engine::run_full`].
//!
//! - [`channels`] — the p2p channel registry's *usage* side: differentiated per-channel
//!   quotas ([`ChannelQuotas`](channels::ChannelQuotas)) and the one registration call
//!   ([`NodeChannels::register_all`](channels::NodeChannels::register_all)).
//! - [`lifecycle`] — the boot typestate chain (docs/engine-state-machine.md §2.1): each
//!   boot phase a state that owns exactly what later phases need and is consumed by ONE
//!   transition method, every exit a typed [`BootError`](lifecycle::BootError), and the
//!   ordered teardown (network LAST, so in-flight consensus messages drain) in one place.
//! - [`wiring`] — the [`Engine`] entry point over that chain and the named bridge actors
//!   ([`wiring::LifecycleBridge`], [`wiring::DestructionAckForwarder`]) that used to live as anonymous closures inside
//!   `node-full`.

pub mod channels;
pub mod lifecycle;
pub mod wiring;

pub use channels::{ChannelQuotas, NodeChannels};
pub use lifecycle::BootError;
pub use wiring::Engine;
