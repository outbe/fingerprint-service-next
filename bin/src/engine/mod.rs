//! # engine — THE assembly layer (refactoring plan §6)
//!
//! `bin/src/engine/` is the only place two subsystems may meet: everything else in the
//! workspace communicates through mailboxes or trait seams injected here at wiring time.
//! Both binaries reduce to CLI/config parsing plus one call into this module:
//! `node-full` → [`Engine::run_full`], `node-light` → [`Engine::run_light`].
//!
//! - [`channels`] — the p2p channel registry's *usage* side: differentiated per-channel
//!   quotas ([`ChannelQuotas`](channels::ChannelQuotas)), one registration call per role
//!   ([`NodeChannels::register_all`](channels::NodeChannels::register_all) /
//!   [`LightChannels::register`](channels::LightChannels::register)), and the light node's
//!   FS-plane drain sinks ([`channels::drain_fs_plane`]) — so the two binaries can never
//!   diverge on ids or quotas.
//! - [`lifecycle`] — the boot typestate chain (docs/engine-state-machine.md §2.1): each
//!   boot phase a state that owns exactly what later phases need and is consumed by ONE
//!   transition method, every exit a typed [`BootError`](lifecycle::BootError), and the
//!   ordered teardown (network LAST, so in-flight consensus messages drain) in one place.
//! - [`wiring`] — the [`Engine`] entry point over that chain and the named bridge actors
//!   ([`wiring::LifecycleBridge`], [`wiring::DestructionAckForwarder`],
//!   [`wiring::DirectoryServerBridge`]) that used to live as anonymous closures inside
//!   `node-full`.

pub mod channels;
pub mod lifecycle;
pub mod wiring;

pub use channels::{ChannelQuotas, LightChannels, NodeChannels};
pub use lifecycle::BootError;
pub use wiring::Engine;
