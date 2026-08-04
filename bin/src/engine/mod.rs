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
//! - [`wiring`] — the [`Engine`] composition type (construct-in-order per §6/§6.1) and the
//!   named bridge actors ([`wiring::LifecycleBridge`], [`wiring::DestructionAckForwarder`],
//!   [`wiring::DirectoryServerBridge`]) that used to live as anonymous closures inside
//!   `node-full`.

pub mod channels;
pub mod wiring;

pub use channels::{ChannelQuotas, LightChannels, NodeChannels};
pub use wiring::Engine;
