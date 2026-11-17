//! # fp-proto — the fingerprint service's gRPC contract
//!
//! The `fingerprint.v2` and `grpc.health.v1` messages, service traits and clients generated
//! from `proto/` with volo + pilota. Servers (`fp-grpc`) and clients (`fp-client`) share
//! these types; the crate depends on nothing but the transport.

#[allow(clippy::all, warnings, unreachable_pub)]
mod generator {
    include!(concat!(env!("OUT_DIR"), "/proto_gen.rs"));
}

pub use generator::proto_gen::*;
