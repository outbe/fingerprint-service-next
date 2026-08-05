//! Proto-freeze gate (refactoring plan §10.1): the gRPC API — v1 AND v2 protos — is a
//! hard-frozen product surface. CI fails on ANY diff under `crates/fp-grpc/proto/`.
//!
//! An API change is a product decision outside the refactor; nothing in the plan's
//! phases needs one. If a change really is that product decision, update the pinned
//! hashes here in the same commit that changes the proto — the diff makes the API
//! change reviewable as what it is.

use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// Every file under `proto/`, pinned as `(path relative to proto/, sha256 hex)`.
/// Sorted by path — the same order `collect_proto_files` walks in.
const FROZEN: &[(&str, &str)] = &[
    (
        "net/pso/transaction_fingerprinting/common/v1/currency.proto",
        "93c06983130a673b0f0921a246226d928cb32bba0e92c6b42bdc0afd60ec348d",
    ),
    (
        "net/pso/transaction_fingerprinting/common/v1/errors.proto",
        "10bcb51f4b7f4afb8e203652714e9141c93106e1b3d8f3c5dc6ad7aeb466ba81",
    ),
    (
        "net/pso/transaction_fingerprinting/common/v1/money.proto",
        "f21e47a6fb65a8f6bfcf0d7b0b6329d8bf699a50b6e35aab0c131ab8ac27abab",
    ),
    (
        "net/pso/transaction_fingerprinting/common/v1/timestamp.proto",
        "cfadb240f08101983c003ed0da7db315274b92aa52c57ac857ad3ec06c15cd2f",
    ),
    (
        "net/pso/transaction_fingerprinting/fingerprint/v1/external_service.proto",
        "7d883641b2d0a6a2732f13d4f46b199ef3c3ddf8f2d82fc8350348a474fd0ca0",
    ),
    // Re-pinned for the deliberate product decision this gate asks to see: the v2 seal now carries
    // and stores only what the FS can check.
    //   * `SealBatchRequest.f_fold` (field 5) — the one declared aggregate the FS recomputes and
    //     refutes. Additive and optional (empty ⇒ absent), with enforcement gated on a configured
    //     height, so an existing producer is unaffected until a deployment turns it on.
    //   * `SealBatchRequest.cfold`/`total_c` — REMOVED (2/3 reserved). They ranged over `C`, which
    //     the FS does not hold, so it could only relay them; the amount aggregate is computed in
    //     the BDP enclave and reaches L2 through its per-batch quote. A producer still sending them
    //     is unaffected — v2 is generated with `keep_unknown_fields`.
    //   * `GetSealedBatchResponse` — returns `f_fold` and reserves 2/3, because the seal record no
    //     longer stores the two unverifiable aggregates and the read has nothing truthful to say
    //     about them.
    // v1 is untouched.
    (
        "net/pso/transaction_fingerprinting/fingerprint/v2/external_service.proto",
        "5f765e12b257e0839193509296ca2862de8388935285549d8ba9ee620b12de93",
    ),
];

/// Deterministic walk: every regular file under `dir`, as slash-separated paths relative
/// to `dir`, sorted. Directory-entry order is filesystem-dependent, so sort explicitly.
fn collect_proto_files(dir: &Path) -> Vec<String> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).expect("read proto dir") {
            let path = entry.expect("read proto dir entry").path();
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                let rel = path.strip_prefix(root).expect("under proto root");
                out.push(rel.iter().map(|c| c.to_string_lossy()).collect::<Vec<_>>().join("/"));
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out);
    out.sort();
    out
}

#[test]
fn proto_dir_is_frozen() {
    let proto_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("proto");
    let actual: Vec<(String, String)> = collect_proto_files(&proto_dir)
        .into_iter()
        .map(|rel| {
            let bytes = std::fs::read(proto_dir.join(&rel)).expect("read proto file");
            (rel, hex::encode(Sha256::digest(&bytes)))
        })
        .collect();
    let expected: Vec<(String, String)> =
        FROZEN.iter().map(|&(p, h)| (p.to_string(), h.to_string())).collect();
    assert_eq!(
        actual, expected,
        "crates/fp-grpc/proto/ differs from the pinned hashes. The gRPC API (v1 AND v2) \
         is FROZEN — refactoring plan §10.1, no re-open trigger: an API change is a \
         product decision outside the plan. If this IS that product decision, update \
         FROZEN in tests/proto_freeze.rs in the same commit."
    );
}

// `hex` is not an fp-grpc dependency; a 30-line encoder beats adding one for a test.
mod hex {
    pub fn encode(bytes: impl AsRef<[u8]>) -> String {
        bytes.as_ref().iter().map(|b| format!("{b:02x}")).collect()
    }
}
