//! Proto-freeze gate (refactoring plan §10.1): the gRPC API is a
//! hard-frozen product surface. CI fails on ANY diff under `crates/fp-proto/proto/`.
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
    // The gRPC-standard health protocol (grpc.health.v1), vendored because volo-grpc ships no
    // built-in implementation (docs/engine-state-machine.md §4, resolved decision 3 — day-1
    // health). Frozen doubly so: beyond this repo's product surface, its shape is the
    // ecosystem standard every stock health client (grpcurl, Kubernetes probes) speaks.
    (
        "grpc/health/v1/health.proto",
        "72238d8f13eea16f03916cd9a4042f9dc6d48e63c75889b53191a2b172d09e00",
    ),
    (
        "net/pso/transaction_fingerprinting/common/v1/currency.proto",
        "93c06983130a673b0f0921a246226d928cb32bba0e92c6b42bdc0afd60ec348d",
    ),
    // Re-pinned (3), 2026-11-04, for the settlement day (RFC-0019): NEW
    // `ConsensusClockUnavailableError { message }` (`UNAVAILABLE` — the node has applied no
    // block since it started, so it cannot yet judge a claim's key epoch; retryable, never a
    // verdict). Additive.
    // Re-pinned (2), 2026-10-20, for enclave-key authentication: `AttesterRejectedError`
    // becomes `EnclaveRejectedError { reason }` (`PERMISSION_DENIED` — the signature does not
    // verify, or the key is not an active deployment of the declared attester), and NEW
    // `EnclaveRegistryUnavailableError { reason }` (`UNAVAILABLE` — this node has no current
    // view of L2's `EnclaveRegistry`; retryable, never a verdict). A renamed message changes the
    // detail's type URL: a hard cutover, FS and BDP upgraded together.
    // (1): the seal-time attester check's `AttesterRejectedError`, now gone.
    (
        "net/pso/transaction_fingerprinting/common/v1/errors.proto",
        "99f7461f043ea109eb205419b8798571e686b2aa03d8c3a206361d7c04ae1325",
    ),
    (
        "net/pso/transaction_fingerprinting/common/v1/money.proto",
        "f21e47a6fb65a8f6bfcf0d7b0b6329d8bf699a50b6e35aab0c131ab8ac27abab",
    ),
    (
        "net/pso/transaction_fingerprinting/common/v1/timestamp.proto",
        "cfadb240f08101983c003ed0da7db315274b92aa52c57ac857ad3ec06c15cd2f",
    ),
    // Re-pinned (2) for the cross-repo seal contract agreed with the BDP
    // (`bank-data-provider/docs/rfc/0015-batch-seal.md`). Contract only — no verification or
    // signing logic lands with it; the checks are sealing plan phases 2 and 3.
    //   * the request-signature field is renamed `attester_sig` on both requests
    //     (`SealBatchRequest` 11 → 12, `ComputeBatchFingerprintRequest` 30 → 32), with the old
    //     numbers reserved, plus `attester` (the 20-byte address to look the key up by). A request is
    //     authenticated by the ORGANISATION's attester key against the L2 `AttesterRegistry`,
    //     never by a per-enclave key — the rename says what the check actually is.
    //   * `SealBatchRequest.seal_id` (14) — the BDP-supplied id that goes into the signed handle
    //     message; today's request carries none.
    //   * `SealBatchResponse` / `GetSealedBatchResponse` — the seal certificate: `fs_epoch`,
    //     `worldwide_day`, `group_key` (committee threshold key, G2 compressed), `dst` (the RFC
    //     9380 tag), `handle_sig` (threshold BLS, G1 compressed). The key and the tag travel with
    //     every seal because the BDP configures no committee; the read surface carries the same
    //     five so a lost `SealBatch` response is fully recoverable.
    //
    // Re-pinned (3), comments only — no field, number, name or type changed — for the seal
    // certificate landing (sealing plan phase 3). The five response fields are now PRODUCED:
    // the committee threshold-signs the handle under the epoch key `PK_e` it already holds as
    // shares, separated from the OPRF by the delivered `dst`
    // (`PSO-FP-v1-SEAL_BLS12381G1_XMD:SHA-256_SSWU_RO_`). The comments now state what a
    // producer must do to get one (send `attester` AND `seal_id`, both validated for length
    // before anything is submitted) and that an empty `handle_sig` is the contracted "no
    // certificate". (Superseded in part by (4), which makes both fields required, and by (5),
    // which makes the certificate finalized state that the read serves without signing.)
    //
    // Re-pinned (1), still in force: the v2 seal carries and stores only what the FS can check.
    //   * `SealBatchRequest.f_fold` (field 5) — REQUIRED; the one declared aggregate the FS
    //     recomputes and refutes, checked on every seal. No staged activation: the network deploys
    //     from fresh genesis, so there is no existing producer to migrate.
    //   * `SealBatchRequest.cfold`/`total_c` — REMOVED (2/3 reserved). They ranged over `C`, which
    //     the FS does not hold, so it could only relay them; the amount aggregate is computed in
    //     the BDP enclave and reaches L2 through its per-batch quote. A producer still sending them
    //     is unaffected — v2 is generated with `keep_unknown_fields`.
    //   * `GetSealedBatchResponse` — returns `f_fold` and reserves 2/3, because the seal record no
    //     longer stores the two unverifiable aggregates and the read has nothing truthful to say
    //     about them.
    // v1 is untouched.
    //
    // Re-pinned (5): the handle contract becomes `v3`, and the retry rule is stated where the
    // wire states it.
    //   * `handle_message` gains the finalized record's `count` and `f_fold` and moves to the
    //     `"bdp-fs-handle-v3"` domain. A certificate that did not commit to the batch's contents
    //     certified only that SOMETHING was sealed under the cursor; now it is the committee's
    //     statement of cursor, attempt, count, fold, epoch and day. `fs_epoch` on the responses
    //     is the committee SIGNING epoch (live at certification time), not the claim-pool epoch;
    //     `applied_height` stays outside the message (consensus-internal).
    //   * `seal_id` is per BATCH, not per attempt — `SHA-256("bdp-seal-id-v1" ‖ ctx ‖
    //     u64le(sequence))` over inputs stable until the batch commits — so an honest retry
    //     re-sends the identical tuple and is answered idempotently, while a changed re-seal is
    //     equivocation (`DedupRejectedError`). Stated as a "Retry semantics" paragraph on both
    //     `SealBatchRequest` and `GetSealedBatch`.
    //   * `GetSealedBatchResponse` gains `attester` (12) and `seal_id` (13) — the only NEW
    //     FIELDS in this re-pin — so a reader can rebuild the handle message from the response
    //     alone. The read serves the STORED certificate and never signs.
    //   * An empty `handle_sig` means the certificate is not (yet) available — the batch IS
    //     sealed; a later `GetSealedBatch` (or a replayed `SealBatch`) may return it. The
    //     "expect a retired epoch" explanation is gone: the certificate is made once, at seal
    //     time, under the live epoch, and read back thereafter.
    //   * The old request-signature FIELD NAME is no longer written anywhere, in the proto or
    //     out of it — only the reserved numbers keep it from returning.
    //
    // Re-pinned (4), comments only — no field, number, name or type changed — for the
    // seal-time attester check (sealing plan phase 2) and the certified read (phase 3):
    //   * `SealBatchRequest.attester`/`seal_id`/`attester_sig` are documented as REQUIRED and
    //     VERIFIED. The attester is an organisation's secp256k1 wallet key named by its
    //     Ethereum address; `attester_sig` is a 65-byte recoverable ECDSA (`r ‖ s ‖ v`, low-s,
    //     no EIP-191) over `keccak256` of the now-FROZEN canonical bytes
    //     `"pso-fp-seal-request-v1" ‖ ctx(32) ‖ seal_id(32) ‖ u64le(count) ‖ f_fold(32)`.
    //     A request that does not authenticate is `PERMISSION_DENIED` and is never sealed.
    //   * `ComputeBatchFingerprintRequest.attester_sig` stays carried and UNVERIFIED — page
    //     authentication is a separate item and its canonical bytes are still a proposal.
    //   * `GetSealedBatchResponse` now carries the certificate: the record holds the verified
    //     attester and attempt id, so the read returns the same five fields `SealBatch` did.
    //     The "the read path carries no signature" text is gone. (How it gets them changed with
    //     (5): the certificate is stored, and the read serves it rather than re-signing.)
    //
    // Re-pinned (6), 2026-09-22: the self-certifying epoch directory and the two-key seal
    // certificate.
    //   * `SealBatchResponse.group_key` / `GetSealedBatchResponse.group_key` now carry the
    //     epoch's ATTESTATION key `PK_att` — a second polynomial dealt in the same DKG
    //     ceremony as the OPRF key — never `PK_e`. Same field, same encoding (compressed G2);
    //     the BDP verifies `handle_sig` under whatever key the field carries, so its check
    //     is unchanged. No message delivers `PK_e` to a client.
    //   * NEW `message EpochEntry` (the canonical entry bytes, their keccak digest, the
    //     previous committee's `sig_prev` in the EIP-2537 G1 layout, and the decoded fields:
    //     `pk_att` in the EIP-2537 G2 layout, `dst`, `start_wwd`, `members_hash`, `prev_hash`),
    //     NEW `rpc GetEpoch(GetEpochRequest) returns (GetEpochResponse)` (`NOT_FOUND` for an
    //     epoch this node's directory holds no entry for), and NEW `epoch_entry` fields —
    //     `SealBatchResponse` (8) and `GetSealedBatchResponse` (14) — carrying the signing
    //     epoch's entry with every certified seal. Additive: no existing field, number,
    //     name or type moved.
    //
    // Re-pinned (7), 2026-10-10: the two-step seal's attempts. A product decision —
    // the design's `GetSealedBatch` serves the attempt's state, and attempts at one batch
    // coexist under their own `seal_id`.
    //   * NEW `enum SealState` and `GetSealedBatchResponse.state` (15): `PROPOSED` until
    //     settlement chooses an attempt, then `CONFIRMED` (the claim pool is frozen). `sealed`
    //     keeps meaning "a record exists", so a client that ignores `state` reads as before.
    //   * NEW optional `GetSealedBatchRequest.seal_id` (3): names the attempt to read; empty
    //     reads the pool's current attempt (the chosen one, else the latest proposal).
    //   * The retry semantics on `SealBatchRequest` / `GetSealedBatchRequest` and the
    //     `seal_id` comment are rewritten: a new `seal_id` over an open pool is a new attempt,
    //     not equivocation. Additive: no existing field, number, name or type moved.
    //
    // Re-pinned (8), 2026-10-20: both writes are authenticated by the BDP ENCLAVE key, not
    // the organisation's attester key — anyone holding the attester key could seal any batch,
    // and claim pages were not authenticated at all. A hard cutover (FS and BDP together).
    //   * `SealBatchRequest`: `attester_sig` (12) REMOVED and reserved (number and name); NEW
    //     `enclave_pk` (16, 32-byte Ed25519 key) and `enclave_sig` (17, 64-byte Ed25519 over
    //     `"bdp-enclave-v1" ‖ 0x17 ‖ attester ‖ loader_context ‖ seal_id ‖ u64le(count) ‖
    //     f_fold ‖ u32le(fs_epoch)`), both REQUIRED. `attester` (13) stays REQUIRED and must be
    //     the attester L2's `EnclaveRegistry` records for `enclave_pk`.
    //   * `ComputeBatchFingerprintRequest`: `page_sig` (31) is now the REQUIRED 64-byte Ed25519
    //     signature over `"bdp-enclave-v1" ‖ 0x16 ‖ attester ‖ loader_context ‖ u32le(n) ‖
    //     items…` (raw request values, frozen); `attester_sig` (32) REMOVED and reserved;
    //     `attester` (33) REQUIRED; NEW `enclave_pk` (34) REQUIRED.
    //   * The header, the response comments and the service docs say who signs and what an
    //     `UNAVAILABLE` from the registry means. `GetSealedBatchResponse.attester` is now the
    //     attester L2 records for the enclave that signed, not a recovered address.
    //
    // Re-pinned (9), 2026-11-04: the settlement day (RFC-0019) — the service states
    // transaction facts only. A hard cutover with the BDP, L2 and the attester library.
    //   * `SealBatchResponse.worldwide_day` (4) and `GetSealedBatchResponse.worldwide_day` (8)
    //     REMOVED and reserved (number and name): the day derived from when the seal applied.
    //   * `handle_sig` is over the `"bdp-fs-handle-v4"` message — the `v3` fields without the
    //     day, the epoch last — and is made with the POOL epoch's attestation key, and
    //     `epoch_entry` is that epoch's entry. A new seal into a pool past its retention is
    //     refused (`ABORTED`), as the `SealBatch` doc now says.
    //   * `SealBatchResponse.fs_epoch` (3) and `GetSealedBatchResponse.fs_epoch` (7) REMOVED
    //     and reserved (number and name): with the signing epoch always the requested pool,
    //     they only echoed the request. The certificate carries no epoch of its own.
    //   * NEW `ComputeBatchFingerprintResponse.ItemFingerprint.ClaimRefusal` enum and `refusal`
    //     (23): an epoch the claim rule refuses (past retention, or ahead of the clock)
    //     refuses its own items, each without a fingerprint, and the page's other epochs are
    //     claimed — instead of the whole page failing.
    //   * `ComputeBatchFingerprint` documents `UNAVAILABLE` (`ConsensusClockUnavailableError`)
    //     for a node that has applied no block since it started.
    //   * NEW blinded path: `service EvaluationService { rpc EvaluateBlinded }` (the threshold
    //     OPRF over client-blinded points) and `FingerprintService.ClaimBatch` (record the
    //     fingerprints the client computed), with `EpochRefusal` and their request/response
    //     messages. Signed under enclave-domain tags `0x18` and `0x19`. Additive.
    //   * `fingerprint.v1` is removed; the header no longer describes v2 relative to it.
    //
    // Re-pinned (10): the raw path is removed — the service evaluates only blinded points, and
    // never sees a transaction.
    //   * `rpc ComputeBatchFingerprint` REMOVED, with `ComputeBatchFingerprintRequest` /
    //     `ComputeBatchFingerprintResponse` and the messages only they used:
    //     `TransactionFingerprintData`, `Fingerprint` and `Direction`. The page sent each
    //     record's bank identifier, amount, date and direction in the clear; a producer now
    //     builds `canonical(tx)` itself and uses `EvaluateBlinded` + `ClaimBatch`.
    //   * The claim page's enclave-domain tag `0x16` is retired (stated in the header).
    //   * With no identifier on the wire, the accepted-scheme set is gone too: the
    //     `TransactionFingerprintData.bank_identifier` comment that named
    //     `fingerprint.financial_institution_id_schemes` goes with its message.
    //   * The `money.proto` import is dropped (nothing references `Money` any more); the file
    //     itself is unchanged and stays pinned.
    //   * Comments that pointed at the raw messages now point at `ClaimBatchRequest`.
    (
        "net/pso/transaction_fingerprinting/fingerprint/v2/external_service.proto",
        "463cb347a11d3ad5be0f6e2b78a815842ebc3abbf77182f003ec03b8df3e71b2",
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
                out.push(
                    rel.iter()
                        .map(|c| c.to_string_lossy())
                        .collect::<Vec<_>>()
                        .join("/"),
                );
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
    let expected: Vec<(String, String)> = FROZEN
        .iter()
        .map(|&(p, h)| (p.to_string(), h.to_string()))
        .collect();
    assert_eq!(
        actual, expected,
        "crates/fp-proto/proto/ differs from the pinned hashes. The gRPC API \
         is FROZEN — refactoring plan §10.1, no re-open trigger: an API change is a \
         product decision outside the plan. If this IS that product decision, update \
         FROZEN in tests/proto_freeze.rs in the same commit."
    );
}

// `hex` is not an fp-proto dependency; a 30-line encoder beats adding one for a test.
mod hex {
    pub fn encode(bytes: impl AsRef<[u8]>) -> String {
        bytes.as_ref().iter().map(|b| format!("{b:02x}")).collect()
    }
}
