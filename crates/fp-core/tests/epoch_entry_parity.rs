//! Cross-repo parity of the epoch directory entry: every vector of the vendored
//! `fixtures/fs_epoch_parity.json` (the same file the Outbe epoch-directory contract's parity
//! test consumes) must reproduce its canonical bytes and keccak digest byte-for-byte, and
//! the vectors chain through `prev_hash`.

use fp_core::epoch_entry::EpochEntry;

fn hex(v: &serde_json::Value) -> Vec<u8> {
    let s = v.as_str().expect("hex string");
    ::hex::decode(s.strip_prefix("0x").unwrap_or(s)).expect("hex")
}

fn fixed<const N: usize>(v: &serde_json::Value) -> [u8; N] {
    hex(v)
        .try_into()
        .unwrap_or_else(|b: Vec<u8>| panic!("expected {N} bytes, got {}", b.len()))
}

#[test]
fn every_fixture_vector_encodes_and_digests_identically() {
    let raw = include_str!("fixtures/fs_epoch_parity.json");
    let fixture: serde_json::Value = serde_json::from_str(raw).expect("fixture json");
    assert_eq!(fixture["schema_version"], 1);
    let vectors = fixture["vectors"].as_array().expect("vectors array");
    assert!(!vectors.is_empty());

    let mut prev_digest = [0u8; 32];
    for (i, v) in vectors.iter().enumerate() {
        let entry = EpochEntry::new(
            v["epoch"].as_u64().expect("epoch") as u32,
            fixed::<256>(&v["pk_att"]),
            hex(&v["dst"]),
            v["start_wwd"].as_u64().expect("start_wwd") as u32,
            fixed::<32>(&v["members_hash"]),
            fixed::<32>(&v["prev_hash"]),
        )
        .unwrap_or_else(|e| panic!("vector {i}: {e}"));
        assert_eq!(
            entry.canonical(),
            hex(&v["canonical"]),
            "vector {i}: canonical bytes"
        );
        assert_eq!(
            entry.digest(),
            fixed::<32>(&v["digest"]),
            "vector {i}: digest"
        );
        assert_eq!(
            entry.prev_hash, prev_digest,
            "vector {i}: prev_hash chains to the previous digest"
        );
        prev_digest = entry.digest();
    }
}
