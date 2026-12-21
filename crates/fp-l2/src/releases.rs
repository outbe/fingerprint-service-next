//! Parser and in-memory allowlist for `releases.json`.
//!
//! Supports both:
//! - The compact accumulated genesis format vendored in
//!   `outbe-chain-reforge/fingerprint/crates/enclaveregistry/data/releases.json` (`67cf90d`),
//!   with top-level `measurements` (each carrying its own allowed `binaries` SHA-256 list)
//!   and top-level `binaries` (`{ name, sha256 }`).
//! - The raw upstream `bdp-release-registry-index` format (`{ "releases": [...] }`), where
//!   multiple BDP releases (e.g. `v8.1.2` and `v9.0.0`) share the same VM `launch_measurement`
//!   while carrying distinct binary SHA-256 digests.

use std::collections::{HashMap, HashSet};

use serde::Deserialize;

/// Status of a `(platform, measurement, binary_hash)` tuple in `EnclaveRegistry`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum BinaryStatus {
    /// Never registered.
    Unknown = 0,
    /// Registered and active.
    Allowed = 1,
    /// Explicitly revoked (or its parent measurement was revoked).
    Revoked = 2,
}

impl BinaryStatus {
    /// Decode from the Solidity `IEnclaveRegistry.BinaryStatus` enum value.
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Unknown),
            1 => Some(Self::Allowed),
            2 => Some(Self::Revoked),
            _ => None,
        }
    }
}

/// TEE platform enum matching `IEnclaveRegistry.Platform`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum TeePlatform {
    /// Empty sentinel.
    None = 0,
    /// AMD SEV-SNP (48-byte launch measurement).
    Snp = 1,
}

/// Compact accumulated format vendored in `outbe-chain-reforge` (`enclaveregistry/data/releases.json`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CompactReleases {
    measurements: Vec<CompactMeasurementEntry>,
    binaries: Vec<CompactBinaryEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CompactMeasurementEntry {
    platform: String,
    measurement: String,
    #[allow(dead_code)]
    label: String,
    binaries: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CompactBinaryEntry {
    #[allow(dead_code)]
    name: String,
    sha256: String,
}

/// Raw upstream `bdp-release-registry-index` format.
#[derive(Debug, Deserialize)]
struct ReleasesIndex {
    releases: Vec<ReleaseEntry>,
}

#[derive(Debug, Deserialize)]
struct ReleaseEntry {
    version: String,
    #[serde(default)]
    measurements: Vec<MeasurementEntry>,
    #[serde(default)]
    binaries: Vec<BinaryEntry>,
}

#[derive(Debug, Deserialize)]
struct MeasurementEntry {
    measurement: String,
    platform: String,
}

#[derive(Debug, Deserialize)]
struct BinaryEntry {
    #[allow(dead_code)]
    name: String,
    sha256: String,
}

fn decode_measurement_hex(hex_str: &str, ctx: &str) -> Result<[u8; 48], String> {
    let raw = hex::decode(hex_str.trim_start_matches("0x"))
        .map_err(|e| format!("{ctx}: invalid measurement hex: {e}"))?;
    raw.try_into()
        .map_err(|v: Vec<u8>| format!("{ctx}: measurement must be 48 bytes, got {}", v.len()))
}

fn decode_sha256_hex(hex_str: &str, ctx: &str) -> Result<[u8; 32], String> {
    let raw = hex::decode(hex_str.trim_start_matches("0x"))
        .map_err(|e| format!("{ctx}: invalid binary sha256: {e}"))?;
    raw.try_into()
        .map_err(|v: Vec<u8>| format!("{ctx}: binary sha256 must be 32 bytes, got {}", v.len()))
}

/// In-memory `(measurement, binary_hash)` allowlist seeded from `releases.json` or governance updates.
#[derive(Debug, Clone, Default)]
pub struct ReleaseAllowlist {
    measurements: HashSet<[u8; 48]>,
    revoked_measurements: HashSet<[u8; 48]>,
    binaries: HashMap<([u8; 48], [u8; 32]), BinaryStatus>,
    release_count: usize,
}

impl ReleaseAllowlist {
    /// Parse a `releases.json` document (auto-detecting either the compact accumulated
    /// `{ "measurements", "binaries" }` format or the raw `{ "releases" }` format) and seed
    /// every allowed SNP `(measurement, binary_sha256)` pair as [`BinaryStatus::Allowed`].
    pub fn from_releases_json(json_str: &str) -> Result<Self, String> {
        let value: serde_json::Value =
            serde_json::from_str(json_str).map_err(|e| format!("parse releases.json: {e}"))?;
        let Some(obj) = value.as_object() else {
            return Err("parse releases.json: expected JSON object".to_string());
        };

        if obj.contains_key("measurements") && !obj.contains_key("releases") {
            let compact: CompactReleases = serde_json::from_value(value)
                .map_err(|e| format!("parse compact releases.json: {e}"))?;
            Self::from_compact(compact)
        } else if obj.contains_key("releases") {
            let index: ReleasesIndex = serde_json::from_value(value)
                .map_err(|e| format!("parse raw releases.json: {e}"))?;
            Self::from_raw(index)
        } else {
            Err(
                "parse releases.json: expected compact {\"measurements\", \"binaries\"} or raw {\"releases\"} format"
                    .to_string(),
            )
        }
    }

    fn from_compact(compact: CompactReleases) -> Result<Self, String> {
        let mut allowed_hashes = HashSet::with_capacity(compact.binaries.len());
        for b in &compact.binaries {
            let hash = decode_sha256_hex(&b.sha256, &format!("binary {}", b.name))?;
            if hash == [0u8; 32] {
                return Err(format!("binary {}: zero sha256 hash", b.name));
            }
            if !allowed_hashes.insert(hash) {
                return Err(format!("binary {}: duplicate sha256 hash", b.name));
            }
        }

        let mut out = Self::default();
        let mut used_hashes = HashSet::with_capacity(allowed_hashes.len());
        let mut saw_non_snp = false;

        for m in &compact.measurements {
            if !m.platform.eq_ignore_ascii_case("snp") {
                saw_non_snp = true;
                continue;
            }
            let ctx = format!("measurement {}", m.measurement);
            let arr = decode_measurement_hex(&m.measurement, &ctx)?;
            if !out.measurements.insert(arr) {
                return Err(format!("{ctx}: duplicate measurement"));
            }
            if m.binaries.is_empty() {
                return Err(format!("{ctx}: measurement has no allowed binaries"));
            }
            let mut seen = HashSet::with_capacity(m.binaries.len());
            for b_hex in &m.binaries {
                let hash = decode_sha256_hex(b_hex, &ctx)?;
                if !allowed_hashes.contains(&hash) {
                    return Err(format!(
                        "{ctx}: binary sha256 {b_hex} not declared in top-level binaries"
                    ));
                }
                if !seen.insert(hash) {
                    return Err(format!("{ctx}: duplicate binary sha256 {b_hex}"));
                }
                used_hashes.insert(hash);
                out.binaries.insert((arr, hash), BinaryStatus::Allowed);
            }
        }

        if out.measurements.is_empty() {
            return Err("compact releases.json has no SNP measurements".to_string());
        }
        if !saw_non_snp && used_hashes.len() != allowed_hashes.len() {
            return Err("compact releases.json contains unreferenced binary hash".to_string());
        }

        Ok(out)
    }

    fn from_raw(index: ReleasesIndex) -> Result<Self, String> {
        let mut out = Self {
            release_count: index.releases.len(),
            ..Default::default()
        };
        for rel in &index.releases {
            let ctx = format!("release {}", rel.version);
            let mut rel_measurements = Vec::new();
            for m in &rel.measurements {
                if !m.platform.eq_ignore_ascii_case("snp") {
                    continue;
                }
                let arr = decode_measurement_hex(&m.measurement, &ctx)?;
                out.measurements.insert(arr);
                rel_measurements.push(arr);
            }
            for b in &rel.binaries {
                let hash = decode_sha256_hex(&b.sha256, &ctx)?;
                for &m in &rel_measurements {
                    out.binaries.insert((m, hash), BinaryStatus::Allowed);
                }
            }
        }
        Ok(out)
    }

    /// Add an allowed `(measurement, binary_hash)` pair.
    pub fn allow(&mut self, measurement: [u8; 48], binary_hash: [u8; 32]) {
        self.revoked_measurements.remove(&measurement);
        self.measurements.insert(measurement);
        self.binaries
            .insert((measurement, binary_hash), BinaryStatus::Allowed);
    }

    /// Revoke a specific `(measurement, binary_hash)` pair.
    pub fn revoke_binary(&mut self, measurement: [u8; 48], binary_hash: [u8; 32]) {
        self.binaries
            .insert((measurement, binary_hash), BinaryStatus::Revoked);
    }

    /// Revoke an entire VM launch measurement (all binaries under it become `Revoked`).
    pub fn revoke_measurement(&mut self, measurement: [u8; 48]) {
        self.revoked_measurements.insert(measurement);
    }

    /// Query status matching `IEnclaveRegistry.getBinaryStatus`.
    pub fn get_binary_status(
        &self,
        measurement: &[u8; 48],
        binary_hash: &[u8; 32],
    ) -> BinaryStatus {
        match self.binaries.get(&(*measurement, *binary_hash)).copied() {
            Some(BinaryStatus::Allowed) if self.revoked_measurements.contains(measurement) => {
                BinaryStatus::Revoked
            }
            Some(s) => s,
            None => BinaryStatus::Unknown,
        }
    }

    /// Query whether `(measurement, binary_hash)` is currently allowed.
    pub fn is_binary_allowed(&self, measurement: &[u8; 48], binary_hash: &[u8; 32]) -> bool {
        self.get_binary_status(measurement, binary_hash) == BinaryStatus::Allowed
    }

    /// Query whether `measurement` is active (registered and not revoked).
    pub fn is_measurement_allowed(&self, measurement: &[u8; 48]) -> bool {
        self.measurements.contains(measurement) && !self.revoked_measurements.contains(measurement)
    }

    /// Number of releases parsed from a raw `releases.json` index
    /// (`0` for the compact accumulated format, which does not enumerate individual releases).
    pub fn release_count(&self) -> usize {
        self.release_count
    }

    /// Number of unique SNP measurements loaded.
    pub fn measurement_count(&self) -> usize {
        self.measurements.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_COMPACT_RELEASES_JSON: &str = r#"{
      "measurements": [
        {
          "platform": "snp",
          "measurement": "0e2c1c8f1ac8c42e0334192c5ce2c809b8a9a6f43c746e474b0da355819f05064ee89318297a837b6fbcb3f0133a207e",
          "label": "bdp v9.0.0 · kata-qemu-snp 3.25.0 · small · 2 vCPU · EPYC-v4 · qemu · features 0x1 · OVMF d9bbf4c9279c",
          "binaries": [
            "00be2990c60e0945ec1225ad726d081b6577181a736893eb2ae7dd1096121a3a",
            "0a96804d9e19891d34f44b937065cc1fa85f0f523f38091342fe7c54a37d3da4",
            "511807f4a242afe781279c23ab6ffad121ece2346caa794520da49855c7c47ac"
          ]
        },
        {
          "platform": "snp",
          "measurement": "20f3511f258c00c796ad3f2f855aef6ab02c8b721af86708110c698f3abb409295801e12ec9c88b4150db4e7c2f08d42",
          "label": "bdp v9.0.0 · small · 2 vCPU · EPYC-Milan · qemu · features 0x1 · OVMF a50b4bca32ad",
          "binaries": [
            "00be2990c60e0945ec1225ad726d081b6577181a736893eb2ae7dd1096121a3a",
            "511807f4a242afe781279c23ab6ffad121ece2346caa794520da49855c7c47ac"
          ]
        },
        {
          "platform": "snp",
          "measurement": "28fa05cdc73783cb51547ad88beb1e1ee57f51c568e7d49b3cbec256a0b39e657a95f5d001f16d29f55eb1667d5216a7",
          "label": "bdp v5.1.1 · large · 4 vCPU · EPYC-Genoa · qemu · features 0x1 · OVMF e6f2503719f6",
          "binaries": [
            "0a96804d9e19891d34f44b937065cc1fa85f0f523f38091342fe7c54a37d3da4"
          ]
        }
      ],
      "binaries": [
        {
          "name": "nondev/plaid-server",
          "sha256": "511807f4a242afe781279c23ab6ffad121ece2346caa794520da49855c7c47ac"
        },
        {
          "name": "nondev/teller-server",
          "sha256": "00be2990c60e0945ec1225ad726d081b6577181a736893eb2ae7dd1096121a3a"
        },
        {
          "name": "nondev/teller-server",
          "sha256": "0a96804d9e19891d34f44b937065cc1fa85f0f523f38091342fe7c54a37d3da4"
        }
      ]
    }"#;

    const SAMPLE_RELEASES_JSON: &str = r#"{
      "format": "bdp-release-registry-index",
      "format_version": 1,
      "releases": [
        {
          "version": "9.0.0",
          "measurements": [
            {
              "measurement": "0e2c1c8f1ac8c42e0334192c5ce2c809b8a9a6f43c746e474b0da355819f05064ee89318297a837b6fbcb3f0133a207e",
              "platform": "snp"
            }
          ],
          "binaries": [
            {
              "name": "nondev/plaid-server",
              "sha256": "511807f4a242afe781279c23ab6ffad121ece2346caa794520da49855c7c47ac"
            }
          ]
        },
        {
          "version": "8.1.2",
          "measurements": [
            {
              "measurement": "0e2c1c8f1ac8c42e0334192c5ce2c809b8a9a6f43c746e474b0da355819f05064ee89318297a837b6fbcb3f0133a207e",
              "platform": "snp"
            }
          ],
          "binaries": [
            {
              "name": "nondev/plaid-server",
              "sha256": "91ec1516d68852901ae25b8c7317bf3096519d63d21784e5d74e3565955d1358"
            }
          ]
        }
      ]
    }"#;

    fn measurement_bytes(hex_str: &str) -> [u8; 48] {
        hex::decode(hex_str).unwrap().try_into().unwrap()
    }

    fn sha256_bytes(hex_str: &str) -> [u8; 32] {
        hex::decode(hex_str).unwrap().try_into().unwrap()
    }

    #[test]
    fn parses_compact_accumulated_releases_json_with_per_measurement_isolation() {
        let mut list = ReleaseAllowlist::from_releases_json(SAMPLE_COMPACT_RELEASES_JSON)
            .expect("parse compact accumulated releases.json");
        assert_eq!(list.release_count(), 0);
        assert_eq!(list.measurement_count(), 3);

        let m_shared = measurement_bytes(
            "0e2c1c8f1ac8c42e0334192c5ce2c809b8a9a6f43c746e474b0da355819f05064ee89318297a837b6fbcb3f0133a207e",
        );
        let m_v9 = measurement_bytes(
            "20f3511f258c00c796ad3f2f855aef6ab02c8b721af86708110c698f3abb409295801e12ec9c88b4150db4e7c2f08d42",
        );
        let m_v5 = measurement_bytes(
            "28fa05cdc73783cb51547ad88beb1e1ee57f51c568e7d49b3cbec256a0b39e657a95f5d001f16d29f55eb1667d5216a7",
        );

        let b_v9_plaid =
            sha256_bytes("511807f4a242afe781279c23ab6ffad121ece2346caa794520da49855c7c47ac");
        let b_v9_teller =
            sha256_bytes("00be2990c60e0945ec1225ad726d081b6577181a736893eb2ae7dd1096121a3a");
        let b_v5_teller =
            sha256_bytes("0a96804d9e19891d34f44b937065cc1fa85f0f523f38091342fe7c54a37d3da4");

        // Shared measurement allows binaries from both v5.1.1 and v9.0.0.
        assert!(list.is_binary_allowed(&m_shared, &b_v9_plaid));
        assert!(list.is_binary_allowed(&m_shared, &b_v9_teller));
        assert!(list.is_binary_allowed(&m_shared, &b_v5_teller));

        // v9-only measurement allows v9 binaries and isolates out v5 binaries.
        assert!(list.is_binary_allowed(&m_v9, &b_v9_plaid));
        assert!(list.is_binary_allowed(&m_v9, &b_v9_teller));
        assert_eq!(
            list.get_binary_status(&m_v9, &b_v5_teller),
            BinaryStatus::Unknown
        );

        // v5-only measurement allows v5 binary and isolates out v9 binaries.
        assert!(list.is_binary_allowed(&m_v5, &b_v5_teller));
        assert_eq!(
            list.get_binary_status(&m_v5, &b_v9_plaid),
            BinaryStatus::Unknown
        );
        assert_eq!(
            list.get_binary_status(&m_v5, &b_v9_teller),
            BinaryStatus::Unknown
        );

        // Revoking a binary on one measurement does not affect other measurements.
        list.revoke_binary(m_shared, b_v5_teller);
        assert_eq!(
            list.get_binary_status(&m_shared, &b_v5_teller),
            BinaryStatus::Revoked
        );
        assert!(list.is_binary_allowed(&m_v5, &b_v5_teller));
        assert!(list.is_binary_allowed(&m_shared, &b_v9_plaid));

        // Revoking a measurement revokes its binaries without affecting other measurements.
        list.revoke_measurement(m_v9);
        assert_eq!(
            list.get_binary_status(&m_v9, &b_v9_plaid),
            BinaryStatus::Revoked
        );
        assert!(!list.is_measurement_allowed(&m_v9));
        assert!(list.is_binary_allowed(&m_shared, &b_v9_plaid));
    }

    #[test]
    fn rejects_invalid_compact_releases_schema() {
        // Unknown top-level field (matches `#[serde(deny_unknown_fields)]` in 67cf90d).
        let unknown_field = r#"{
          "extra": true,
          "measurements": [],
          "binaries": []
        }"#;
        assert!(ReleaseAllowlist::from_releases_json(unknown_field).is_err());

        // Undeclared binary hash referenced by a measurement.
        let undeclared_binary = r#"{
          "measurements": [
            {
              "platform": "snp",
              "measurement": "0e2c1c8f1ac8c42e0334192c5ce2c809b8a9a6f43c746e474b0da355819f05064ee89318297a837b6fbcb3f0133a207e",
              "label": "bdp v9.0.0",
              "binaries": ["511807f4a242afe781279c23ab6ffad121ece2346caa794520da49855c7c47ac"]
            }
          ],
          "binaries": []
        }"#;
        assert!(ReleaseAllowlist::from_releases_json(undeclared_binary).is_err());

        // Unreferenced binary hash in top-level `binaries`.
        let unreferenced_binary = r#"{
          "measurements": [
            {
              "platform": "snp",
              "measurement": "0e2c1c8f1ac8c42e0334192c5ce2c809b8a9a6f43c746e474b0da355819f05064ee89318297a837b6fbcb3f0133a207e",
              "label": "bdp v9.0.0",
              "binaries": ["511807f4a242afe781279c23ab6ffad121ece2346caa794520da49855c7c47ac"]
            }
          ],
          "binaries": [
            {
              "name": "nondev/plaid-server",
              "sha256": "511807f4a242afe781279c23ab6ffad121ece2346caa794520da49855c7c47ac"
            },
            {
              "name": "nondev/teller-server",
              "sha256": "00be2990c60e0945ec1225ad726d081b6577181a736893eb2ae7dd1096121a3a"
            }
          ]
        }"#;
        assert!(ReleaseAllowlist::from_releases_json(unreferenced_binary).is_err());

        // Duplicate measurement entry.
        let dup_measurement = r#"{
          "measurements": [
            {
              "platform": "snp",
              "measurement": "0e2c1c8f1ac8c42e0334192c5ce2c809b8a9a6f43c746e474b0da355819f05064ee89318297a837b6fbcb3f0133a207e",
              "label": "bdp v9.0.0",
              "binaries": ["511807f4a242afe781279c23ab6ffad121ece2346caa794520da49855c7c47ac"]
            },
            {
              "platform": "snp",
              "measurement": "0e2c1c8f1ac8c42e0334192c5ce2c809b8a9a6f43c746e474b0da355819f05064ee89318297a837b6fbcb3f0133a207e",
              "label": "bdp v9.0.0 dup",
              "binaries": ["511807f4a242afe781279c23ab6ffad121ece2346caa794520da49855c7c47ac"]
            }
          ],
          "binaries": [
            {
              "name": "nondev/plaid-server",
              "sha256": "511807f4a242afe781279c23ab6ffad121ece2346caa794520da49855c7c47ac"
            }
          ]
        }"#;
        assert!(ReleaseAllowlist::from_releases_json(dup_measurement).is_err());
    }

    #[test]
    fn parses_releases_json_and_tracks_shared_measurement_distinct_binaries() {
        let mut list =
            ReleaseAllowlist::from_releases_json(SAMPLE_RELEASES_JSON).expect("parse sample");
        assert_eq!(list.release_count(), 2);
        assert_eq!(list.measurement_count(), 1);

        let m = measurement_bytes(
            "0e2c1c8f1ac8c42e0334192c5ce2c809b8a9a6f43c746e474b0da355819f05064ee89318297a837b6fbcb3f0133a207e",
        );
        let b9 = sha256_bytes("511807f4a242afe781279c23ab6ffad121ece2346caa794520da49855c7c47ac");
        let b8 = sha256_bytes("91ec1516d68852901ae25b8c7317bf3096519d63d21784e5d74e3565955d1358");
        let unknown = [0xFFu8; 32];

        assert!(list.is_binary_allowed(&m, &b9));
        assert!(list.is_binary_allowed(&m, &b8));
        assert!(!list.is_binary_allowed(&m, &unknown));
        assert_eq!(list.get_binary_status(&m, &unknown), BinaryStatus::Unknown);

        // Revoking v8.1.2 binary leaves v9.0.0 allowed.
        list.revoke_binary(m, b8);
        assert_eq!(list.get_binary_status(&m, &b8), BinaryStatus::Revoked);
        assert!(list.is_binary_allowed(&m, &b9));

        // Revoking measurement revokes v9.0.0 as well.
        list.revoke_measurement(m);
        assert_eq!(list.get_binary_status(&m, &b9), BinaryStatus::Revoked);
        assert!(!list.is_measurement_allowed(&m));
    }
}
