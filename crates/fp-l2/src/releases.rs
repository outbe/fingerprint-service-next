//! Parser and in-memory allowlist for `releases.json` (`bdp-release-registry-index`).
//!
//! Matches the exact schema vendored in `outbe-chain-reforge/fingerprint/crates/enclaveregistry/data/releases.json`,
//! where multiple BDP releases (e.g. `v8.1.2` and `v9.0.0`) share the same VM `launch_measurement`
//! while carrying distinct binary SHA-256 digests.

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

/// In-memory `(measurement, binary_hash)` allowlist seeded from `releases.json` or governance updates.
#[derive(Debug, Clone, Default)]
pub struct ReleaseAllowlist {
    measurements: HashSet<[u8; 48]>,
    revoked_measurements: HashSet<[u8; 48]>,
    binaries: HashMap<([u8; 48], [u8; 32]), BinaryStatus>,
    release_count: usize,
}

impl ReleaseAllowlist {
    /// Parse a `releases.json` document and seed every `(measurement, binary_sha256)` pair
    /// belonging to each SNP release as [`BinaryStatus::Allowed`].
    pub fn from_releases_json(json_str: &str) -> Result<Self, String> {
        let index: ReleasesIndex =
            serde_json::from_str(json_str).map_err(|e| format!("parse releases.json: {e}"))?;
        let mut out = Self {
            release_count: index.releases.len(),
            ..Default::default()
        };
        for rel in &index.releases {
            let mut rel_measurements = Vec::new();
            for m in &rel.measurements {
                if !m.platform.eq_ignore_ascii_case("snp") {
                    continue;
                }
                let raw = hex::decode(m.measurement.trim_start_matches("0x")).map_err(|e| {
                    format!("release {}: invalid measurement hex: {e}", rel.version)
                })?;
                let arr: [u8; 48] = raw.try_into().map_err(|v: Vec<u8>| {
                    format!(
                        "release {}: measurement must be 48 bytes, got {}",
                        rel.version,
                        v.len()
                    )
                })?;
                out.measurements.insert(arr);
                rel_measurements.push(arr);
            }
            for b in &rel.binaries {
                let raw = hex::decode(b.sha256.trim_start_matches("0x"))
                    .map_err(|e| format!("release {}: invalid binary sha256: {e}", rel.version))?;
                let hash: [u8; 32] = raw.try_into().map_err(|v: Vec<u8>| {
                    format!(
                        "release {}: binary sha256 must be 32 bytes, got {}",
                        rel.version,
                        v.len()
                    )
                })?;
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

    /// Number of releases parsed from `releases.json`.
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

    #[test]
    fn parses_releases_json_and_tracks_shared_measurement_distinct_binaries() {
        let mut list =
            ReleaseAllowlist::from_releases_json(SAMPLE_RELEASES_JSON).expect("parse sample");
        assert_eq!(list.release_count(), 2);
        assert_eq!(list.measurement_count(), 1);

        let m: [u8; 48] = hex::decode(
            "0e2c1c8f1ac8c42e0334192c5ce2c809b8a9a6f43c746e474b0da355819f05064ee89318297a837b6fbcb3f0133a207e",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let b9: [u8; 32] =
            hex::decode("511807f4a242afe781279c23ab6ffad121ece2346caa794520da49855c7c47ac")
                .unwrap()
                .try_into()
                .unwrap();
        let b8: [u8; 32] =
            hex::decode("91ec1516d68852901ae25b8c7317bf3096519d63d21784e5d74e3565955d1358")
                .unwrap()
                .try_into()
                .unwrap();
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
