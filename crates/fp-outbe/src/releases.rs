//! Parser and in-memory allowlist for `releases.json`.
//!
//! Supports both:
//! - The compact `{ "environments": [...] }` format, where each environment
//!   lists its SNP launch measurements and the binaries allowed for each one.
//! - The raw upstream `bdp-release-registry-index` format (`{ "releases": [...] }`), where
//!   multiple BDP releases (e.g. `v8.1.2` and `v9.0.0`) share the same VM `launch_measurement`
//!   while carrying distinct binary SHA-256 digests.

use std::collections::{HashMap, HashSet};

use serde::Deserialize;

/// Status of a `(platform, measurement, binary_hash)` tuple in `BdpEnclaveRegistry`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum BinaryHashStatus {
    /// Never registered.
    Unknown = 0,
    /// Registered and active.
    Allowed = 1,
    /// Explicitly revoked (or its parent measurement was revoked).
    Revoked = 2,
}

impl BinaryHashStatus {
    /// Decode from the Solidity `IBdpEnclaveRegistry.BinaryHashStatus` enum value.
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Unknown),
            1 => Some(Self::Allowed),
            2 => Some(Self::Revoked),
            _ => None,
        }
    }
}

/// TEE platform enum matching `IBdpEnclaveRegistry.Platform`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum TeePlatform {
    /// Empty sentinel.
    None = 0,
    /// AMD SEV-SNP (48-byte launch measurement).
    Snp = 1,
}

/// Compact format grouping binaries by sets of launch measurements.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvironmentsIndex {
    environments: Vec<EnvironmentEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvironmentEntry {
    id: String,
    release_version: String,
    measurements: Vec<EnvironmentMeasurement>,
    binaries: Vec<EnvironmentBinary>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvironmentMeasurement {
    platform: String,
    hash: String,
    #[serde(rename = "label")]
    _label: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvironmentBinary {
    name: String,
    hash: String,
    release_version: String,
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

fn decode_environment_hash<const N: usize>(hash: &str, ctx: &str) -> Result<[u8; N], String> {
    if hash.len() != N * 2
        || !hash
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(format!(
            "{ctx}: expected {} lowercase hex characters",
            N * 2
        ));
    }
    let mut bytes = [0; N];
    hex::decode_to_slice(hash, &mut bytes).map_err(|e| format!("{ctx}: invalid hash: {e}"))?;
    if bytes == [0; N] {
        return Err(format!("{ctx}: zero hash"));
    }
    Ok(bytes)
}

fn object_entries<'a>(
    entry: &'a serde_json::Value,
    field: &str,
) -> Result<&'a [serde_json::Value], String> {
    let entries = entry[field]
        .as_array()
        .ok_or_else(|| format!("releases.json: {field} must be an array"))?;
    if !entries.iter().all(serde_json::Value::is_object) {
        return Err(format!("releases.json: {field} entries must be objects"));
    }
    Ok(entries)
}

/// In-memory `(measurement, binary_hash)` allowlist seeded from `releases.json` or governance updates.
#[derive(Debug, Clone, Default)]
pub struct ReleaseAllowlist {
    measurements: HashSet<[u8; 48]>,
    revoked_measurements: HashSet<[u8; 48]>,
    binaries: HashMap<([u8; 48], [u8; 32]), BinaryHashStatus>,
    release_count: usize,
}

impl ReleaseAllowlist {
    /// Parse a `releases.json` document (auto-detecting the compact
    /// `{ "environments" }` format or the raw `{ "releases" }` format) and seed
    /// every allowed SNP `(measurement, binary_sha256)` pair as [`BinaryHashStatus::Allowed`].
    pub fn from_releases_json(json_str: &str) -> Result<Self, String> {
        let value: serde_json::Value =
            serde_json::from_str(json_str).map_err(|e| format!("parse releases.json: {e}"))?;
        let Some(obj) = value.as_object() else {
            return Err("parse releases.json: expected JSON object".to_string());
        };

        if obj.contains_key("environments") {
            // Serde also accepts positional arrays for structs in JSON.
            for env in object_entries(&value, "environments")? {
                object_entries(env, "measurements")?;
                object_entries(env, "binaries")?;
            }
            let index: EnvironmentsIndex = serde_json::from_str(json_str)
                .map_err(|e| format!("parse environments releases.json: {e}"))?;
            Self::from_environments(index)
        } else if obj.contains_key("releases") {
            let index: ReleasesIndex = serde_json::from_value(value)
                .map_err(|e| format!("parse raw releases.json: {e}"))?;
            Self::from_raw(index)
        } else {
            Err(
                "parse releases.json: expected compact {\"environments\"} or raw {\"releases\"} format"
                    .to_string(),
            )
        }
    }

    fn from_environments(index: EnvironmentsIndex) -> Result<Self, String> {
        if index.environments.is_empty() {
            return Err("releases.json has no environments".to_string());
        }

        let mut out = Self::default();
        let mut ids = HashSet::new();
        let mut measurement_sets = HashSet::new();
        for env in &index.environments {
            if env.id.trim().is_empty() {
                return Err("environment id is empty".to_string());
            }
            let ctx = format!("environment {}", env.id);
            if !ids.insert(&env.id) {
                return Err(format!("{ctx}: duplicate id"));
            }
            if env.release_version.trim().is_empty() {
                return Err(format!("{ctx}: release_version is empty"));
            }

            let mut measurements = HashSet::with_capacity(env.measurements.len());
            for m in &env.measurements {
                if m.platform != "snp" {
                    return Err(format!(
                        "{ctx}: unsupported measurement platform {}",
                        m.platform
                    ));
                }
                let hash =
                    decode_environment_hash(&m.hash, &format!("{ctx} measurement {}", m.hash))?;
                if !measurements.insert(hash) {
                    return Err(format!("{ctx}: duplicate measurement hash {}", m.hash));
                }
            }

            let mut binaries = HashSet::with_capacity(env.binaries.len());
            for b in &env.binaries {
                let binary_ctx = format!("{ctx} binary {}", b.name);
                if b.release_version.trim().is_empty() {
                    return Err(format!("{binary_ctx}: release_version is empty"));
                }
                let hash = decode_environment_hash(&b.hash, &binary_ctx)?;
                if !binaries.insert(hash) {
                    return Err(format!("{ctx}: duplicate binary hash {}", b.hash));
                }
                for &measurement in &measurements {
                    out.binaries
                        .insert((measurement, hash), BinaryHashStatus::Allowed);
                }
            }
            out.measurements.extend(&measurements);

            let mut measurement_set: Vec<_> = measurements.into_iter().collect();
            measurement_set.sort_unstable();
            if !measurement_sets.insert(measurement_set) {
                return Err(format!("{ctx}: duplicate measurement set"));
            }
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
                    out.binaries.insert((m, hash), BinaryHashStatus::Allowed);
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
            .insert((measurement, binary_hash), BinaryHashStatus::Allowed);
    }

    /// Revoke a specific `(measurement, binary_hash)` pair.
    pub fn revoke_binary(&mut self, measurement: [u8; 48], binary_hash: [u8; 32]) {
        self.binaries
            .insert((measurement, binary_hash), BinaryHashStatus::Revoked);
    }

    /// Revoke an entire VM launch measurement (all binaries under it become `Revoked`).
    pub fn revoke_measurement(&mut self, measurement: [u8; 48]) {
        self.revoked_measurements.insert(measurement);
    }

    /// Query status matching `IBdpEnclaveRegistry.binaryHashStatus`.
    pub fn get_binary_status(
        &self,
        measurement: &[u8; 48],
        binary_hash: &[u8; 32],
    ) -> BinaryHashStatus {
        match self.binaries.get(&(*measurement, *binary_hash)).copied() {
            Some(BinaryHashStatus::Allowed) if self.revoked_measurements.contains(measurement) => {
                BinaryHashStatus::Revoked
            }
            Some(s) => s,
            None => BinaryHashStatus::Unknown,
        }
    }

    /// Query whether `(measurement, binary_hash)` is currently allowed.
    pub fn is_binary_allowed(&self, measurement: &[u8; 48], binary_hash: &[u8; 32]) -> bool {
        self.get_binary_status(measurement, binary_hash) == BinaryHashStatus::Allowed
    }

    /// Query whether `measurement` is active (registered and not revoked).
    pub fn is_measurement_allowed(&self, measurement: &[u8; 48]) -> bool {
        self.measurements.contains(measurement) && !self.revoked_measurements.contains(measurement)
    }

    /// Number of releases parsed from a raw `releases.json` index
    /// (`0` for the compact environments format, which does not enumerate individual releases).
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

    fn environments_fixture() -> serde_json::Value {
        let measurement = |byte| {
            serde_json::json!({
                "platform": "snp",
                "hash": hex::encode([byte; 48]),
                "label": "BDP SNP measurement",
            })
        };
        let binary = |name, byte, release_version| {
            serde_json::json!({
                "name": name,
                "hash": hex::encode([byte; 32]),
                "release_version": release_version,
            })
        };
        serde_json::json!({
            "environments": [
                {
                    "id": "bdp-3",
                    "release_version": "3.0.0",
                    "measurements": [measurement(0x11u8), measurement(0x22)],
                    "binaries": [
                        binary("nondev/plaid-server", 0x44u8, "3.0.0"),
                        binary("nondev/teller-server", 0x55, "3.0.0"),
                    ],
                },
                {
                    "id": "bdp-5",
                    "release_version": "5.1.3",
                    "measurements": [measurement(0x33), measurement(0x11)],
                    "binaries": [binary("nondev/plaid-server", 0x66, "5.1.3")],
                },
            ],
        })
    }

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
    fn parses_environments_and_allows_binaries_only_for_their_measurements() {
        let list = ReleaseAllowlist::from_releases_json(&environments_fixture().to_string())
            .expect("parse environments releases.json");
        assert_eq!(list.release_count(), 0);
        assert_eq!(list.measurement_count(), 3);

        let shared = [0x11; 48];
        let bdp_3 = [0x22; 48];
        let bdp_5 = [0x33; 48];

        for binary in [[0x44; 32], [0x55; 32]] {
            assert!(list.is_binary_allowed(&shared, &binary));
            assert!(list.is_binary_allowed(&bdp_3, &binary));
            assert_eq!(
                list.get_binary_status(&bdp_5, &binary),
                BinaryHashStatus::Unknown
            );
        }
        let binary = [0x66; 32];
        assert!(list.is_binary_allowed(&shared, &binary));
        assert!(list.is_binary_allowed(&bdp_5, &binary));
        assert_eq!(
            list.get_binary_status(&bdp_3, &binary),
            BinaryHashStatus::Unknown
        );
    }

    #[test]
    fn rejects_invalid_environment_fields() {
        use serde_json::json;

        for (field, value, expected_error) in [
            ("/environments", json!([]), "no environments"),
            ("/environments/0/id", json!(""), "id is empty"),
            (
                "/environments/0/release_version",
                json!(""),
                "release_version is empty",
            ),
            ("/environments/1/id", json!("bdp-3"), "duplicate id"),
            (
                "/environments/0/measurements/0/platform",
                json!("tdx"),
                "unsupported measurement platform",
            ),
            (
                "/environments/0/measurements/0/hash",
                json!("00".repeat(48)),
                "zero hash",
            ),
            (
                "/environments/0/measurements/0/hash",
                json!("11".repeat(47)),
                "96 lowercase hex",
            ),
            (
                "/environments/0/measurements/0/hash",
                json!("AA".repeat(48)),
                "96 lowercase hex",
            ),
            (
                "/environments/0/binaries/0/hash",
                json!("00".repeat(32)),
                "zero hash",
            ),
            (
                "/environments/0/binaries/0/hash",
                json!("44".repeat(33)),
                "64 lowercase hex",
            ),
            (
                "/environments/0/binaries/0/hash",
                json!("gg".repeat(32)),
                "64 lowercase hex",
            ),
        ] {
            let mut fixture = environments_fixture();
            *fixture.pointer_mut(field).unwrap() = value;
            let error = ReleaseAllowlist::from_releases_json(&fixture.to_string()).unwrap_err();
            assert!(error.contains(expected_error), "{field}: {error}");
        }
    }

    #[test]
    fn rejects_empty_or_missing_binary_release_version() {
        let mut fixture = environments_fixture();
        for version in ["", " \t\n"] {
            fixture["environments"][0]["binaries"][0]["release_version"] =
                serde_json::json!(version);
            let error = ReleaseAllowlist::from_releases_json(&fixture.to_string()).unwrap_err();
            assert!(
                error.contains("binary nondev/plaid-server: release_version is empty"),
                "{error}"
            );
        }

        fixture["environments"][0]["binaries"][0]
            .as_object_mut()
            .unwrap()
            .remove("release_version");
        let error = ReleaseAllowlist::from_releases_json(&fixture.to_string()).unwrap_err();
        assert!(error.contains("missing field `release_version`"), "{error}");
    }

    #[test]
    fn rejects_unknown_environment_fields_at_each_level() {
        for path in [
            "",
            "/environments/0",
            "/environments/0/measurements/0",
            "/environments/0/binaries/0",
        ] {
            let mut fixture = environments_fixture();
            fixture.pointer_mut(path).unwrap()["extra"] = serde_json::json!(true);
            let error = ReleaseAllowlist::from_releases_json(&fixture.to_string()).unwrap_err();
            assert!(error.contains("unknown field"), "{path}: {error}");
        }
    }

    #[test]
    fn rejects_positional_array_entries_in_environments() {
        use serde_json::json;

        for (path, value) in [
            ("/environments/0", json!(["env", "3.0.0", [], []])),
            (
                "/environments/0/measurements/0",
                json!(["snp", "11".repeat(48), "SNP"]),
            ),
            (
                "/environments/0/binaries/0",
                json!(["nondev/plaid-server", "44".repeat(32), "3.0.0"]),
            ),
        ] {
            let mut fixture = environments_fixture();
            *fixture.pointer_mut(path).unwrap() = value;
            let error = ReleaseAllowlist::from_releases_json(&fixture.to_string()).unwrap_err();
            assert!(error.contains("entries must be objects"), "{path}: {error}");
        }
    }

    #[test]
    fn rejects_duplicate_hashes_within_an_environment() {
        for (entries, expected_error) in [
            ("measurements", "duplicate measurement hash"),
            ("binaries", "duplicate binary hash"),
        ] {
            let mut fixture = environments_fixture();
            let entries = &mut fixture["environments"][0][entries];
            entries[1]["hash"] = entries[0]["hash"].clone();
            let error = ReleaseAllowlist::from_releases_json(&fixture.to_string()).unwrap_err();
            assert!(error.contains(expected_error), "{error}");
        }
    }

    #[test]
    fn rejects_duplicate_measurement_sets_in_different_orders() {
        let mut fixture = environments_fixture();
        let environments = fixture["environments"].as_array_mut().unwrap();
        let mut measurements = environments[0]["measurements"].clone();
        measurements.as_array_mut().unwrap().reverse();
        measurements[0]["label"] = serde_json::json!("Different label");
        environments[1]["measurements"] = measurements;
        let error = ReleaseAllowlist::from_releases_json(&fixture.to_string()).unwrap_err();
        assert!(error.contains("duplicate measurement set"), "{error}");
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
        assert_eq!(
            list.get_binary_status(&m, &unknown),
            BinaryHashStatus::Unknown
        );

        // Revoking v8.1.2 binary leaves v9.0.0 allowed.
        list.revoke_binary(m, b8);
        assert_eq!(list.get_binary_status(&m, &b8), BinaryHashStatus::Revoked);
        assert!(list.is_binary_allowed(&m, &b9));

        // Revoking measurement revokes v9.0.0 as well.
        list.revoke_measurement(m);
        assert_eq!(list.get_binary_status(&m, &b9), BinaryHashStatus::Revoked);
        assert!(!list.is_measurement_allowed(&m));
    }
}
