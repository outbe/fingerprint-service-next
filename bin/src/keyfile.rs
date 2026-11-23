//! An ed25519 private key on disk: the one secret a host holds when its identity is declared
//! rather than derived from a shared seed.
//!
//! **Format: 64 hex characters, optional trailing newline. Nothing else.** The raw 32 bytes
//! would be `encode()`/`decode()` with no extra code, and PEM is what a TLS-shaped stack would
//! reach for, but neither is right here: the operator has to publish this key's PUBLIC half in
//! the same notation the peer list uses, and that notation is lowercase unprefixed hex, because
//! that is what `Display for PublicKey` emits. Hex also survives a secret manager, a
//! `kubectl create secret`, a terminal copy-paste and a diff; raw bytes survive none of them.
//! Reading accepts either case (an operator may paste from a tool that upcases); writing always
//! emits lowercase.
//!
//! **No error in this module ever names a byte of the file's contents** — only its path. That
//! includes the "not hex" case, where the underlying decoder would happily report the offending
//! character and its index.
//!
//! Note that, unlike a public key, there is no such thing as a malformed ed25519 private key:
//! every 32-byte string is a valid seed. The length check is the whole gate, which is why it is
//! explicit and why the permission check matters.

use std::fs;
use std::io::Write as _;
use std::path::Path;

use anyhow::Context as _;
use commonware_codec::{Copying, DecodeExt as _, Encode as _};
use zeroize::Zeroizing;

use fp_core::ed25519::PrivateKey;

/// The on-disk payload length: a 32-byte ed25519 seed as hex.
const HEX_LEN: usize = 64;

/// Load the private key at `path`, checking its permissions first.
///
/// Errors name the path and the rule that was broken, never the file's contents.
pub fn read_private_key(path: &Path) -> anyhow::Result<PrivateKey> {
    check_permissions(path)?;
    let raw = fs::read_to_string(path)
        .with_context(|| format!("reading the private key file {}", path.display()))?;
    let text = Zeroizing::new(
        raw.trim_matches(|c: char| c.is_ascii_whitespace())
            .to_owned(),
    );
    if text.len() != HEX_LEN {
        anyhow::bail!(
            "the private key file {} holds {} characters; expected exactly {HEX_LEN} hex \
             characters (a 32-byte ed25519 seed), with an optional trailing newline. \
             Generate one with `cli keygen`.",
            path.display(),
            text.len(),
        );
    }
    // Deliberately NOT propagating the decoder's error: it names the offending character.
    let bytes = Zeroizing::new(hex::decode(text.as_str()).map_err(|_| {
        anyhow::anyhow!(
            "the private key file {} is not hex: expected exactly {HEX_LEN} hex characters \
             (a 32-byte ed25519 seed).",
            path.display()
        )
    })?);
    // The codec `Read`/`Write` impls are the only public route between `PrivateKey` and raw
    // bytes — `ed25519::core` is crate-private, and there is no `TryFrom`/`FromStr`.
    PrivateKey::decode(Copying(bytes.as_slice())).map_err(|_| {
        anyhow::anyhow!(
            "the private key file {} did not decode as an ed25519 key",
            path.display()
        )
    })
}

/// Write `key` to `path` as 64 lowercase hex characters plus a newline.
///
/// Refuses to overwrite an existing file — silently replacing a host's identity is how a node
/// ends up unauthenticated against a peer list that still carries its old public key. On unix
/// the file is created `0o600` at `open` time, so it is never briefly world-readable.
pub fn write_private_key(path: &Path, key: &PrivateKey) -> anyhow::Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut file = opts.open(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => anyhow::anyhow!(
            "refusing to overwrite the existing private key file {} — a host's identity is in \
             its peer list, so replacing it silently makes this node unauthenticated. Remove it \
             deliberately if that is what you mean.",
            path.display()
        ),
        _ => anyhow::Error::new(e)
            .context(format!("creating the private key file {}", path.display())),
    })?;
    let text = Zeroizing::new(hex::encode(Zeroizing::new(key.encode().to_vec())));
    writeln!(file, "{}", text.as_str())
        .with_context(|| format!("writing the private key file {}", path.display()))?;
    Ok(())
}

/// Reject a key file that any account other than its owner can read.
///
/// Checks group/other bits only. It deliberately does NOT require a particular owner uid: the
/// deploy image runs as the non-root `fs` user and the key is bind-mounted, so the file must be
/// readable by that uid rather than by root.
#[cfg(unix)]
pub fn check_permissions(path: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let meta = fs::metadata(path)
        .with_context(|| format!("reading the private key file {}", path.display()))?;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        anyhow::bail!(
            "the private key file {} is readable beyond its owner (mode {mode:04o}); \
             run `chmod 600 {}`",
            path.display(),
            path.display(),
        );
    }
    Ok(())
}

/// Non-unix targets carry no equivalent mode bits; the read still fails if the file is absent.
#[cfg(not(unix))]
pub fn check_permissions(path: &Path) -> anyhow::Result<()> {
    fs::metadata(path)
        .with_context(|| format!("reading the private key file {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use commonware_cryptography::Signer as _;
    use commonware_math::algebra::Random as _;
    use rand::{rngs::StdRng, SeedableRng};

    /// A per-test directory under the system temp dir (no dev-dependency on `tempfile`).
    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("fp-keyfile-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    fn a_key() -> PrivateKey {
        PrivateKey::random(StdRng::seed_from_u64(9))
    }

    #[test]
    fn write_then_read_round_trips_the_identity() {
        let dir = scratch("roundtrip");
        let path = dir.join("node.key");
        let key = a_key();
        write_private_key(&path, &key).expect("write");

        // The file is exactly what an operator is told it is: 64 hex chars + a newline.
        let text = fs::read_to_string(&path).expect("read back");
        assert_eq!(text.len(), HEX_LEN + 1, "64 hex characters and one newline");
        assert!(text.ends_with('\n'));
        assert_eq!(
            text.trim_end(),
            text.trim_end().to_lowercase(),
            "written hex is lowercase"
        );

        let loaded = read_private_key(&path).expect("read");
        assert_eq!(
            loaded.public_key(),
            key.public_key(),
            "round-trip changed the identity"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// Whatever a tool upcased on the way through, the key still loads.
    #[test]
    fn an_uppercase_file_still_loads() {
        let dir = scratch("uppercase");
        let path = dir.join("node.key");
        let key = a_key();
        write_private_key(&path, &key).expect("write");
        let text = fs::read_to_string(&path)
            .expect("read back")
            .trim_end()
            .to_uppercase();
        fs::write(&path, text).expect("rewrite");
        assert_eq!(
            read_private_key(&path).expect("read").public_key(),
            key.public_key()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn writing_refuses_to_overwrite() {
        let dir = scratch("overwrite");
        let path = dir.join("node.key");
        let key = a_key();
        write_private_key(&path, &key).expect("first write");
        let Err(e) = write_private_key(&path, &a_key()) else {
            panic!("the second write must be refused");
        };
        let msg = e.to_string();
        assert!(msg.contains("refusing to overwrite"), "got: {msg}");
        assert!(
            msg.contains(&path.display().to_string()),
            "error must name the path, got: {msg}"
        );
        // And the original key is untouched.
        assert_eq!(
            read_private_key(&path).expect("read").public_key(),
            key.public_key()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_group_readable_key_is_rejected() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = scratch("perms");
        let path = dir.join("node.key");
        write_private_key(&path, &a_key()).expect("write");
        // What `write_private_key` creates is already correct.
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600,
            "a fresh key file must be owner-only"
        );

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod");
        let Err(e) = read_private_key(&path) else {
            panic!("0644 must be rejected")
        };
        let msg = e.to_string();
        assert!(msg.contains("readable beyond its owner"), "got: {msg}");
        assert!(
            msg.contains(&path.display().to_string()),
            "error must name the path, got: {msg}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_missing_file_names_the_path() {
        let dir = scratch("missing");
        let path = dir.join("absent.key");
        let Err(e) = read_private_key(&path) else {
            panic!("a missing file must be an error")
        };
        assert!(
            format!("{e:#}").contains(&path.display().to_string()),
            "error must name the path, got: {e:#}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// The two malformed-content cases. Both must name the path and NEITHER may echo any part
    /// of what the file held — an error string is the one place a secret leaks by accident.
    #[test]
    fn malformed_contents_are_rejected_without_echoing_them() {
        let dir = scratch("malformed");
        for (name, contents, why) in [
            (
                "short.key",
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde",
                "63 chars",
            ),
            (
                "long.key",
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0",
                "65 chars",
            ),
            ("empty.key", "", "empty"),
            (
                "nonhex.key",
                "zz23456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "not hex",
            ),
        ] {
            let path = dir.join(name);
            fs::write(&path, contents).expect("write fixture");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
            }
            let Err(e) = read_private_key(&path) else {
                panic!("{why} must be rejected")
            };
            let msg = format!("{e:#}");
            assert!(
                msg.contains(&path.display().to_string()),
                "{why}: must name the path: {msg}"
            );
            for chunk in [&contents[..contents.len().min(8)], contents] {
                assert!(
                    chunk.is_empty() || !msg.contains(chunk),
                    "{why}: the error echoed the file's contents: {msg}"
                );
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// Logging a `PrivateKey` must stay impossible by construction, so a future refactor that
    /// adds `?key` to a `tracing` call cannot leak it. (The PUBLIC half is safe and is exactly
    /// what an operator needs to see when their key is not in the peer list.)
    #[test]
    fn a_private_key_never_renders_its_bytes() {
        let key = a_key();
        let debug = format!("{key:?}");
        let display = format!("{key}");
        assert!(
            debug.contains("REDACTED"),
            "Debug must be redacted, got: {debug}"
        );
        assert!(
            display.contains("REDACTED"),
            "Display must be redacted, got: {display}"
        );
        let hex_bytes = hex::encode(key.encode());
        assert!(!debug.contains(&hex_bytes) && !display.contains(&hex_bytes));
    }
}
