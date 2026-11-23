//! This host's **DKG share on disk** — the durable half of what a restarted node needs to
//! rejoin its committee without dragging every peer through a fresh DKG.
//!
//! `keyfile` holds this host's *identity*; this module holds this host's *key material for one
//! `(epoch, generation)`*. One file per `(epoch, generation)`:
//! `<storage_dir>/share-e{epoch}-g{generation}.bin`, never a rewritten multi-generation file, so
//! adding a reshare generation cannot corrupt the generation that is currently serving and the
//! S4 expiry erase is a per-epoch glob rather than a read-modify-write.
//!
//! # The security trade, stated as a trade
//!
//! **Before this module existed, a `k_e` share lived only in RAM: a stolen disk yielded nothing.**
//! After it, a share for a **LIVE** epoch sits on disk between restarts, so whoever can read that
//! file can act as that committee member — still needing `t-1` others, and still never
//! reconstructing `k_e`, but that is a real reduction in the disk-theft posture. It is bought
//! deliberately: the alternative is that any single node's reboot needs a committee-wide DKG, and
//! a directory restored without a matching share is worse than useless (the fresh DKG's `PK_e`
//! contradicts the finalized one and the node comes up stuck — see [`crate::boot`]).
//!
//! What bounds the trade:
//!
//! * **`0o600` at `open` time** (never briefly group-readable), owned by the running uid — uid
//!   `10001` `fs` in the deploy image, which already owns `/data`. The read path refuses a file
//!   any other account can read, in the same wording [`crate::keyfile`] uses.
//! * **Deliberately NOT in the dedup metadata store.** The management snapshot rides
//!   `stage_sidecar` inside the `*_ckpt` partition, and the recovery halt text tells operators to
//!   *restore that partition from a backup* — so a share in there would make every copy or backup
//!   of the dedup store a key leak. It is a separate file so it can be handled as key material.
//! * **Deleted the moment the epoch expires** (S4 forward secrecy), disk before memory. See
//!   [`crate::boot::expiry_action`].
//! * **Zeroized in memory and in every encoded buffer.** The secret scalar itself is
//!   `Secret<Scalar>` (`ZeroizeOnDrop`, `Debug`/`Display` are `[REDACTED]`), so the only thing this
//!   module has to be careful about is the *serialized* form: `Encode::encode()` yields
//!   `bytes::Bytes`, which cannot be zeroized, so both the write and the read path use a
//!   `Zeroizing<Vec<u8>>` and the raw `Write`/`Read` codec instead.
//!
//! Two operator consequences follow and are documented in `deploy/README.md`: a backup or snapshot
//! of the `/data` volume **is key material**, and because the file is deleted when the epoch
//! expires, a backup taken while the epoch was live **outlives** the S4 erase.
//!
//! # Format
//!
//! ```text
//! [u8 format_version = 2][u32 epoch][u32 generation]
//! [Share][Output<Var, ed25519::PublicKey>]            — the OPRF lane (k_e)
//! [Share][Output<Var, ed25519::PublicKey>]            — the attestation lane (s_e)
//! ```
//!
//! All commonware codec, no bespoke serialization. Both lanes of one generation live in ONE
//! record, so a host never rejoins holding one key without the other. Neither sharing is
//! stored: each is its `output.public().clone()`, exactly how the ceremony builds its
//! `DkgShare`, so storing it would create a second, divergeable copy of the key. `Share` is a
//! fixed 36 bytes and its `Read` rejects a zero scalar. `Output`'s read cfg is `(NonZeroU32(committee size), ModeVersion::v0())` — the
//! size **this process resolved** — so a file from a differently-sized committee fails to decode
//! rather than decoding into something plausible. `epoch`/`generation` sit in the body as well as
//! the name, so a renamed or hand-copied file is caught. The version byte is judged on the read
//! path with an operator message and never best-effort decoded, mirroring the management
//! snapshot's `SNAPSHOT_FORMAT`.
//!
//! **No error in this module ever names a byte of a file's contents** — only its path.
//!
//! # Dealer-log transcripts (`transcript-r{round}-{digest}.bin`)
//!
//! The same directory also holds the round's **dealer-log transcripts** — the durable half of
//! [`fp_p2p::ShareStore::persist_log`]: the raw `SignedDealerLog` bytes whose SHA-256 digest the
//! FS agreement pinned (S6, forever). A pinned round must be completable from these files after
//! the attempt that pinned it has returned — that is the whole reason they exist (the ceremony
//! seeds a retry's gathered set from them and serves peers' fetches from them).
//!
//! Unlike the share record, a transcript is **broadcast material** — a dealer's commitments plus
//! per-player *encrypted* shares, already sent to every peer during the round — so its bytes are
//! deliberately **not** zeroized on the write or read path (the `ShareStore::persist_log`
//! contract states the same). Every other rule of this module applies verbatim: owner-only
//! `0o600` at `open` time, permission-gate **before** the read, atomic tmp → fsync → rename
//! publication, fsynced directory. A transcript's identity IS its digest (the name carries it,
//! and the ceremony re-verifies every loaded entry end-to-end before trusting it), so the body
//! is the raw bytes with no version byte or codec of its own — store what you serve,
//! byte-for-byte.
//!
//! Transcripts retire with their **epoch**, never with their round: `round` is the packed
//! `fp_types::key_round(epoch, generation)` (epoch in the high 32 bits), on either lane (the
//! attestation lane sets `fp_types::ATT_LANE_BIT`), so [`delete_epoch`] recovers the epoch from
//! every transcript name with `fp_types::round_epoch` and sweeps both lanes together with the
//! epoch's share files in the one S4 erase call.

use std::fs;
use std::io::Write as _;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use commonware_codec::{Copying, EncodeSize as _, Read as _, ReadExt as _, Write as _};
use commonware_cryptography::bls12381::primitives::sharing::ModeVersion;
use zeroize::Zeroizing;

use fp_core::{FpSuite, Share, Sharing};
use fp_p2p::DkgOutput;
use fp_types::Suite;

/// The BLS variant under our OPRF `Suite` (`Sharing<Var>` is the DKG's public output).
type Var = <Suite as FpSuite>::Variant;

/// The body format this build writes and understands. **Never renumber** — it names durable
/// bytes. A body carrying any other version is refused with an operator message rather than
/// decoded on a best-effort basis.
///
/// Version 2 carries the attestation lane's share and output after the OPRF lane's.
pub const SHARE_FORMAT: u8 = 2;

/// Filename prefix of a persisted share, and the `.tmp` suffix an interrupted write leaves.
const NAME_PREFIX: &str = "share-e";
/// Filename prefix of a persisted dealer-log transcript:
/// `transcript-r{round}-{digest-hex}.bin` (see the module doc's transcript section).
const LOG_PREFIX: &str = "transcript-r";
/// Filename suffix of a complete persisted share.
const NAME_SUFFIX: &str = ".bin";
/// Suffix of the staging file the atomic write renames from.
const TMP_SUFFIX: &str = ".tmp";
/// The probe file [`ensure_writable`] creates and removes.
const PROBE_NAME: &str = ".share-write-probe";

/// This node's durable DKG record for one `(epoch, generation)`.
///
/// `(share, output)` per lane is the minimum that reconstructs a full `fp_p2p::DkgShare`:
/// the ceremony builds that struct as `sharing: output.public().clone()` per lane. The
/// outputs are not optional even though only the secret shares are needed to *serve*: the
/// reshare driver feeds them forward as `previous` / `previous_att`, which also gates dealer
/// legitimacy in the next round.
pub struct PersistedShare {
    /// The key epoch this share belongs to.
    pub epoch: u32,
    /// The reshare generation (0 = the boot DKG).
    pub generation: u32,
    /// This node's secret OPRF share of `k_e`.
    pub share: Share,
    /// The full OPRF-lane output — `PK_e`, the sharing, and the transcript the next reshare needs.
    pub output: DkgOutput,
    /// This node's secret attestation share of `s_e`.
    pub att_share: Share,
    /// The full attestation-lane output — `PK_att`, its sharing, its transcript.
    pub att_output: DkgOutput,
}

impl PersistedShare {
    /// The public sharing (`PK_e` + every `Y_{e,i}`) this share belongs to — the single copy,
    /// derived from `output` rather than stored beside it.
    pub fn sharing(&self) -> &Sharing<Var> {
        self.output.public()
    }

    /// The attestation sharing (`PK_att` + every `Y_att_{e,i}`), derived from `att_output`.
    pub fn att_sharing(&self) -> &Sharing<Var> {
        self.att_output.public()
    }

    /// This node's participant index for the epoch.
    pub fn index(&self) -> u32 {
        self.share.index.get()
    }

    /// Encode the body into a zeroizing buffer. Deliberately not `Encode::encode()`, which
    /// returns a `bytes::Bytes` that cannot be zeroized.
    fn to_body(&self) -> Zeroizing<Vec<u8>> {
        let size = 1
            + self.epoch.encode_size()
            + self.generation.encode_size()
            + self.share.encode_size()
            + self.output.encode_size()
            + self.att_share.encode_size()
            + self.att_output.encode_size();
        let mut buf: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(size));
        SHARE_FORMAT.write(&mut *buf);
        self.epoch.write(&mut *buf);
        self.generation.write(&mut *buf);
        self.share.write(&mut *buf);
        self.output.write(&mut *buf);
        self.att_share.write(&mut *buf);
        self.att_output.write(&mut *buf);
        buf
    }

    /// Decode a body, judging the version byte first and checking that the `(epoch, generation)`
    /// inside matches the file's name.
    ///
    /// `committee_size` is the participant count **this process resolved**; it is the `Output`
    /// read cfg, so a record dealt by a differently-sized committee is refused here rather than
    /// decoded into something plausible.
    fn from_body(
        body: &[u8],
        path: &Path,
        expect: (u32, u32),
        committee_size: usize,
    ) -> anyhow::Result<Self> {
        let mut buf = Copying(body);
        let version = u8::read(&mut buf).map_err(|_| truncated(path))?;
        if version != SHARE_FORMAT {
            anyhow::bail!(
                "the DKG share file {} carries body format version {version}; this build writes \
                 and reads version {SHARE_FORMAT}. Do not downgrade: restart the matching binary, \
                 or delete this node's share files AND its `fs-*` FS store so the committee \
                 re-runs the DKG.",
                path.display()
            );
        }
        let epoch = u32::read(&mut buf).map_err(|_| truncated(path))?;
        let generation = u32::read(&mut buf).map_err(|_| truncated(path))?;
        if (epoch, generation) != expect {
            anyhow::bail!(
                "the DKG share file {} holds (epoch {epoch}, generation {generation}) but its name \
                 says (epoch {}, generation {}); a share file must not be renamed or copied \
                 between epochs.",
                path.display(),
                expect.0,
                expect.1,
            );
        }
        let n = NonZeroU32::new(u32::try_from(committee_size).unwrap_or(u32::MAX)).ok_or_else(
            || {
                anyhow::anyhow!(
                    "cannot read the DKG share file {}: this process resolved an EMPTY committee.",
                    path.display()
                )
            },
        )?;
        let mut lane = |what: &str| -> anyhow::Result<(Share, DkgOutput)> {
            let share = Share::read(&mut buf).map_err(|_| {
                anyhow::anyhow!(
                    "the DKG share file {} does not hold a valid BLS {what} share (a zero scalar is refused).",
                    path.display()
                )
            })?;
            let output = DkgOutput::read_cfg(&mut buf, &(n, ModeVersion::v0())).map_err(|_| {
                anyhow::anyhow!(
                    "the DKG share file {} does not hold a {what} DKG output for a committee of \
                     {committee_size} participants — it was written by a differently-sized \
                     committee, or it is corrupt.",
                    path.display()
                )
            })?;
            Ok((share, output))
        };
        let (share, output) = lane("OPRF")?;
        let (att_share, att_output) = lane("attestation")?;
        if !buf.0.is_empty() {
            anyhow::bail!(
                "the DKG share file {} has trailing bytes after the record.",
                path.display()
            );
        }
        Ok(Self {
            epoch,
            generation,
            share,
            output,
            att_share,
            att_output,
        })
    }
}

/// The one error text for a short body — deliberately not the codec's, which names offsets.
fn truncated(path: &Path) -> anyhow::Error {
    anyhow::anyhow!(
        "the DKG share file {} is truncated (it does not hold a whole record); an interrupted \
         write leaves a `{TMP_SUFFIX}` file instead, so this file was damaged after it was renamed \
         into place.",
        path.display()
    )
}

/// The path of the share file for `(epoch, generation)` under `dir`.
pub fn share_path(dir: &Path, epoch: u32, generation: u32) -> PathBuf {
    dir.join(format!("{NAME_PREFIX}{epoch}-g{generation}{NAME_SUFFIX}"))
}

/// `(epoch, generation)` if `name` is a complete share-file name.
fn parse_share_name(name: &str) -> Option<(u32, u32)> {
    let rest = name.strip_prefix(NAME_PREFIX)?.strip_suffix(NAME_SUFFIX)?;
    let (epoch, generation) = rest.split_once("-g")?;
    Some((epoch.parse().ok()?, generation.parse().ok()?))
}

/// Fail **now**, at boot phase 1, if this node cannot write its share where it will have to.
///
/// Deliberately before the mesh-warmup sleep and before the DKG: a mis-owned `/data` bind mount
/// (the image runs as uid `10001`) then fails in seconds with a path-naming error, instead of
/// after a completed committee-wide DKG whose share cannot be kept.
pub fn ensure_writable(dir: &Path) -> anyhow::Result<()> {
    fs::create_dir_all(dir)
        .with_context(|| format!("creating the node storage directory {}", dir.display()))?;
    let probe = dir.join(PROBE_NAME);
    let _ = fs::remove_file(&probe);
    let mut file = open_owner_only(&probe)?;
    file.write_all(b"probe").with_context(|| {
        format!(
            "writing a probe file in the node storage directory {}",
            dir.display()
        )
    })?;
    drop(file);
    fs::remove_file(&probe)
        .with_context(|| format!("removing the probe file {}", probe.display()))?;
    Ok(())
}

/// Create (or truncate) `path` `0o600` **at `open` time**, so it is never briefly group-readable.
fn open_owner_only(path: &Path) -> anyhow::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    opts.open(path)
        .with_context(|| format!("creating {} (owner-only)", path.display()))
}

/// Persist `record` durably and atomically: staging file → `sync_all` → `rename` → fsync the
/// parent directory.
///
/// A torn write can only ever be a `{TMP_SUFFIX}` file, which [`list_shares`] sweeps at the next
/// boot. Deliberately **not** `keyfile`'s `create_new(true)`: an identity key must never be
/// silently replaced, but a share file is only the durable image of a value this process already
/// holds, and rename-over is what buys atomicity. (The one rewrite path in practice is a reshare
/// round retried for the same generation after a post-`dkg_run` failure.)
pub fn write_share(dir: &Path, record: &PersistedShare) -> anyhow::Result<()> {
    fs::create_dir_all(dir)
        .with_context(|| format!("creating the node storage directory {}", dir.display()))?;
    let final_path = share_path(dir, record.epoch, record.generation);
    let tmp_path = final_path.with_extension(format!("bin{TMP_SUFFIX}"));
    let body = record.to_body();
    {
        let mut file = open_owner_only(&tmp_path)?;
        file.write_all(&body)
            .with_context(|| format!("writing the DKG share file {}", tmp_path.display()))?;
        file.sync_all()
            .with_context(|| format!("fsyncing the DKG share file {}", tmp_path.display()))?;
    }
    fs::rename(&tmp_path, &final_path).with_context(|| {
        format!(
            "renaming {} into place as {}",
            tmp_path.display(),
            final_path.display()
        )
    })?;
    sync_dir(dir)?;
    Ok(())
}

/// fsync a directory so a `rename` or `unlink` in it is durable. A crash after an un-fsynced
/// unlink could otherwise resurrect a deleted share — which is exactly the S4 hole this whole
/// module is careful about.
fn sync_dir(dir: &Path) -> anyhow::Result<()> {
    let handle = fs::File::open(dir).with_context(|| {
        format!(
            "opening the node storage directory {} to fsync it",
            dir.display()
        )
    })?;
    // A directory fsync is not portable; where it is refused, the rename/unlink is still ordered
    // by the filesystem and the `.tmp` sweep covers the rest.
    match handle.sync_all() {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => Ok(()),
        Err(e) => Err(anyhow::Error::new(e).context(format!(
            "fsyncing the node storage directory {}",
            dir.display()
        ))),
    }
}

/// The persisted generations of `epoch` under `dir`, **ascending**, sweeping any stray staging
/// file left by an interrupted write on the way.
///
/// A missing directory is not an error: it is the fresh-store case (and with `FP_STORAGE_DIR`
/// unset the storage directory is a per-process temp dir, so every boot is a fresh store).
pub fn list_shares(dir: &Path, epoch: u32) -> anyhow::Result<Vec<u32>> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(anyhow::Error::new(e).context(format!(
                "listing the node storage directory {}",
                dir.display()
            )))
        }
    };
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry
            .with_context(|| format!("listing the node storage directory {}", dir.display()))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !name.starts_with(NAME_PREFIX) {
            continue;
        }
        // A staging file is garbage by construction: the rename is what publishes a share.
        if name.ends_with(TMP_SUFFIX) {
            let path = entry.path();
            tracing::warn!(path = %path.display(), "sweeping an interrupted DKG share write");
            let _ = fs::remove_file(&path);
            continue;
        }
        if let Some((e, g)) = parse_share_name(name) {
            if e == epoch {
                found.push(g);
            }
        }
    }
    found.sort_unstable();
    Ok(found)
}

/// Every epoch with at least one persisted share generation under `dir` — the S4
/// wall-clock backstop's "what is still on disk" enumeration
/// (`docs/consensus-time.md` §6). The same directory walk as [`list_shares`] (a missing
/// directory is the fresh-store case), minus the staging-file sweep — the backstop needs
/// only the epoch set, and the sweep stays with the read paths.
pub fn epochs_on_disk(dir: &Path) -> anyhow::Result<std::collections::BTreeSet<u32>> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Default::default()),
        Err(e) => {
            return Err(anyhow::Error::new(e).context(format!(
                "listing the node storage directory {}",
                dir.display()
            )))
        }
    };
    let mut found = std::collections::BTreeSet::new();
    for entry in entries {
        let entry = entry
            .with_context(|| format!("listing the node storage directory {}", dir.display()))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !name.starts_with(NAME_PREFIX) || name.ends_with(TMP_SUFFIX) {
            continue;
        }
        if let Some((e, _)) = parse_share_name(name) {
            found.insert(e);
        }
    }
    Ok(found)
}

/// Reject a share file that any account other than its owner can read — the gate that runs
/// **before** the read. Same check and wording as [`crate::keyfile::check_permissions`]
/// (group/other bits only; deliberately no particular owner uid, for the same bind-mount
/// reason documented there), differing only in naming what the file is.
#[cfg(unix)]
fn check_permissions_of(path: &Path, what: &str) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let meta =
        fs::metadata(path).with_context(|| format!("reading the {what} {}", path.display()))?;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        anyhow::bail!(
            "the {what} {} is readable beyond its owner (mode {mode:04o}); run `chmod 600 {}`",
            path.display(),
            path.display(),
        );
    }
    Ok(())
}

/// Non-unix targets carry no equivalent mode bits; the read still fails if the file is absent.
#[cfg(not(unix))]
fn check_permissions_of(path: &Path, what: &str) -> anyhow::Result<()> {
    fs::metadata(path).with_context(|| format!("reading the {what} {}", path.display()))?;
    Ok(())
}

/// Read the share for `(epoch, generation)`, checking the file's permissions **before** opening it.
pub fn read_share(
    dir: &Path,
    epoch: u32,
    generation: u32,
    committee_size: usize,
) -> anyhow::Result<PersistedShare> {
    let path = share_path(dir, epoch, generation);
    check_permissions_of(&path, "DKG share file")?;
    let body = Zeroizing::new(
        fs::read(&path)
            .with_context(|| format!("reading the DKG share file {}", path.display()))?,
    );
    PersistedShare::from_body(&body, &path, (epoch, generation), committee_size)
}

/// Every persisted record for `epoch`, ascending by generation — the boot decision's `P`.
pub fn load_epoch(
    dir: &Path,
    epoch: u32,
    committee_size: usize,
) -> anyhow::Result<Vec<PersistedShare>> {
    list_shares(dir, epoch)?
        .into_iter()
        .map(|g| read_share(dir, epoch, g, committee_size))
        .collect()
}

/// Keep only the newest `keep` persisted generations of `epoch` (the same window the node ring
/// and the directory keep), deleting the rest.
///
/// Order relative to the in-memory ring prune is irrelevant: an aged-out generation has no `Y_i`
/// in the directory, so neither copy is usable. A failure here is logged by the caller, never
/// fatal.
pub fn prune_shares(dir: &Path, epoch: u32, keep: usize) -> anyhow::Result<Vec<u32>> {
    let keep = keep.max(1);
    let present = list_shares(dir, epoch)?;
    let Some(&newest) = present.last() else {
        return Ok(Vec::new());
    };
    let floor = newest.saturating_sub(keep as u32 - 1);
    let mut removed = Vec::new();
    for g in present.into_iter().filter(|g| *g < floor) {
        let path = share_path(dir, epoch, g);
        fs::remove_file(&path).with_context(|| {
            format!("deleting the superseded DKG share file {}", path.display())
        })?;
        removed.push(g);
    }
    if !removed.is_empty() {
        sync_dir(dir)?;
    }
    Ok(removed)
}

/// **S4 forward secrecy on disk**: delete every persisted generation of `epoch` — matching
/// `FpNode::forget_epoch`'s whole-epoch removal so no generation is left behind — **and sweep
/// the epoch's dealer-log transcripts** (every `transcript-r{round}-…` file whose round's high
/// 32 bits name this epoch — the packed `fp_types::key_round` parsed back out of the name).
/// Returns the generations deleted.
///
/// An absent file (or an absent directory) is `Ok` with nothing deleted — the point is the
/// post-condition, not the transition. The directory is fsynced, so the unlink cannot be undone
/// by a crash. A share-file delete failure is an error (the caller withholds the epoch's expiry
/// verdict and retries — the file is key material); a transcript delete failure is only logged:
/// a transcript is broadcast material, and failing the erase over a PUBLIC leftover would keep
/// the epoch's SECRET share alive in memory — the exact inversion of the risk.
pub fn delete_epoch(dir: &Path, epoch: u32) -> anyhow::Result<Vec<u32>> {
    let present = list_shares(dir, epoch)?;
    let mut removed = Vec::new();
    for g in present {
        let path = share_path(dir, epoch, g);
        match fs::remove_file(&path) {
            Ok(()) => removed.push(g),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(anyhow::Error::new(e).context(format!(
                    "deleting the expired DKG share file {} (S4 forward secrecy)",
                    path.display()
                )))
            }
        }
    }
    let swept = sweep_epoch_transcripts(dir, epoch);
    if !removed.is_empty() || swept {
        sync_dir(dir)?;
    }
    Ok(removed)
}

/// The transcript half of [`delete_epoch`]: remove every transcript (complete or `.tmp`) whose
/// round belongs to `epoch`. Best-effort — a failure is logged, never returned (see
/// [`delete_epoch`] for why) — and returns whether anything was unlinked (so the caller knows
/// to fsync the directory).
fn sweep_epoch_transcripts(dir: &Path, epoch: u32) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    let mut swept = false;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !name.starts_with(LOG_PREFIX) {
            continue;
        }
        // An interrupted transcript write retires with its epoch too.
        let clean = name.strip_suffix(TMP_SUFFIX).unwrap_or(name);
        let Some((round, _)) = parse_transcript_name(clean) else {
            continue;
        };
        if fp_types::round_epoch(round) != epoch {
            continue;
        }
        let path = entry.path();
        match fs::remove_file(&path) {
            Ok(()) => swept = true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => tracing::warn!(
                epoch,
                path = %path.display(),
                error = %e,
                "could not delete an expired epoch's DKG transcript (broadcast material — the \
                 share erase proceeds; the leftover is harmless)"
            ),
        }
    }
    swept
}

// ----- dealer-log transcripts (the fp_p2p::ShareStore round-durability half) -----

/// The path of the transcript file for `(round, digest)` under `dir`.
pub fn transcript_path(dir: &Path, round: u64, digest: &[u8; 32]) -> PathBuf {
    dir.join(format!(
        "{LOG_PREFIX}{round}-{}{NAME_SUFFIX}",
        hex::encode(digest)
    ))
}

/// `(round, digest)` if `name` is a complete transcript-file name. Anything else — a `.tmp`
/// straggler, a truncated or non-hex digest — is `None`, and every caller skips it: the
/// ceremony re-verifies each loaded entry end-to-end, so a misnamed file can only ever be
/// ignored, never trusted.
fn parse_transcript_name(name: &str) -> Option<(u64, [u8; 32])> {
    let rest = name.strip_prefix(LOG_PREFIX)?.strip_suffix(NAME_SUFFIX)?;
    let (round, digest_hex) = rest.split_once('-')?;
    let digest: [u8; 32] = hex::decode(digest_hex).ok()?.try_into().ok()?;
    Some((round.parse().ok()?, digest))
}

/// Persist one dealer-log transcript durably and atomically — the filesystem behind
/// [`fp_p2p::ShareStore::persist_log`].
///
/// **Idempotent**: the digest names the content (the ceremony computes it over exactly these
/// bytes and the agreement pins it), so an existing file for `(round, digest)` already IS this
/// record and the call is an `Ok` no-op. **Atomic**: same staging discipline as
/// [`write_share`] — `0o600` at `open`, staging file → `sync_all` → `rename` → directory
/// fsync — so `Ok` means durable under the final name and a torn write can only be a
/// `{TMP_SUFFIX}` file (swept by [`load_transcripts`]). Deliberately **no zeroizing buffer**,
/// unlike [`write_share`]: a dealer log is broadcast material (commitments + per-player
/// *encrypted* shares, already sent to every peer), per the `ShareStore::persist_log` contract.
pub fn write_transcript(
    dir: &Path,
    round: u64,
    digest: &[u8; 32],
    raw: &[u8],
) -> anyhow::Result<()> {
    fs::create_dir_all(dir)
        .with_context(|| format!("creating the node storage directory {}", dir.display()))?;
    let final_path = transcript_path(dir, round, digest);
    if final_path.exists() {
        return Ok(()); // the digest names the content: an existing record is this record
    }
    let tmp_path = final_path.with_extension(format!("bin{TMP_SUFFIX}"));
    {
        let mut file = open_owner_only(&tmp_path)?;
        file.write_all(raw)
            .with_context(|| format!("writing the DKG transcript file {}", tmp_path.display()))?;
        file.sync_all()
            .with_context(|| format!("fsyncing the DKG transcript file {}", tmp_path.display()))?;
    }
    fs::rename(&tmp_path, &final_path).with_context(|| {
        format!(
            "renaming {} into place as {}",
            tmp_path.display(),
            final_path.display()
        )
    })?;
    sync_dir(dir)?;
    Ok(())
}

/// Every transcript persisted for `round` under `dir`, as `(digest, raw signed-log bytes)`
/// pairs — the filesystem behind [`fp_p2p::ShareStore::load_logs`].
///
/// Failure-tolerant by that contract: an entry that fails the permission gate (the same
/// gate-before-read as the share file — a transcript is written `0o600` and served back to
/// peers, so a file some other account can tamper with is skipped, not trusted) or the read
/// itself is logged and skipped, a stray `.tmp` is swept, a malformed name is skipped, and a
/// missing directory is simply empty. The ceremony re-verifies every returned entry
/// end-to-end (decode + signature + digest + dealer-set membership) before trusting it.
pub fn load_transcripts(dir: &Path, round: u64) -> Vec<([u8; 32], Vec<u8>)> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) => {
            if e.kind() != std::io::ErrorKind::NotFound {
                tracing::warn!(
                    dir = %dir.display(),
                    error = %e,
                    "could not list the node storage directory for DKG transcripts"
                );
            }
            return Vec::new();
        }
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !name.starts_with(LOG_PREFIX) {
            continue;
        }
        let path = entry.path();
        // A staging file is garbage by construction: the rename is what publishes a record.
        if name.ends_with(TMP_SUFFIX) {
            tracing::warn!(path = %path.display(), "sweeping an interrupted DKG transcript write");
            let _ = fs::remove_file(&path);
            continue;
        }
        let Some((r, digest)) = parse_transcript_name(name) else {
            tracing::warn!(
                path = %path.display(),
                "skipping a DKG transcript file with an unparseable name"
            );
            continue;
        };
        if r != round {
            continue;
        }
        if let Err(err) = check_permissions_of(&path, "DKG transcript file") {
            tracing::warn!(
                path = %path.display(),
                error = %format!("{err:#}"),
                "skipping a DKG transcript readable beyond its owner"
            );
            continue;
        }
        match fs::read(&path) {
            Ok(raw) => found.push((digest, raw)),
            Err(err) => tracing::warn!(
                path = %path.display(),
                error = %err,
                "skipping an unreadable DKG transcript"
            ),
        }
    }
    found
}

/// Delete every transcript persisted for `round` — the filesystem behind
/// [`fp_p2p::ShareStore::prune_round`]. Best-effort-durable per that contract: removals are
/// followed by a directory fsync, failures are logged and swallowed (a stale transcript
/// re-verifies or is ignored). The ceremony never calls this — transcripts retire with their
/// epoch through [`delete_epoch`] — so the fn exists for operational tooling and the seam's
/// completeness.
pub fn prune_transcripts(dir: &Path, round: u64) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut swept = false;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let clean = name.strip_suffix(TMP_SUFFIX).unwrap_or(name);
        let Some((r, _)) = parse_transcript_name(clean) else {
            continue;
        };
        if r != round {
            continue;
        }
        let path = entry.path();
        match fs::remove_file(&path) {
            Ok(()) => swept = true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => tracing::warn!(
                round,
                path = %path.display(),
                error = %e,
                "could not prune a DKG transcript (best-effort; the leftover is harmless)"
            ),
        }
    }
    if swept {
        if let Err(err) = sync_dir(dir) {
            tracing::warn!(
                round,
                error = %format!("{err:#}"),
                "could not fsync the storage directory after pruning DKG transcripts"
            );
        }
    }
}

/// The `fp_p2p::ShareStore` over one node's storage directory — what the DKG **ceremony
/// itself** persists through: each round's dealer-log transcripts as they become proposable /
/// pinned / fetched, and the completed `(share, output)` before `run` returns (the one owner
/// of durability — bin's `CeremonyRound` adapter only supplies this store, it never persists).
///
/// The trait lives in `fp-p2p` beside `DkgShare`; the filesystem path lives here, because a
/// consensus/p2p crate has no business knowing one.
#[derive(Clone)]
pub struct ShareFileStore {
    dir: PathBuf,
}

impl ShareFileStore {
    /// Persist into `dir` (this node's storage directory).
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// The directory this store writes into.
    pub fn path(&self) -> &Path {
        &self.dir
    }

    /// Every epoch with persisted share material in this store — see [`epochs_on_disk`].
    pub fn epochs_on_disk(&self) -> anyhow::Result<std::collections::BTreeSet<u32>> {
        epochs_on_disk(&self.dir)
    }
}

impl fp_p2p::ShareStore for ShareFileStore {
    fn persist(
        &self,
        epoch: u32,
        generation: u32,
        share: &Share,
        output: &DkgOutput,
        att_share: &Share,
        att_output: &DkgOutput,
        keep: usize,
    ) -> Result<(), String> {
        let record = PersistedShare {
            epoch,
            generation,
            share: share.clone(),
            output: output.clone(),
            att_share: att_share.clone(),
            att_output: att_output.clone(),
        };
        write_share(&self.dir, &record).map_err(|e| format!("{e:#}"))?;
        // The disk is the FOURTH consumer of the one retention number `N = active_generations` (the
        // others: this host's share ring, the directory's `keep_generations`, and the Evaluate
        // actor's pinned-view window). A prune failure is not fatal — a stale file is harmless, and
        // an aged-out generation has no `Y_i` in the directory — so it is logged, not returned.
        match prune_shares(&self.dir, epoch, keep) {
            Ok(pruned) if !pruned.is_empty() => {
                tracing::info!(
                    epoch,
                    ?pruned,
                    keep,
                    "pruned superseded persisted DKG shares"
                );
            }
            Ok(_) => {}
            Err(err) => tracing::warn!(
                epoch,
                error = %format!("{err:#}"),
                "could not prune superseded persisted DKG shares"
            ),
        }
        Ok(())
    }

    fn persist_log(&self, round: u64, digest: &[u8; 32], raw: &[u8]) -> Result<(), String> {
        write_transcript(&self.dir, round, digest, raw).map_err(|e| format!("{e:#}"))
    }

    fn load_logs(&self, round: u64) -> Vec<([u8; 32], Vec<u8>)> {
        load_transcripts(&self.dir, round)
    }

    fn prune_round(&self, round: u64) {
        prune_transcripts(&self.dir, round);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use commonware_codec::Encode as _;
    use commonware_cryptography::bls12381::dkg::feldman_desmedt::deal;
    use commonware_cryptography::bls12381::primitives::sharing::Mode;
    use commonware_cryptography::ed25519;
    use commonware_cryptography::Signer as _;
    use commonware_math::algebra::Random as _;
    use commonware_utils::ordered::Set;
    use fp_core::N3f1;
    use rand::{rngs::StdRng, SeedableRng};

    /// A per-test directory under the system temp dir (no dev-dependency on `tempfile`).
    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("fp-sharefile-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    /// A genuine `(Share, Output<Var, ed25519::PublicKey>)` pair for an `n`-member committee, via
    /// commonware's own trusted dealing helper. It is the real `Output` type the reshare driver
    /// feeds forward as `previous`, which is what the codec has to survive — a hand-built
    /// look-alike would not exercise the `Summary`/`dealers`/`players`/`revealed` fields.
    fn a_record(epoch: u32, generation: u32, n: usize) -> PersistedShare {
        let mut rng = StdRng::seed_from_u64(0xD1CE + n as u64);
        let players: Set<ed25519::PublicKey> = Set::try_from(
            (0..n)
                .map(|_| ed25519::PrivateKey::random(&mut rng).public_key())
                .collect::<Vec<_>>(),
        )
        .expect("distinct player keys");
        let (output, shares) =
            deal::<Var, ed25519::PublicKey, N3f1>(&mut rng, Mode::NonZeroCounter, players.clone())
                .expect("deal");
        let (att_output, att_shares) =
            deal::<Var, ed25519::PublicKey, N3f1>(&mut rng, Mode::NonZeroCounter, players)
                .expect("deal");
        let share = shares.values()[0].clone();
        let att_share = att_shares.values()[0].clone();
        PersistedShare {
            epoch,
            generation,
            share,
            output,
            att_share,
            att_output,
        }
    }

    #[test]
    fn write_then_read_round_trips_the_record() {
        let dir = scratch("roundtrip");
        let rec = a_record(7, 2, 4);
        write_share(&dir, &rec).expect("write");

        let back = read_share(&dir, 7, 2, 4).expect("read");
        assert_eq!(back.epoch, 7);
        assert_eq!(back.generation, 2);
        assert_eq!(
            back.index(),
            rec.index(),
            "round-trip changed the share index"
        );
        assert_eq!(
            back.share.public::<Var>().encode(),
            rec.share.public::<Var>().encode(),
            "round-trip changed the secret share"
        );
        assert_eq!(
            back.sharing().public().encode(),
            rec.sharing().public().encode(),
            "round-trip changed PK_e"
        );
        assert_eq!(
            back.att_share.public::<Var>().encode(),
            rec.att_share.public::<Var>().encode(),
            "round-trip changed the attestation share"
        );
        assert_eq!(
            back.att_sharing().public().encode(),
            rec.att_sharing().public().encode(),
            "round-trip changed PK_att"
        );
        assert_ne!(
            back.sharing().public().encode(),
            back.att_sharing().public().encode(),
            "two keys"
        );
        assert_eq!(list_shares(&dir, 7).expect("list"), vec![2]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_fresh_file_is_owner_only_and_a_loosened_one_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = scratch("perms");
        let rec = a_record(1, 0, 4);
        write_share(&dir, &rec).expect("write");
        let path = share_path(&dir, 1, 0);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600,
            "a fresh share file must be owner-only"
        );

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod");
        let Err(e) = read_share(&dir, 1, 0, 4) else {
            panic!("0644 must be rejected")
        };
        let msg = format!("{e:#}");
        assert!(msg.contains("readable beyond its owner"), "got: {msg}");
        assert!(
            msg.contains("DKG share file"),
            "the wording must name what the file is: {msg}"
        );
        assert!(
            msg.contains(&path.display().to_string()),
            "must name the path: {msg}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// Every malformed body is refused, each names the path, and NONE echoes any 8-byte chunk of
    /// the file — an error string is the one place a secret leaks by accident.
    #[test]
    fn malformed_bodies_are_refused_without_echoing_them() {
        let dir = scratch("malformed");
        let rec = a_record(3, 0, 4);
        write_share(&dir, &rec).expect("write");
        let path = share_path(&dir, 3, 0);
        let good = fs::read(&path).expect("read back");

        let mut wrong_version = good.clone();
        wrong_version[0] = SHARE_FORMAT + 1;
        let mut wrong_epoch = good.clone();
        wrong_epoch[1..5].copy_from_slice(&99u32.to_be_bytes());

        for (why, bytes) in [
            ("truncated", good[..good.len() - 1].to_vec()),
            ("empty", Vec::new()),
            ("trailing bytes", [good.clone(), vec![0u8]].concat()),
            ("unknown version", wrong_version),
            ("renamed file", wrong_epoch),
        ] {
            fs::write(&path, &bytes).expect("write fixture");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
            }
            let Err(e) = read_share(&dir, 3, 0, 4) else {
                panic!("{why} must be rejected")
            };
            let msg = format!("{e:#}");
            assert!(
                msg.contains(&path.display().to_string()),
                "{why}: must name the path: {msg}"
            );
            for window in bytes.windows(8) {
                assert!(
                    !msg.as_bytes().windows(8).any(|w| w == window),
                    "{why}: the error echoed the file's contents: {msg}"
                );
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// A record dealt by a differently-sized committee must fail to decode rather than decode into
    /// something plausible — that is the whole reason the `Output` cfg is the resolved `n`.
    #[test]
    fn a_record_from_another_committee_size_is_refused() {
        let dir = scratch("size");
        write_share(&dir, &a_record(0, 0, 5)).expect("write");
        let Err(e) = read_share(&dir, 0, 0, 2) else {
            panic!("a 5-participant record must not decode as a 2-participant one")
        };
        assert!(format!("{e:#}").contains("2 participants"), "got: {e:#}");
        // …and it still reads under the size it was dealt at.
        assert!(
            read_share(&dir, 0, 0, 5).is_ok(),
            "the record itself is intact"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// A staging file is swept, never decoded, and never listed as a generation.
    #[test]
    fn a_stray_staging_file_is_swept() {
        let dir = scratch("sweep");
        write_share(&dir, &a_record(4, 1, 4)).expect("write");
        let stray = dir.join("share-e4-g9.bin.tmp");
        fs::write(&stray, b"garbage").expect("write stray");
        assert_eq!(
            list_shares(&dir, 4).expect("list"),
            vec![1],
            "a .tmp is not a generation"
        );
        assert!(!stray.exists(), "the .tmp must be swept");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prune_keeps_exactly_the_newest_n() {
        let dir = scratch("prune");
        for g in 0..5 {
            write_share(&dir, &a_record(2, g, 4)).expect("write");
        }
        assert_eq!(list_shares(&dir, 2).expect("list"), vec![0, 1, 2, 3, 4]);
        assert_eq!(prune_shares(&dir, 2, 3).expect("prune"), vec![0, 1]);
        assert_eq!(
            list_shares(&dir, 2).expect("list"),
            vec![2, 3, 4],
            "keep=3 retains the newest 3"
        );
        assert!(
            prune_shares(&dir, 2, 3).expect("prune").is_empty(),
            "prune is idempotent"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// The S4 post-condition: after `delete_epoch` nothing for that epoch is on disk, other
    /// epochs are untouched, and deleting again is `Ok`.
    #[test]
    fn delete_epoch_removes_every_generation_and_is_idempotent() {
        let dir = scratch("delete");
        for g in 0..3 {
            write_share(&dir, &a_record(5, g, 4)).expect("write");
        }
        write_share(&dir, &a_record(6, 0, 4)).expect("write other epoch");

        assert_eq!(delete_epoch(&dir, 5).expect("delete"), vec![0, 1, 2]);
        assert!(
            list_shares(&dir, 5).expect("list").is_empty(),
            "no generation of 5 may survive"
        );
        for g in 0..3 {
            assert!(
                !share_path(&dir, 5, g).exists(),
                "generation {g} is still on disk"
            );
        }
        assert_eq!(
            list_shares(&dir, 6).expect("list"),
            vec![0],
            "another epoch is untouched"
        );
        assert!(
            delete_epoch(&dir, 5).expect("second delete").is_empty(),
            "absent is Ok"
        );
        assert!(delete_epoch(&dir.join("absent"), 5)
            .expect("absent dir")
            .is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ensure_writable_creates_the_directory_and_leaves_no_probe() {
        let dir = scratch("writable").join("nested");
        ensure_writable(&dir).expect("writable");
        assert!(dir.is_dir());
        assert!(!dir.join(PROBE_NAME).exists(), "the probe must be removed");
        // Idempotent.
        ensure_writable(&dir).expect("second");
        let _ = fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn names_round_trip_through_the_parser() {
        assert_eq!(parse_share_name("share-e2907-g3.bin"), Some((2907, 3)));
        assert_eq!(parse_share_name("share-e0-g0.bin"), Some((0, 0)));
        assert_eq!(parse_share_name("share-e0-g0.bin.tmp"), None);
        assert_eq!(parse_share_name("share-e0.bin"), None);
        assert_eq!(parse_share_name("node.key"), None);
        let p = share_path(Path::new("/data/node1"), 2907, 3);
        assert_eq!(
            p.file_name().unwrap().to_str().unwrap(),
            "share-e2907-g3.bin"
        );
    }

    // ----- dealer-log transcripts -----

    use fp_p2p::ShareStore as _;

    /// A distinct 32-byte "digest" fixture (the ceremony computes real SHA-256s; the store
    /// only ever treats the digest as an opaque name component).
    fn a_digest(seed: u8) -> [u8; 32] {
        [seed; 32]
    }

    /// Round-trip through the trait: what `persist_log` wrote, `load_logs` returns
    /// byte-for-byte, keyed by digest and scoped to the round; a fresh file is owner-only.
    #[test]
    fn transcripts_round_trip_through_the_trait() {
        let dir = scratch("transcript-roundtrip");
        let store = ShareFileStore::new(dir.clone());
        let round = fp_types::key_round(2907, 3);

        store
            .persist_log(round, &a_digest(1), b"signed dealer log one")
            .expect("persist");
        store
            .persist_log(round, &a_digest(2), b"signed dealer log two")
            .expect("persist");
        store
            .persist_log(round + 1, &a_digest(3), b"another round's log")
            .expect("persist");

        let mut logs = store.load_logs(round);
        logs.sort_by_key(|(d, _)| *d);
        assert_eq!(
            logs,
            vec![
                (a_digest(1), b"signed dealer log one".to_vec()),
                (a_digest(2), b"signed dealer log two".to_vec()),
            ],
            "load_logs must return exactly this round's records, byte-for-byte"
        );
        assert_eq!(store.load_logs(round + 1).len(), 1, "rounds are disjoint");
        assert!(
            store.load_logs(round + 2).is_empty(),
            "an unknown round is simply empty"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let path = transcript_path(&dir, round, &a_digest(1));
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600,
                "a fresh transcript file must be owner-only"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// `persist_log` is idempotent (the digest names the content): re-persisting an existing
    /// `(round, digest)` is `Ok`, leaves ONE file, and the bytes are untouched.
    #[test]
    fn re_persisting_a_transcript_is_an_ok_no_op() {
        let dir = scratch("transcript-idempotent");
        let store = ShareFileStore::new(dir.clone());
        let round = fp_types::key_round(7, 0);

        store
            .persist_log(round, &a_digest(9), b"the pinned bytes")
            .expect("first persist");
        store
            .persist_log(round, &a_digest(9), b"the pinned bytes")
            .expect("re-persist is Ok");

        let files: Vec<_> = fs::read_dir(&dir)
            .expect("list")
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(LOG_PREFIX))
            .collect();
        assert_eq!(
            files.len(),
            1,
            "idempotent re-persist must not multiply files"
        );
        assert_eq!(
            store.load_logs(round),
            vec![(a_digest(9), b"the pinned bytes".to_vec())]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// **S4 sweeps transcripts with the epoch**: `delete_epoch` removes every transcript whose
    /// round names the epoch (all generations, both lanes, and `.tmp` stragglers too),
    /// leaving other epochs' transcripts untouched. `prune_round` clears exactly one round.
    #[test]
    fn delete_epoch_sweeps_the_epochs_transcripts() {
        let dir = scratch("transcript-expiry");
        let store = ShareFileStore::new(dir.clone());
        write_share(&dir, &a_record(5, 0, 4)).expect("share fixture");
        store
            .persist_log(fp_types::key_round(5, 0), &a_digest(1), b"gen-0 log")
            .expect("persist");
        store
            .persist_log(fp_types::key_round(5, 2), &a_digest(2), b"gen-2 log")
            .expect("persist");
        let att = fp_types::att_round(fp_types::key_round(5, 0));
        store
            .persist_log(att, &a_digest(5), b"attestation-lane log")
            .expect("persist");
        store
            .persist_log(fp_types::key_round(6, 0), &a_digest(3), b"other epoch")
            .expect("persist");
        // An interrupted transcript write of the expiring epoch retires with it.
        let stray = dir.join(format!(
            "{LOG_PREFIX}{}-{}{NAME_SUFFIX}{TMP_SUFFIX}",
            fp_types::key_round(5, 1),
            hex::encode(a_digest(4))
        ));
        fs::write(&stray, b"torn").expect("stray fixture");

        assert_eq!(delete_epoch(&dir, 5).expect("delete"), vec![0]);
        assert!(
            store.load_logs(fp_types::key_round(5, 0)).is_empty(),
            "gen-0 transcript survives"
        );
        assert!(
            store.load_logs(fp_types::key_round(5, 2)).is_empty(),
            "gen-2 transcript survives"
        );
        assert!(
            store.load_logs(att).is_empty(),
            "the attestation lane's transcript survives"
        );
        assert!(!stray.exists(), "the epoch's .tmp straggler must be swept");
        assert_eq!(
            store.load_logs(fp_types::key_round(6, 0)).len(),
            1,
            "another epoch's transcripts are untouched"
        );
        assert!(
            delete_epoch(&dir, 5).expect("second delete").is_empty(),
            "idempotent"
        );

        store.prune_round(fp_types::key_round(6, 0));
        assert!(
            store.load_logs(fp_types::key_round(6, 0)).is_empty(),
            "prune_round clears it"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// A malformed transcript name is skipped everywhere — never loaded, never attributed to
    /// an epoch, and a `.tmp` straggler is swept on load, not decoded.
    #[test]
    fn a_malformed_transcript_name_is_skipped() {
        let dir = scratch("transcript-malformed");
        let store = ShareFileStore::new(dir.clone());
        let round = fp_types::key_round(3, 1);
        store
            .persist_log(round, &a_digest(6), b"the real record")
            .expect("persist");
        for bad in [
            format!("{LOG_PREFIX}{round}-nothex.bin"), // non-hex digest
            format!("{LOG_PREFIX}{round}-{}.bin", hex::encode([7u8; 16])), // short digest
            format!("{LOG_PREFIX}notanumber-{}.bin", hex::encode(a_digest(8))), // bad round
            format!("{LOG_PREFIX}{round}.bin"),        // no digest at all
        ] {
            fs::write(dir.join(&bad), b"garbage").expect("bad fixture");
        }
        let tmp = dir.join(format!(
            "{LOG_PREFIX}{round}-{}{NAME_SUFFIX}{TMP_SUFFIX}",
            hex::encode(a_digest(9))
        ));
        fs::write(&tmp, b"torn").expect("tmp fixture");

        let logs = store.load_logs(round);
        assert_eq!(
            logs,
            vec![(a_digest(6), b"the real record".to_vec())],
            "only the well-named record may load"
        );
        assert!(!tmp.exists(), "the .tmp must be swept on load");
        // The malformed names are not attributable to any epoch, so the S4 sweep leaves them
        // and, crucially, does not fail over them.
        assert_eq!(
            delete_epoch(&dir, 3).expect("delete must not trip on garbage"),
            Vec::<u32>::new()
        );
        assert!(
            store.load_logs(round).is_empty(),
            "the real record retired with its epoch"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn transcript_names_round_trip_through_the_parser() {
        let round = fp_types::key_round(2907, 3);
        let p = transcript_path(Path::new("/data/node1"), round, &a_digest(0xAB));
        let name = p.file_name().unwrap().to_str().unwrap().to_owned();
        assert_eq!(parse_transcript_name(&name), Some((round, a_digest(0xAB))));
        assert_eq!(parse_transcript_name("transcript-r12-zz.bin"), None);
        assert_eq!(
            parse_transcript_name(&format!("{name}.tmp")),
            None,
            "a .tmp never parses"
        );
        assert_eq!(parse_transcript_name("share-e0-g0.bin"), None);
    }
}
