//! # GetEpoch directory service over commonware-p2p (spec-0004 §6)
//!
//! The bootstrap surface of the data plane, alongside the Evaluate actor
//! ([`eval_spawn`](crate::eval_spawn)): the `FingerprintDirectory`'s
//! `GetEpoch` surface served over p2p. A client (a gathering host, to find committee
//! endpoints + the sharing to combine against; or the front door, for `PK_e` and
//! each `Y_{e,i}`) asks for `(epoch, day)` and receives the canonical
//! `EpochInfo` — `PK_e`, the committee (`node_id`, endpoint, `Y_{e,i}`), the
//! day-derived [`EpochStatus`], and the validity window.
//!
//! The directory itself is read-only mgmt-plane state ([`EpochDirectory`],
//! finalized by the management consensus); this module only puts its `GetEpoch`
//! query/reply on the wire so peers can read it without a shared process.

use std::num::NonZeroU32;
use std::time::Duration;

use bytes::{Buf, BufMut};
use commonware_codec::varint::UInt;
use commonware_codec::{DecodeExt, Encode, EncodeSize, Error as CodecError, RangeCfg, Read, ReadExt, Write};
use commonware_cryptography::bls12381::primitives::sharing::ModeVersion;
use commonware_cryptography::ed25519::PublicKey;
use commonware_p2p::{Receiver, Recipients, Sender};
use commonware_runtime::Clock;
use futures::channel::mpsc;
use futures::{FutureExt, StreamExt};

use fp_state::management::{EpochDirectory, EpochInfo};
use fp_core::{EpochStatus, GroupKey, Sharing};

use crate::{OprfError, Suite, Var};

// Decode bounds come from `fp_state::wire` — the single source of truth shared with the
// mgmt `Command` and unified `FsCommand` codecs, so the three frames can never diverge.
use fp_state::wire::{MAX_ENDPOINT_LEN, MAX_MEMBERS, MAX_PARTICIPANTS};

// ----- wire codec: GetEpoch request / reply (commonware `Codec`, modeled on the OPRF `Frame`) -----

/// `"G"` client → directory: query `(epoch, day)`.
const TAG_GET: u8 = b'G';
/// `"F"` directory → client: the canonical epoch record.
const TAG_FOUND: u8 = b'F';
/// `"N"` directory → client: the epoch is unknown (never finalized).
const TAG_UNKNOWN: u8 = b'N';

/// A committee member as read back from the directory over the wire.
#[derive(Clone, Debug)]
pub struct DirMember {
    /// Participant index (`node_id`).
    pub node_id: u32,
    /// Network endpoint the gateway / front door fan out to.
    pub endpoint: String,
    /// `Y_{e,i} = [s_{e,i}]g_2` — the per-shard verification key.
    pub verification_key: GroupKey<Suite>,
    /// The node's ed25519 p2p public key — how a light node routes to and authenticates
    /// this committee member over the mesh when gatewaying to the committee.
    pub p2p_key: PublicKey,
}

impl Write for DirMember {
    fn write(&self, buf: &mut impl BufMut) {
        self.node_id.write(buf);
        // Length-prefixed UTF-8 endpoint (commonware has no `String` codec — same `UInt` convention
        // as `fp_state`'s member codec). Clamp to the max so a pathological endpoint can't overrun.
        let ep = self.endpoint.as_bytes();
        let ep = &ep[..ep.len().min(MAX_ENDPOINT_LEN)];
        UInt(ep.len() as u64).write(buf);
        buf.put_slice(ep);
        self.verification_key.write(buf);
        self.p2p_key.write(buf);
    }
}

impl EncodeSize for DirMember {
    fn encode_size(&self) -> usize {
        let ep_len = self.endpoint.len().min(MAX_ENDPOINT_LEN);
        self.node_id.encode_size()
            + UInt(ep_len as u64).encode_size()
            + ep_len
            + self.verification_key.encode_size()
            + self.p2p_key.encode_size()
    }
}

impl Read for DirMember {
    type Cfg = ();
    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let node_id = u32::read(buf)?;
        let len: u64 = UInt::<u64>::read(buf)?.into();
        let len = usize::try_from(len).map_err(|_| CodecError::Invalid("DirMember", "endpoint len"))?;
        if len > MAX_ENDPOINT_LEN || buf.remaining() < len {
            return Err(CodecError::Invalid("DirMember", "endpoint too long / truncated"));
        }
        let mut bytes = vec![0u8; len];
        buf.copy_to_slice(&mut bytes);
        let endpoint = String::from_utf8(bytes).map_err(|_| CodecError::Invalid("DirMember", "endpoint not utf8"))?;
        let verification_key = GroupKey::<Suite>::read(buf)?;
        let p2p_key = PublicKey::read(buf)?;
        Ok(Self { node_id, endpoint, verification_key, p2p_key })
    }
}

/// The directory record for an epoch, decoded from a `GetEpoch` reply. Mirrors
/// [`EpochInfo`] but owns its membership in a transport-friendly shape.
#[derive(Clone, Debug)]
pub struct FetchedEpoch {
    /// The epoch number.
    pub epoch: u32,
    /// The reshare generation this record is for (0 = the initial DKG) — what a light
    /// node's directory-sync compares to detect a reshare it must re-install.
    pub generation: u32,
    /// Status derived from the queried day and the epoch window.
    pub status: EpochStatus,
    /// Group public key `PK_e ∈ G2` — the front door's verification trust anchor.
    pub pk_e: GroupKey<Suite>,
    /// Committee members + their `Y_{e,i}`.
    pub members: Vec<DirMember>,
    /// First valid day.
    pub opens_day: u64,
    /// Last valid day.
    pub expires_day: u64,
    /// The finalized public sharing (`PK_e` + commitment polynomial) — a light node feeds
    /// this to its own Evaluate actor ([`eval_spawn`](crate::eval_spawn)) to Lagrange-combine
    /// the committee's shards. Public data (no secret share).
    pub sharing: Sharing<Var>,
}

impl FetchedEpoch {
    /// Build the transport record from the canonical directory [`EpochInfo`] (the serve side).
    fn from_info(info: &EpochInfo<Suite>) -> Self {
        Self {
            epoch: info.epoch,
            generation: info.generation,
            status: info.status,
            pk_e: info.pk_e,
            members: info
                .members
                .iter()
                .map(|m| DirMember {
                    node_id: m.node_id,
                    endpoint: m.endpoint.clone(),
                    verification_key: m.verification_key,
                    p2p_key: m.p2p_key.clone(),
                })
                .collect(),
            opens_day: info.opens_day,
            expires_day: info.expires_day,
            sharing: info.sharing.clone(),
        }
    }
}

/// The `GetEpoch` wire frame — commonware `Codec` (no hand-rolled offset math), modeled on the
/// OPRF [`Frame`](crate::Frame): `GroupKey`/`PublicKey`/`Sharing` use their own codecs; the member
/// vec is `RangeCfg`-bounded and self-delimiting; endpoints are `UInt`-length-prefixed; status is a
/// tagged `u8`. The variable-length `Sharing` is written LAST (a light node reconstructs a gateway
/// from it).
enum DirFrame {
    /// `"G"` client → directory: query.
    Get { epoch: u32, day: u64 },
    /// `"F"` directory → client: the canonical epoch record. Boxed so this large variant doesn't
    /// bloat the tiny `Get`/`Unknown` frames.
    Found(Box<FetchedEpoch>),
    /// `"N"` directory → client: the epoch is unknown.
    Unknown { epoch: u32 },
}

impl DirFrame {
    /// The status byte in a `Found` reply.
    fn status_tag(s: EpochStatus) -> u8 {
        match s {
            EpochStatus::Pending => 0,
            EpochStatus::Live => 1,
            EpochStatus::Expired => 2,
        }
    }

    /// Parse a status byte, rejecting an unknown tag.
    fn status_from_tag(b: u8) -> Result<EpochStatus, CodecError> {
        match b {
            0 => Ok(EpochStatus::Pending),
            1 => Ok(EpochStatus::Live),
            2 => Ok(EpochStatus::Expired),
            _ => Err(CodecError::Invalid("DirFrame", "unknown status tag")),
        }
    }
}

impl Write for DirFrame {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            DirFrame::Get { epoch, day } => {
                TAG_GET.write(buf);
                epoch.write(buf);
                day.write(buf);
            }
            DirFrame::Found(fe) => {
                TAG_FOUND.write(buf);
                fe.epoch.write(buf);
                // The generation rides right after the epoch (a wire change — coordinated
                // upgrade, same flag-day as the key_round repacking).
                fe.generation.write(buf);
                Self::status_tag(fe.status).write(buf);
                fe.opens_day.write(buf);
                fe.expires_day.write(buf);
                fe.pk_e.write(buf);
                fe.members.write(buf);
                fe.sharing.write(buf); // variable-length, LAST
            }
            DirFrame::Unknown { epoch } => {
                TAG_UNKNOWN.write(buf);
                epoch.write(buf);
            }
        }
    }
}

impl EncodeSize for DirFrame {
    fn encode_size(&self) -> usize {
        1 + match self {
            DirFrame::Get { epoch, day } => epoch.encode_size() + day.encode_size(),
            DirFrame::Found(fe) => {
                fe.epoch.encode_size()
                    + fe.generation.encode_size()
                    + 1 // status tag
                    + fe.opens_day.encode_size()
                    + fe.expires_day.encode_size()
                    + fe.pk_e.encode_size()
                    + fe.members.encode_size()
                    + fe.sharing.encode_size()
            }
            DirFrame::Unknown { epoch } => epoch.encode_size(),
        }
    }
}

impl Read for DirFrame {
    type Cfg = ();
    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Ok(match u8::read(buf)? {
            TAG_GET => DirFrame::Get { epoch: u32::read(buf)?, day: u64::read(buf)? },
            TAG_UNKNOWN => DirFrame::Unknown { epoch: u32::read(buf)? },
            TAG_FOUND => {
                let epoch = u32::read(buf)?;
                let generation = u32::read(buf)?;
                let status = Self::status_from_tag(u8::read(buf)?)?;
                let opens_day = u64::read(buf)?;
                let expires_day = u64::read(buf)?;
                let pk_e = GroupKey::<Suite>::read(buf)?;
                let members = Vec::<DirMember>::read_cfg(buf, &(RangeCfg::from(0..=MAX_MEMBERS), ()))?;
                let participants =
                    NonZeroU32::new(MAX_PARTICIPANTS).ok_or(CodecError::Invalid("DirFrame", "participants"))?;
                let sharing = Sharing::<Var>::read_cfg(buf, &(participants, ModeVersion::v0()))?;
                DirFrame::Found(Box::new(FetchedEpoch { epoch, generation, status, pk_e, members, opens_day, expires_day, sharing }))
            }
            _ => return Err(CodecError::Invalid("DirFrame", "unknown frame tag")),
        })
    }
}

// ----- directory-side GetEpoch handler -----

/// Buffer for the [`directory_refresh_channel`]: refreshes are rare (once per reshare
/// generation) and idempotent-latest, so a small buffer suffices.
const REFRESH_CAPACITY: usize = 4;

/// A typed handle feeding a [`directory_serve_refreshing`] server — push a freshly
/// re-snapshotted [`EpochDirectory`] each time a new generation is finalized. Mirrors
/// [`EvalMailbox`](crate::EvalMailbox): callers use the method; the channel stays an
/// implementation detail of the handle + server.
#[derive(Clone)]
pub struct DirectoryRefresher {
    sender: mpsc::Sender<EpochDirectory<Suite>>,
}

impl DirectoryRefresher {
    /// Offer a refreshed directory snapshot to the server. Returns whether it was
    /// **accepted** — refreshes are idempotent-latest, so on a full buffer (`false`) the
    /// caller simply re-offers on its next poll rather than blocking.
    pub fn refresh(&mut self, directory: EpochDirectory<Suite>) -> bool {
        self.sender.try_send(directory).is_ok()
    }
}

/// Create the refresh mailbox for a [`directory_serve_refreshing`] server: push snapshots
/// through the typed [`DirectoryRefresher`]; pass the receiver to the server.
pub fn directory_refresh_channel() -> (DirectoryRefresher, mpsc::Receiver<EpochDirectory<Suite>>) {
    let (sender, rx) = mpsc::channel(REFRESH_CAPACITY);
    (DirectoryRefresher { sender }, rx)
}

/// Serve `GetEpoch` for a (read-only) [`EpochDirectory`]: receive `(epoch, day)`
/// queries and reply with the canonical [`EpochInfo`] (or an `unknown` frame).
/// Runs until the receiver closes. The directory is published mgmt-plane state,
/// so this handler holds no secrets and every peer reads the same record.
///
/// This is the static-snapshot form; [`directory_serve_refreshing`] adds a refresh feed so
/// the served record advances as reshare generations are finalized.
///
/// Test-support: production servers run [`directory_serve_refreshing`] (fed by the marshal's
/// directory snapshots); this static-snapshot wrapper is called from tests only.
pub async fn directory_serve<S, R>(sender: S, receiver: R, directory: EpochDirectory<Suite>)
where
    S: Sender<PublicKey = PublicKey>,
    R: Receiver<PublicKey = PublicKey>,
{
    // A never-firing refresh feed: drop the sender so the refresh branch is inert and the
    // initial snapshot is served for the server's lifetime (unchanged behavior).
    let (tx, refresh) = directory_refresh_channel();
    drop(tx);
    directory_serve_refreshing(sender, receiver, directory, refresh).await;
}

/// Serve `GetEpoch` for an [`EpochDirectory`] that **refreshes as generations advance**: an
/// actor that selects over incoming `(epoch, day)` queries AND a `refresh` feed carrying a
/// re-snapshotted directory. When a reshare finalizes generation `g+1`, the caller pushes the
/// fresh directory through `refresh`, and subsequent `GetEpoch` replies serve the new
/// generation's committee (same `PK_e`, refreshed `Y_i`) — so a storage-less light node that
/// fetches *after* a reshare bootstraps its gateway against the current committee.
///
/// Actor + channels (the `refresh` mpsc), never a shared lock: the server owns the current
/// directory alone and swaps it on a refresh. The refresh branch is biased first, so a
/// just-finalized generation is installed before the next query is answered. When `refresh`
/// closes, the last snapshot keeps serving (the fused stream is then skipped, no busy-loop).
pub async fn directory_serve_refreshing<S, R>(
    mut sender: S,
    mut receiver: R,
    mut directory: EpochDirectory<Suite>,
    refresh: mpsc::Receiver<EpochDirectory<Suite>>,
) where
    S: Sender<PublicKey = PublicKey>,
    R: Receiver<PublicKey = PublicKey>,
{
    let mut refresh = refresh.fuse();
    loop {
        futures::select_biased! {
            // Prefer installing a freshly-finalized generation before answering the next query.
            newdir = refresh.next() => {
                if let Some(d) = newdir {
                    directory = d;
                }
                // `None` ⇒ the refresh feed closed; keep serving the last snapshot. The fused
                // stream is then skipped by `select_biased!`, so this branch can't busy-loop.
            }
            msg = receiver.recv().fuse() => {
                let Ok((from, buf)) = msg else { break };
                // Only a `Get` frame is answered; a malformed / other frame is simply ignored.
                let Ok(DirFrame::Get { epoch, day }) = DirFrame::decode(buf.as_ref()) else {
                    continue;
                };
                let reply = match directory.get(epoch, day) {
                    Some(info) => DirFrame::Found(Box::new(FetchedEpoch::from_info(&info))).encode(),
                    None => DirFrame::Unknown { epoch }.encode(),
                };
                sender.send(Recipients::One(from), reply, false);
            }
        }
    }
}

// ----- client-side GetEpoch lookup -----

/// A `GetEpoch` request to the [`DirectoryClient`]'s actor: `(epoch, day)` plus the reply
/// slot. Private protocol — callers use [`DirectoryClient::fetch`].
type FetchRequest = ((u32, u64), futures::channel::oneshot::Sender<Result<Option<FetchedEpoch>, OprfError>>);

/// A client that reads the `GetEpoch` directory over p2p. The gateway uses it to
/// learn node endpoints + the sharing; the front door uses it for `PK_e` and each
/// `Y_{e,i}`.
///
/// The handle is a plain cloneable mailbox: a spawned **actor owns the `(sender,
/// receiver)` channel pair** and serves one lookup at a time (the same one-in-flight
/// serialization the old channel `Mutex` enforced, expressed as single-owner actor +
/// mailbox per the house rule).
#[derive(Clone)]
pub struct DirectoryClient {
    requests: futures::channel::mpsc::UnboundedSender<FetchRequest>,
}

impl DirectoryClient {
    /// Spawn the client actor reaching `directory` over `(sender, receiver)`; `timeout`
    /// bounds each lookup. Returns the cloneable handle; the actor runs until every handle
    /// is dropped.
    pub fn start<S, R, E>(context: E, directory: PublicKey, timeout: Duration, sender: S, receiver: R) -> Self
    where
        S: Sender<PublicKey = PublicKey>,
        R: Receiver<PublicKey = PublicKey>,
        E: commonware_runtime::Spawner + Clock,
    {
        // Request mailbox — unbounded; the serial actor is the effective bound: lookups are
        // served one at a time and every caller awaits its oneshot reply, so depth tracks
        // the number of concurrent callers, not an unconsumed queue.
        let (requests, requests_rx) = futures::channel::mpsc::unbounded();
        // Detached (`Handle` has no abort-on-drop): the actor exits when the request stream
        // closes (all handles dropped) or the p2p channel dies.
        drop(
            context
                .child("dir_client")
                .spawn(move |ctx| directory_client_actor(ctx, directory, timeout, sender, receiver, requests_rx)),
        );
        Self { requests }
    }

    /// Fetch the directory record for `epoch` as seen on `day`. `Ok(None)` means
    /// the directory replied that the epoch is unknown (never finalized); an
    /// `Err` is a transport failure (unreachable / no reply before the deadline).
    pub async fn fetch(&self, epoch: u32, day: u64) -> Result<Option<FetchedEpoch>, OprfError> {
        let (tx, rx) = futures::channel::oneshot::channel();
        self.requests
            .unbounded_send(((epoch, day), tx))
            .map_err(|_| OprfError::Transport("directory client actor closed".into()))?;
        rx.await.map_err(|_| OprfError::Transport("directory client actor closed".into()))?
    }
}

/// The [`DirectoryClient`] actor body: sole owner of the `(sender, receiver)` pair,
/// serving `GetEpoch` lookups serially off its mailbox.
async fn directory_client_actor<S, R, E>(
    clock: E,
    directory: PublicKey,
    timeout: Duration,
    mut sender: S,
    mut receiver: R,
    mut requests: futures::channel::mpsc::UnboundedReceiver<FetchRequest>,
) where
    S: Sender<PublicKey = PublicKey>,
    R: Receiver<PublicKey = PublicKey>,
    E: Clock,
{
    while let Some(((epoch, day), reply)) = requests.next().await {
        let result = fetch_round(&clock, &directory, timeout, &mut sender, &mut receiver, epoch, day).await;
        let _ = reply.send(result); // a cancelled caller just drops its receiver
    }
}

/// One `GetEpoch` round: send the query, await THIS epoch's reply from the configured
/// directory (a mismatched / malformed frame is ignored).
async fn fetch_round<S, R, E>(
    clock: &E,
    directory: &PublicKey,
    timeout: Duration,
    sender: &mut S,
    receiver: &mut R,
    epoch: u32,
    day: u64,
) -> Result<Option<FetchedEpoch>, OprfError>
where
    S: Sender<PublicKey = PublicKey>,
    R: Receiver<PublicKey = PublicKey>,
    E: Clock,
{
    let req = DirFrame::Get { epoch, day }.encode();
    let sent = sender.send(Recipients::One(directory.clone()), req, false);
    if sent.is_empty() {
        return Err(OprfError::Transport("directory unreachable".into()));
    }

    let deadline = clock.sleep(timeout).fuse();
    futures::pin_mut!(deadline);
    loop {
        let (from, buf) = futures::select! {
            _ = deadline => return Err(OprfError::Transport("directory did not respond before deadline".into())),
            msg = receiver.recv().fuse() => msg.map_err(|e| OprfError::Transport(format!("{e:?}")))?,
        };
        if from != *directory {
            continue; // only trust the configured directory
        }
        match DirFrame::decode(buf.as_ref()) {
            // The directory replied that this epoch was never finalized.
            Ok(DirFrame::Unknown { epoch: e }) if e == epoch => return Ok(None),
            // The canonical record for the epoch we asked about.
            Ok(DirFrame::Found(info)) if info.epoch == epoch => return Ok(Some(*info)),
            // A reply for a different epoch, a `Get` echo, or a malformed frame — ignore.
            _ => continue,
        }
    }
}

#[cfg(test)]
mod frame_tests {
    use super::*;
    use commonware_cryptography::Signer;
    use commonware_math::algebra::Random as _;
    use commonware_utils::Participant;
    use fp_core::ed25519;
    use fp_state::management::{canonical_window, EpochDirectory};
    use fp_state::management::dkg::LocalCommittee;
    use rand::{rngs::StdRng, SeedableRng};

    /// The `"F"` directory frame (`encode_found` → `decode_found`) round-trips every field —
    /// including the new per-member ed25519 p2p key and the trailing public `Sharing` — so a
    /// light node reads back exactly what the directory holds. `PK_e`/`Y_i` are re-derived
    /// from the decoded sharing to prove it, not just the redundant expanded fields, survives.
    #[test]
    fn found_frame_round_trips_p2p_keys_and_sharing() {
        let mut rng = StdRng::seed_from_u64(0xD11);
        let dealt = LocalCommittee::<Suite>::generate(&mut rng, b"dir-frame", 5).unwrap().dealt_key();
        let keys: Vec<PublicKey> = (0..5)
            .map(|i| ed25519::PrivateKey::random(StdRng::seed_from_u64(0x1000 + i)).public_key())
            .collect();
        let members: Vec<(u32, String, PublicKey)> = dealt
            .shares
            .iter()
            .zip(keys.iter())
            .map(|(s, k)| (s.index.get(), format!("node-{}.fp:9000", s.index.get()), k.clone()))
            .collect();

        let (opens, expires) = canonical_window(2907);
        let mut dir = EpochDirectory::<Suite>::new();
        assert!(dir.finalize_epoch(2907, 0, &dealt.sharing, &members, opens, expires).unwrap().is_yes());
        let info = dir.get(2907, opens + 1).expect("finalized");

        // Round-trip through the commonware-codec wire frame.
        let bytes = DirFrame::Found(Box::new(FetchedEpoch::from_info(&info))).encode();
        let DirFrame::Found(back) = DirFrame::decode(bytes.as_ref()).expect("decode the frame") else {
            panic!("expected a Found frame");
        };

        assert_eq!(back.epoch, 2907);
        assert_eq!(back.generation, 0, "the generation rides the frame");
        assert_eq!((back.opens_day, back.expires_day), (opens, expires));
        assert_eq!(back.pk_e.encode().to_vec(), dealt.sharing.public().encode().to_vec());
        assert_eq!(back.members.len(), 5);
        for (m, want) in back.members.iter().zip(members.iter()) {
            assert_eq!(m.node_id, want.0);
            assert_eq!(m.endpoint, want.1);
            assert_eq!(m.p2p_key, want.2, "the ed25519 p2p key survived the frame");
        }
        // The decoded sharing reconstructs PK_e and every Y_i (what a light node combines with).
        assert_eq!(back.sharing.public().encode().to_vec(), dealt.sharing.public().encode().to_vec());
        for m in &back.members {
            let y = back.sharing.partial_public(Participant::new(m.node_id)).unwrap();
            assert_eq!(m.verification_key.encode().to_vec(), y.encode().to_vec(), "Y_i from decoded sharing");
        }
    }
}
