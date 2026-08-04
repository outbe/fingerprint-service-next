//! The DKG wire codec: [`DkgFrame`] — **UNCHANGED BYTES**: the layout is the original
//! one-prefix-byte envelope, `tag(u8) ‖ payload`, where the payload is the commonware codec
//! encoding of the phase message itself (see the code-smell ledger's settled-decisions
//! list). The enum replaces the retired hand-rolled `frame(tag, payload)` helper + inline
//! `b'P'/b'V'/b'A'/b'L'/b'Q'/b'R'` literals at the phase use sites; byte-identity with that
//! framing is pinned by this module's golden-vector tests.
//!
//! Decode bounds (the house discipline of `fp-state`'s `wire.rs` / the OPRF [`Frame`]):
//! [`DkgFrame`]'s `Read::Cfg` is the round's committee size `n_players`, which the
//! commonware Feldman–Desmedt codecs use to `RangeCfg`-bound every variable-length
//! container they decode (a `DealerPubMsg` commitment polynomial, a `SignedDealerLog`'s
//! ack/reveal vectors) — strictly tighter than a global `MAX_*` const, since it is the
//! actual committee size. The remaining payloads are fixed-size (`DealerPrivMsg` scalar,
//! `PlayerAck` signature, the 32-byte fetch digest).
//!
//! [`Frame`]: crate::frame::Frame

use bytes::{Buf, BufMut, Bytes};
use commonware_codec::{EncodeSize, Error as CodecError, Read, ReadExt, Write};
use commonware_cryptography::bls12381::dkg::feldman_desmedt::{
    DealerPrivMsg, DealerPubMsg, PlayerAck, SignedDealerLog,
};
use commonware_cryptography::ed25519::{PrivateKey, PublicKey};
use commonware_cryptography::{Hasher, Sha256};
use std::num::NonZeroU32;

use crate::Var;

/// SHA-256 of `bytes` as a fixed 32-byte array — the stable identity of a
/// `SignedDealerLog` that the agreement compares across nodes.
pub(crate) fn digest32(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(bytes);
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

// Frame tags (the first wire byte). Same letters as always; the collision with the OPRF
// frame's `Q`/`R` is namespace-scoped (different p2p channel), not accidental reuse.
const TAG_DEALER_PUB: u8 = b'P';
const TAG_DEALER_PRIV: u8 = b'V';
const TAG_PLAYER_ACK: u8 = b'A';
const TAG_DEALER_LOG: u8 = b'L';
const TAG_FETCH_REQ: u8 = b'Q';
const TAG_FETCH_RESP: u8 = b'R';

/// A DKG wire frame: one protocol message of the ceremony, tagged by phase. Layout:
/// `tag(u8) ‖ payload` — the payload encoding is exactly the commonware codec of the
/// carried type, so the bytes are identical to the retired hand-rolled framing.
///
/// Decode is bounded by the round's `n_players` (see the module doc), and a frame must
/// consume its buffer exactly (`decode_cfg` rejects trailing bytes), preserving the old
/// per-tag `decode_cfg(payload)` behavior — including the fetch request's exact-32-byte
/// digest requirement.
pub(super) enum DkgFrame {
    /// `"P"` dealer → players: the dealer's public commitment polynomial (phase 1).
    DealerPub(DealerPubMsg<Var>),
    /// `"V"` dealer → one player: that player's private share evaluation (phase 1).
    DealerPriv(DealerPrivMsg),
    /// `"A"` player → dealer: the signed ack of a valid deal (phase 2).
    PlayerAck(PlayerAck<PublicKey>),
    /// `"L"` dealer → players: the finalized `SignedDealerLog` broadcast (phase 3).
    DealerLog(SignedDealerLog<Var, PrivateKey>),
    /// `"Q"` fetch-by-digest request (phase 5a): a 32-byte log digest the sender lacks.
    FetchReq([u8; 32]),
    /// `"R"` fetch reply (phases 5a/5c): a signed log served by digest (decoded like `"L"`).
    FetchResp(SignedDealerLog<Var, PrivateKey>),
}

impl DkgFrame {
    /// Frame an **already-encoded** `SignedDealerLog` as a `FetchResp` without decoding +
    /// re-encoding it. The serve path stores each gathered log's exact encoded bytes (the
    /// bytes its digest identity was computed over), so re-framing them raw is both cheaper
    /// and trivially digest-faithful. Byte-equal to `DkgFrame::FetchResp(log).encode()` for
    /// the same log — asserted by the golden-vector tests.
    pub(super) fn fetch_resp_raw(signed_log_bytes: &[u8]) -> Bytes {
        Bytes::from(encode_fetch_response(signed_log_bytes))
    }
}

/// Decode a fetch-by-digest request: `Some(digest)` iff `frame` is EXACTLY a `FetchReq`
/// (`"Q"` tag + 32-byte digest, nothing else — the same exact-consumption contract as
/// [`DkgFrame`]'s codec, over the same frozen bytes; no new wire shape).
///
/// Public for the standing stray-round transcript server (`fp-consensus`'s
/// `StrayFetchResponder` seam, implemented bin-side): a reader that holds a round's durable
/// transcripts but runs no ceremony for it must recognize a peer's fetch — and ONLY a fetch,
/// cheaply, before any storage read — without pulling in the full committee-bounded codec
/// (every other frame kind is dropped exactly as before).
pub fn decode_fetch_request(frame: &[u8]) -> Option<[u8; 32]> {
    match frame {
        [TAG_FETCH_REQ, digest @ ..] => digest.try_into().ok(),
        _ => None,
    }
}

/// Frame stored raw `SignedDealerLog` bytes as a fetch reply (`"R"` tag ‖ bytes) — the
/// public face of [`DkgFrame::fetch_resp_raw`], byte-identical to
/// `DkgFrame::FetchResp(log).encode()` for the same log (golden-vector pinned). Pairs with
/// [`decode_fetch_request`] on the stray-round serve path; the fetching ceremony verifies
/// the reply end-to-end (decode + signature + digest + membership) regardless of who served.
pub fn encode_fetch_response(signed_log_bytes: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(1 + signed_log_bytes.len());
    b.push(TAG_FETCH_RESP);
    b.extend_from_slice(signed_log_bytes);
    b
}

impl Write for DkgFrame {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            DkgFrame::DealerPub(m) => {
                TAG_DEALER_PUB.write(buf);
                m.write(buf);
            }
            DkgFrame::DealerPriv(m) => {
                TAG_DEALER_PRIV.write(buf);
                m.write(buf);
            }
            DkgFrame::PlayerAck(m) => {
                TAG_PLAYER_ACK.write(buf);
                m.write(buf);
            }
            DkgFrame::DealerLog(m) => {
                TAG_DEALER_LOG.write(buf);
                m.write(buf);
            }
            DkgFrame::FetchReq(digest) => {
                TAG_FETCH_REQ.write(buf);
                digest.write(buf);
            }
            DkgFrame::FetchResp(m) => {
                TAG_FETCH_RESP.write(buf);
                m.write(buf);
            }
        }
    }
}

impl EncodeSize for DkgFrame {
    fn encode_size(&self) -> usize {
        1 + match self {
            DkgFrame::DealerPub(m) => m.encode_size(),
            DkgFrame::DealerPriv(m) => m.encode_size(),
            DkgFrame::PlayerAck(m) => m.encode_size(),
            DkgFrame::DealerLog(m) => m.encode_size(),
            DkgFrame::FetchReq(digest) => digest.encode_size(),
            DkgFrame::FetchResp(m) => m.encode_size(),
        }
    }
}

impl Read for DkgFrame {
    /// The round's committee size — bounds every variable-length container in the
    /// commonware payload codecs (see the module doc).
    type Cfg = NonZeroU32;

    fn read_cfg(buf: &mut impl Buf, n_players: &NonZeroU32) -> Result<Self, CodecError> {
        let tag = u8::read(buf)?;
        Ok(match tag {
            TAG_DEALER_PUB => DkgFrame::DealerPub(DealerPubMsg::read_cfg(buf, n_players)?),
            TAG_DEALER_PRIV => DkgFrame::DealerPriv(DealerPrivMsg::read(buf)?),
            TAG_PLAYER_ACK => DkgFrame::PlayerAck(PlayerAck::read(buf)?),
            TAG_DEALER_LOG => DkgFrame::DealerLog(SignedDealerLog::read_cfg(buf, n_players)?),
            TAG_FETCH_REQ => DkgFrame::FetchReq(<[u8; 32]>::read(buf)?),
            TAG_FETCH_RESP => DkgFrame::FetchResp(SignedDealerLog::read_cfg(buf, n_players)?),
            _ => return Err(CodecError::Invalid("fp_p2p::dkg::DkgFrame", "unknown frame tag")),
        })
    }
}

#[cfg(test)]
mod tests {
    //! Golden byte-identity vectors: the six frame kinds, each encoded by the retired
    //! hand-rolled `frame(tag, payload.encode())` framing (the fixture) and by the
    //! [`DkgFrame`] codec — bytes must be identical, and the codec must decode the
    //! fixture bytes back to the same payload (the demux routing contract).

    use std::num::NonZeroU32;

    use commonware_codec::{Decode, Encode};
    use commonware_cryptography::bls12381::dkg::feldman_desmedt::{Dealer, Info, Player, Verdict};
    use commonware_cryptography::bls12381::primitives::sharing::Mode;
    use commonware_cryptography::Signer;
    use commonware_math::algebra::Random as _;
    use commonware_utils::ordered::Set;

    use fp_core::csprng;

    use super::super::Faults;
    use super::*;

    /// The retired hand-rolled encoder (`frame(tag, payload)` — one prefix byte, then the
    /// payload bytes verbatim), kept here as the golden fixture: [`DkgFrame`] must keep
    /// producing exactly these bytes.
    fn frame(tag: u8, payload: &[u8]) -> Bytes {
        let mut b = Vec::with_capacity(1 + payload.len());
        b.push(tag);
        b.extend_from_slice(payload);
        Bytes::from(b)
    }

    /// One representative payload per frame kind, produced by a real (local, in-process)
    /// Feldman–Desmedt exchange so every codec path is the production one.
    struct Payloads {
        n_players: NonZeroU32,
        pub_msg: DealerPubMsg<Var>,
        priv_msg: DealerPrivMsg,
        ack: PlayerAck<PublicKey>,
        log: SignedDealerLog<Var, PrivateKey>,
    }

    fn payloads() -> Payloads {
        let mut rng = csprng();
        let keys: Vec<PrivateKey> = (0..3).map(|_| PrivateKey::random(&mut rng)).collect();
        let set: Set<PublicKey> = Set::from_iter_dedup(keys.iter().map(|k| k.public_key()));
        let info = Info::<Var, PublicKey>::new::<Faults>(
            b"pso-fp-dkg-frame-vectors",
            0,
            None,
            Mode::default(),
            set.clone(),
            set,
        )
        .expect("info");

        let (dealer, pub_msg, priv_msgs) =
            Dealer::<Var, PrivateKey>::start::<Faults>(csprng(), info.clone(), keys[0].clone(), None)
                .expect("dealer start");
        let target = keys[1].public_key();
        let priv_msg = priv_msgs
            .iter()
            .find(|(pk, _)| *pk == target)
            .expect("dealer dealt to player 1")
            .1
            .clone();
        let mut player = Player::<Var, PrivateKey>::new(info, keys[1].clone()).expect("player new");
        let Verdict::Valid(ack) =
            player.dealer_message::<Faults>(keys[0].public_key(), pub_msg.clone(), priv_msg.clone())
        else {
            panic!("a correctly-formed deal must be valid");
        };
        let log = dealer.finalize::<Faults>();

        Payloads { n_players: NonZeroU32::new(3).expect("3 > 0"), pub_msg, priv_msg, ack, log }
    }

    #[test]
    fn dkg_frame_bytes_match_legacy_framing() {
        let p = payloads();
        let digest = digest32(p.log.encode().as_ref());
        let cases: Vec<(&str, DkgFrame, u8, Bytes)> = vec![
            ("DealerPub", DkgFrame::DealerPub(p.pub_msg.clone()), b'P', p.pub_msg.encode()),
            ("DealerPriv", DkgFrame::DealerPriv(p.priv_msg.clone()), b'V', p.priv_msg.encode()),
            ("PlayerAck", DkgFrame::PlayerAck(p.ack.clone()), b'A', p.ack.encode()),
            ("DealerLog", DkgFrame::DealerLog(p.log.clone()), b'L', p.log.encode()),
            ("FetchReq", DkgFrame::FetchReq(digest), b'Q', Bytes::copy_from_slice(&digest)),
            ("FetchResp", DkgFrame::FetchResp(p.log.clone()), b'R', p.log.encode()),
        ];
        for (name, new_frame, tag, payload) in cases {
            let legacy = frame(tag, payload.as_ref());
            let got = new_frame.encode();
            assert_eq!(got.as_ref(), legacy.as_ref(), "{name}: DkgFrame bytes differ from the legacy framing");
            assert_eq!(got.len(), 1 + payload.len(), "{name}: encode_size dishonest");
            assert_eq!(got[0], tag, "{name}: wrong tag byte");
        }
    }

    #[test]
    fn dkg_frame_decodes_legacy_bytes_back() {
        let p = payloads();
        let n = p.n_players;
        let digest = digest32(p.log.encode().as_ref());

        match DkgFrame::decode_cfg(frame(b'P', p.pub_msg.encode().as_ref()), &n).expect("P decodes") {
            DkgFrame::DealerPub(m) => assert_eq!(m, p.pub_msg),
            _ => panic!("P routed to the wrong variant"),
        }
        match DkgFrame::decode_cfg(frame(b'V', p.priv_msg.encode().as_ref()), &n).expect("V decodes") {
            DkgFrame::DealerPriv(m) => assert_eq!(m, p.priv_msg),
            _ => panic!("V routed to the wrong variant"),
        }
        match DkgFrame::decode_cfg(frame(b'A', p.ack.encode().as_ref()), &n).expect("A decodes") {
            DkgFrame::PlayerAck(m) => assert_eq!(m, p.ack),
            _ => panic!("A routed to the wrong variant"),
        }
        match DkgFrame::decode_cfg(frame(b'L', p.log.encode().as_ref()), &n).expect("L decodes") {
            DkgFrame::DealerLog(m) => assert_eq!(m, p.log),
            _ => panic!("L routed to the wrong variant"),
        }
        match DkgFrame::decode_cfg(frame(b'Q', &digest), &n).expect("Q decodes") {
            DkgFrame::FetchReq(d) => assert_eq!(d, digest),
            _ => panic!("Q routed to the wrong variant"),
        }
        match DkgFrame::decode_cfg(frame(b'R', p.log.encode().as_ref()), &n).expect("R decodes") {
            DkgFrame::FetchResp(m) => assert_eq!(m, p.log),
            _ => panic!("R routed to the wrong variant"),
        }
    }

    /// The serve path frames stored raw log bytes without re-encoding; its bytes must equal
    /// the typed `FetchResp` encoding of the same log, and a decode → re-encode round trip
    /// must reproduce the exact bytes the digest identity was computed over.
    #[test]
    fn fetch_resp_raw_matches_typed_encoding() {
        let p = payloads();
        let enc = p.log.encode();
        let raw = DkgFrame::fetch_resp_raw(enc.as_ref());
        let typed = DkgFrame::FetchResp(p.log.clone()).encode();
        assert_eq!(raw.as_ref(), typed.as_ref(), "raw fetch-resp framing diverged from the typed codec");
        assert_eq!(raw.as_ref(), frame(b'R', enc.as_ref()).as_ref(), "raw fetch-resp framing diverged from legacy");

        let DkgFrame::FetchResp(decoded) = DkgFrame::decode_cfg(raw, &p.n_players).expect("R decodes") else {
            panic!("R routed to the wrong variant");
        };
        assert_eq!(decoded.encode().as_ref(), enc.as_ref(), "SignedDealerLog re-encode not byte-stable");
        assert_eq!(digest32(decoded.encode().as_ref()), digest32(enc.as_ref()), "digest identity broken");
    }

    /// The stray-serve helpers speak the SAME frozen bytes as the typed codec: a fetch
    /// request the ceremony encodes is exactly what [`decode_fetch_request`] accepts (and
    /// the ONLY thing it accepts — every other frame kind, plus the malformed shapes the
    /// codec rejects, is `None`), and [`encode_fetch_response`] is byte-equal to the typed
    /// `FetchResp` encoding.
    #[test]
    fn stray_serve_helpers_match_the_frozen_codec() {
        let p = payloads();
        let digest = digest32(p.log.encode().as_ref());

        // Request side: typed encode → helper decode round-trips…
        let req = DkgFrame::FetchReq(digest).encode();
        assert_eq!(decode_fetch_request(req.as_ref()), Some(digest), "a real FetchReq must decode");
        // …and NOTHING else decodes: wrong tag (even with a 32-byte payload), every other
        // frame kind, short/long digests, empty.
        assert_eq!(decode_fetch_request(frame(b'R', &digest).as_ref()), None, "wrong tag");
        assert_eq!(decode_fetch_request(frame(b'Q', &digest[..31]).as_ref()), None, "short digest");
        let mut trailing = frame(b'Q', &digest).to_vec();
        trailing.push(0);
        assert_eq!(decode_fetch_request(&trailing), None, "trailing bytes (exact consumption)");
        assert_eq!(decode_fetch_request(&[]), None, "empty");
        for (name, bytes) in [
            ("DealerPub", DkgFrame::DealerPub(p.pub_msg.clone()).encode()),
            ("DealerPriv", DkgFrame::DealerPriv(p.priv_msg.clone()).encode()),
            ("PlayerAck", DkgFrame::PlayerAck(p.ack.clone()).encode()),
            ("DealerLog", DkgFrame::DealerLog(p.log.clone()).encode()),
            ("FetchResp", DkgFrame::FetchResp(p.log.clone()).encode()),
        ] {
            assert_eq!(decode_fetch_request(bytes.as_ref()), None, "{name} must not decode as a fetch");
        }

        // Response side: byte-equal to the typed FetchResp encoding of the same log.
        let enc = p.log.encode();
        assert_eq!(
            encode_fetch_response(enc.as_ref()),
            DkgFrame::FetchResp(p.log.clone()).encode().to_vec(),
            "raw fetch-resp helper diverged from the typed codec"
        );
    }

    /// Rejection behavior the old per-tag demux enforced: unknown tag, an empty buffer, a
    /// short fetch digest, and trailing bytes after a complete payload are all decode errors.
    #[test]
    fn dkg_frame_rejects_malformed() {
        let p = payloads();
        let n = p.n_players;
        let digest = digest32(p.log.encode().as_ref());

        assert!(DkgFrame::decode_cfg(frame(b'Z', &digest), &n).is_err(), "unknown tag must not decode");
        assert!(DkgFrame::decode_cfg(Bytes::new(), &n).is_err(), "empty buffer must not decode");
        assert!(DkgFrame::decode_cfg(frame(b'Q', &digest[..31]), &n).is_err(), "short digest must not decode");
        let mut trailing = frame(b'Q', &digest).to_vec();
        trailing.push(0);
        assert!(
            DkgFrame::decode_cfg(Bytes::from(trailing), &n).is_err(),
            "trailing bytes must not decode (exact-consumption contract)"
        );
        let mut ack_trailing = frame(b'A', p.ack.encode().as_ref()).to_vec();
        ack_trailing.push(0);
        assert!(
            DkgFrame::decode_cfg(Bytes::from(ack_trailing), &n).is_err(),
            "trailing bytes after an ack must not decode"
        );
    }
}
