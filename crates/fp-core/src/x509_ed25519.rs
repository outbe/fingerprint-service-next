//! Self-signed Ed25519 X.509 v3 DER certificate builder and public-key extractor for
//! TLS 1.3 FS node authentication.
//!
//! Each FS committee node presents a TLS 1.3 server certificate whose SubjectPublicKeyInfo
//! **directly equals** its Ed25519 `fs_node_pk` registered in `FsCommitteeRegistry` on L1.
//! The TLS 1.3 `CertificateVerify` handshake message proves possession of `fs_node_sk`, and
//! the client verifies `fs_node_pk` against `FsCommitteeRegistry`.

use ed25519_dalek::{Signer, SigningKey};

// OID 1.3.101.112 (id-Ed25519)
const OID_ED25519: &[u8] = &[0x2B, 0x65, 0x70];

/// Errors returned while extracting an Ed25519 public key from a TLS server certificate.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum X509Ed25519Error {
    /// Certificate DER is malformed.
    #[error("malformed X.509 DER certificate: {0}")]
    MalformedDer(&'static str),
    /// Certificate SubjectPublicKeyInfo is not an Ed25519 key.
    #[error("certificate public key is not Ed25519")]
    NotEd25519,
    /// Extracted Ed25519 public key is not 32 bytes.
    #[error("Ed25519 public key has invalid length: {0}")]
    InvalidKeyLength(usize),
}

/// Build a self-signed X.509 v3 DER certificate whose SPKI is the Ed25519 public key of
/// `seed`, plus its RFC 8410 PKCS#8 v1 private key DER for `rustls`.
pub fn generate_ed25519_tls_identity(seed: &[u8; 32]) -> (Vec<u8>, Vec<u8>, [u8; 32]) {
    let sk = SigningKey::from_bytes(seed);
    let pk = sk.verifying_key().to_bytes();
    let cert_der = build_ed25519_self_signed_cert(&sk, &pk);
    let pkcs8_der = build_ed25519_pkcs8_der(seed);
    (cert_der, pkcs8_der, pk)
}

/// Build an RFC 8410 PKCS#8 v1 PrivateKeyInfo DER for an Ed25519 32-byte seed.
pub fn build_ed25519_pkcs8_der(seed: &[u8; 32]) -> Vec<u8> {
    // PrivateKeyInfo ::= SEQUENCE {
    //   version INTEGER 0,
    //   privateKeyAlgorithm SEQUENCE { OID 1.3.101.112 },
    //   privateKey OCTET STRING (OCTET STRING seed)
    // }
    let version = der_tlv(0x02, &[0]);
    let alg = der_seq(&[der_tlv(0x06, OID_ED25519)]);
    let inner_key = der_tlv(0x04, seed);
    let priv_key = der_tlv(0x04, &inner_key);
    der_seq(&[version, alg, priv_key])
}

/// Build a self-signed X.509 v3 DER certificate with Ed25519 SPKI equal to `pk`.
fn build_ed25519_self_signed_cert(sk: &SigningKey, pk: &[u8; 32]) -> Vec<u8> {
    let version = der_tlv(0xA0, &der_tlv(0x02, &[2])); // v3
    let mut serial_bytes = [0u8; 16];
    serial_bytes.copy_from_slice(&pk[..16]);
    serial_bytes[0] &= 0x7F; // positive ASN.1 INTEGER
    if serial_bytes.iter().all(|&b| b == 0) {
        serial_bytes[15] = 1;
    }
    let serial = der_tlv(0x02, &serial_bytes);
    let sig_alg = der_seq(&[der_tlv(0x06, OID_ED25519)]);
    let cn = format!("outbe-fs-{}", hex::encode(&pk[..8]));
    let name = der_cn(&cn);
    let validity = der_seq(&[
        der_tlv(0x17, b"200101000000Z"),
        der_tlv(0x18, b"20991231235959Z"),
    ]);
    let spki = der_seq(&[sig_alg.clone(), der_bit_string(pk)]);

    let tbs = der_seq(&[
        version,
        serial,
        sig_alg.clone(),
        name.clone(),
        validity,
        name,
        spki,
    ]);
    let sig = sk.sign(&tbs).to_bytes();
    der_seq(&[tbs, sig_alg, der_bit_string(&sig)])
}

/// Extract the 32-byte Ed25519 public key from a DER-encoded X.509 certificate's SPKI.
pub fn extract_ed25519_pubkey_from_cert(cert_der: &[u8]) -> Result<[u8; 32], X509Ed25519Error> {
    let (_, cert_body, trailing) =
        read_tlv(cert_der, 0x30).ok_or(X509Ed25519Error::MalformedDer("outer SEQUENCE"))?;
    if !trailing.is_empty() {
        return Err(X509Ed25519Error::MalformedDer("trailing bytes"));
    }
    let (_, tbs_body, _) =
        read_tlv(cert_body, 0x30).ok_or(X509Ed25519Error::MalformedDer("tbsCertificate"))?;

    let mut cur = tbs_body;
    if cur.first() == Some(&0xA0) {
        let (_, _, next) =
            read_any_tlv(cur).ok_or(X509Ed25519Error::MalformedDer("version"))?;
        cur = next;
    }
    for field in [
        "serialNumber",
        "signature",
        "issuer",
        "validity",
        "subject",
    ] {
        let (_, _, next) = read_any_tlv(cur).ok_or(X509Ed25519Error::MalformedDer(field))?;
        cur = next;
    }
    let (_, spki_body, _) =
        read_tlv(cur, 0x30).ok_or(X509Ed25519Error::MalformedDer("subjectPublicKeyInfo"))?;
    let (_, alg_body, spki_rest) =
        read_tlv(spki_body, 0x30).ok_or(X509Ed25519Error::MalformedDer("spki algorithm"))?;
    let (_, oid, _) =
        read_tlv(alg_body, 0x06).ok_or(X509Ed25519Error::MalformedDer("spki OID"))?;
    if oid != OID_ED25519 {
        return Err(X509Ed25519Error::NotEd25519);
    }
    let (_, key_bits, _) =
        read_tlv(spki_rest, 0x03).ok_or(X509Ed25519Error::MalformedDer("spki BIT STRING"))?;
    if key_bits.is_empty() || key_bits[0] != 0 {
        return Err(X509Ed25519Error::MalformedDer("spki BIT STRING unused bits"));
    }
    let raw = &key_bits[1..];
    raw.try_into()
        .map_err(|_| X509Ed25519Error::InvalidKeyLength(raw.len()))
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 5);
    out.push(tag);
    let len = value.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(value);
    out
}

fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x30, &body)
}

fn der_cn(cn: &str) -> Vec<u8> {
    let oid_cn = der_tlv(0x06, &[0x55, 0x04, 0x03]);
    let val = der_tlv(0x0C, cn.as_bytes());
    let atv = der_seq(&[oid_cn, val]);
    let rdn = der_tlv(0x31, &atv);
    der_seq(&[rdn])
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len() + 1);
    body.push(0);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn read_tlv(input: &[u8], expected_tag: u8) -> Option<(&[u8], &[u8], &[u8])> {
    if input.len() < 2 || input[0] != expected_tag {
        return None;
    }
    let (len, hdr_len) = if input[1] & 0x80 == 0 {
        (input[1] as usize, 2)
    } else {
        let num_bytes = (input[1] & 0x7F) as usize;
        if num_bytes == 0 || num_bytes > 4 || input.len() < 2 + num_bytes {
            return None;
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_bytes] {
            len = (len << 8) | (b as usize);
        }
        (len, 2 + num_bytes)
    };
    let end = hdr_len.checked_add(len)?;
    if input.len() < end {
        return None;
    }
    Some((&input[..end], &input[hdr_len..end], &input[end..]))
}

fn read_any_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *input.first()?;
    let (_, val, rest) = read_tlv(input, tag)?;
    Some((tag, val, rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_ed25519_tls_cert() {
        let seed = [0x42u8; 32];
        let (cert_der, pkcs8_der, pk) = generate_ed25519_tls_identity(&seed);
        assert!(!pkcs8_der.is_empty());
        let extracted = extract_ed25519_pubkey_from_cert(&cert_der).expect("extract pk");
        assert_eq!(extracted, pk);
    }
}
