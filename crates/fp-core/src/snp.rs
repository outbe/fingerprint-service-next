//! AMD SEV-SNP attestation report parsing, guest policy / TCB checks, and
//! ARK → ASK → VCEK → Report cryptographic signature verification.
//!
//! Layout follows the AMD SEV-SNP ABI Specification (1184-byte `ATTESTATION_REPORT`,
//! signed over the first `0x2A0` = 672 bytes with ECDSA P-384 / SHA-384).

use aws_lc_rs::signature::{
    self, UnparsedPublicKey, ECDSA_P384_SHA384_ASN1, ECDSA_P384_SHA384_FIXED,
    RSA_PKCS1_2048_8192_SHA384, RSA_PSS_2048_8192_SHA384,
};

/// Total byte size of an AMD SEV-SNP attestation report.
pub const SNP_REPORT_LEN: usize = 1184;

/// Number of leading bytes covered by the VCEK ECDSA P-384 signature (`0x000..0x2A0`).
pub const SNP_REPORT_SIGNED_LEN: usize = 0x2A0;

/// Length of an AMD SEV-SNP launch measurement in bytes (SHA-384 digest).
pub const SNP_MEASUREMENT_LEN: usize = 48;

/// AMD SEV-SNP signature algorithm ID for ECDSA P-384 with SHA-384.
pub const SNP_SIG_ALGO_ECDSA_P384_SHA384: u32 = 1;

/// Errors returned during AMD SEV-SNP report or certificate chain verification.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SnpError {
    /// Raw report slice is not 1184 bytes.
    #[error("invalid SNP report length: expected {SNP_REPORT_LEN}, got {0}")]
    InvalidReportLength(usize),
    /// Unsupported SNP report version (< 2).
    #[error("unsupported SNP report version: {0}")]
    UnsupportedVersion(u32),
    /// Guest VMPL is not 0.
    #[error("SNP report VMPL must be 0, got {0}")]
    NonZeroVmpl(u32),
    /// Unsupported signature algorithm (expected ECDSA P-384 SHA-384 = 1).
    #[error("unsupported SNP signature algorithm: {0}")]
    UnsupportedSignatureAlgo(u32),
    /// Guest VM policy violates security requirements (e.g. debug enabled or migrate_ma set).
    #[error("SNP guest policy rejected: {0}")]
    PolicyRejected(&'static str),
    /// Reported TCB version is below the required minimum floor.
    #[error("SNP TCB below floor: reported {reported:?}, minimum {minimum:?}")]
    TcbBelowFloor {
        /// TCB version reported by the PSP.
        reported: SnpTcbVersion,
        /// Minimum required TCB floor.
        minimum: SnpTcbVersion,
    },
    /// Signature scalar `r` or `s` has non-zero padding bytes above 48 bytes.
    #[error("malformed SNP signature scalar padding")]
    MalformedSignaturePadding,
    /// X.509 DER certificate could not be parsed.
    #[error("invalid X.509 certificate ({cert}): {reason}")]
    InvalidCertificate {
        /// Certificate role (`ARK`, `ASK`, `VCEK`).
        cert: &'static str,
        /// Why parsing failed.
        reason: &'static str,
    },
    /// ARK certificate does not match the pinned trusted root.
    #[error("untrusted ARK root certificate")]
    UntrustedArk,
    /// Certificate chain signature verification failed.
    #[error("certificate signature verification failed for {0}")]
    CertSignatureInvalid(&'static str),
    /// VCEK ECDSA P-384 signature over the SNP report body failed.
    #[error("SNP report VCEK signature verification failed")]
    ReportSignatureInvalid,
}

/// AMD SEV-SNP TCB version fields unpacked from the little-endian `u64` register.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SnpTcbVersion {
    /// Boot loader SVN (byte 0).
    pub boot_loader: u8,
    /// TEE SVN (byte 1).
    pub tee: u8,
    /// SNP firmware SVN (byte 6).
    pub snp: u8,
    /// Microcode patch SVN (byte 7).
    pub microcode: u8,
}

impl SnpTcbVersion {
    /// Decode from the 64-bit little-endian TCB field in the SNP report.
    pub const fn from_u64(raw: u64) -> Self {
        let bytes = raw.to_le_bytes();
        Self {
            boot_loader: bytes[0],
            tee: bytes[1],
            snp: bytes[6],
            microcode: bytes[7],
        }
    }

    /// Encode back to the 64-bit little-endian TCB representation.
    pub const fn to_u64(self) -> u64 {
        u64::from_le_bytes([
            self.boot_loader,
            self.tee,
            0,
            0,
            0,
            0,
            self.snp,
            self.microcode,
        ])
    }

    /// Returns `true` when every SVN component is at least `min`.
    pub const fn meets_floor(&self, min: &Self) -> bool {
        self.boot_loader >= min.boot_loader
            && self.tee >= min.tee
            && self.snp >= min.snp
            && self.microcode >= min.microcode
    }
}

/// AMD SEV-SNP 64-bit guest policy bitfield.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnpGuestPolicy(pub u64);

impl SnpGuestPolicy {
    /// ABI minor version (bits 0..=7).
    pub const fn abi_minor(self) -> u8 {
        (self.0 & 0xFF) as u8
    }
    /// ABI major version (bits 8..=15).
    pub const fn abi_major(self) -> u8 {
        ((self.0 >> 8) & 0xFF) as u8
    }
    /// SMT allowed (bit 16).
    pub const fn smt(self) -> bool {
        (self.0 & (1 << 16)) != 0
    }
    /// Migration agent association allowed (bit 18).
    pub const fn migrate_ma(self) -> bool {
        (self.0 & (1 << 18)) != 0
    }
    /// Guest debugging allowed (bit 19) — MUST be `false` in production.
    pub const fn debug(self) -> bool {
        (self.0 & (1 << 19)) != 0
    }
    /// Single socket required (bit 20).
    pub const fn single_socket(self) -> bool {
        (self.0 & (1 << 20)) != 0
    }
}

/// Verification policy enforced on an AMD SEV-SNP attestation report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnpPolicyRequirements {
    /// Minimum accepted TCB version components.
    pub min_tcb: SnpTcbVersion,
    /// Require `policy.debug() == false` (default: `true`).
    pub require_no_debug: bool,
    /// Require `policy.migrate_ma() == false` (default: `true`).
    pub require_no_migrate_ma: bool,
    /// Require `vmpl == 0` (default: `true`).
    pub require_vmpl_zero: bool,
}

impl Default for SnpPolicyRequirements {
    fn default() -> Self {
        Self {
            min_tcb: SnpTcbVersion::default(),
            require_no_debug: true,
            require_no_migrate_ma: true,
            require_vmpl_zero: true,
        }
    }
}

/// Parsed fields of a 1184-byte AMD SEV-SNP attestation report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnpReport {
    /// Report format version (2 or 3).
    pub version: u32,
    /// Guest SVN.
    pub guest_svn: u32,
    /// Guest VM policy bitfield.
    pub policy: SnpGuestPolicy,
    /// VM privilege level.
    pub vmpl: u32,
    /// Signature algorithm identifier (`1` = ECDSA P-384 SHA-384).
    pub signature_algo: u32,
    /// Current TCB version.
    pub current_tcb: SnpTcbVersion,
    /// 64-byte caller-supplied `REPORT_DATA`.
    pub report_data: [u8; 64],
    /// 48-byte SHA-384 VM launch measurement.
    pub measurement: [u8; SNP_MEASUREMENT_LEN],
    /// Reported TCB version.
    pub reported_tcb: SnpTcbVersion,
    /// 64-byte chip identifier.
    pub chip_id: [u8; 64],
    /// ECDSA P-384 signature `r` in big-endian (48 bytes).
    pub sig_r_be: [u8; 48],
    /// ECDSA P-384 signature `s` in big-endian (48 bytes).
    pub sig_s_be: [u8; 48],
}

impl SnpReport {
    /// Parse a 1184-byte AMD SEV-SNP attestation report.
    pub fn parse(bytes: &[u8]) -> Result<Self, SnpError> {
        if bytes.len() != SNP_REPORT_LEN {
            return Err(SnpError::InvalidReportLength(bytes.len()));
        }
        let u32_le = |off: usize| -> u32 {
            u32::from_le_bytes(bytes[off..off + 4].try_into().expect("4 bytes"))
        };
        let u64_le = |off: usize| -> u64 {
            u64::from_le_bytes(bytes[off..off + 8].try_into().expect("8 bytes"))
        };

        let version = u32_le(0x00);
        let guest_svn = u32_le(0x04);
        let policy = SnpGuestPolicy(u64_le(0x08));
        let vmpl = u32_le(0x30);
        let signature_algo = u32_le(0x34);
        let current_tcb = SnpTcbVersion::from_u64(u64_le(0x38));

        let mut report_data = [0u8; 64];
        report_data.copy_from_slice(&bytes[0x50..0x90]);

        let mut measurement = [0u8; SNP_MEASUREMENT_LEN];
        measurement.copy_from_slice(&bytes[0x90..0xC0]);

        let reported_tcb = SnpTcbVersion::from_u64(u64_le(0x180));

        let mut chip_id = [0u8; 64];
        chip_id.copy_from_slice(&bytes[0x1A0..0x1E0]);

        // Signature at 0x2A0: r is 72 bytes LE (bytes 0..48 value, 48..72 zero),
        // s is 72 bytes LE at 0x2E8 (bytes 0..48 value, 48..72 zero).
        let r_le = &bytes[0x2A0..0x2A0 + 72];
        let s_le = &bytes[0x2E8..0x2E8 + 72];
        if r_le[48..].iter().any(|&b| b != 0) || s_le[48..].iter().any(|&b| b != 0) {
            return Err(SnpError::MalformedSignaturePadding);
        }
        let mut sig_r_be = [0u8; 48];
        let mut sig_s_be = [0u8; 48];
        for i in 0..48 {
            sig_r_be[i] = r_le[47 - i];
            sig_s_be[i] = s_le[47 - i];
        }

        Ok(Self {
            version,
            guest_svn,
            policy,
            vmpl,
            signature_algo,
            current_tcb,
            report_data,
            measurement,
            reported_tcb,
            chip_id,
            sig_r_be,
            sig_s_be,
        })
    }

    /// Validate structural fields, guest policy flags, and TCB floor.
    pub fn check_policy(&self, req: &SnpPolicyRequirements) -> Result<(), SnpError> {
        if self.version < 2 {
            return Err(SnpError::UnsupportedVersion(self.version));
        }
        if req.require_vmpl_zero && self.vmpl != 0 {
            return Err(SnpError::NonZeroVmpl(self.vmpl));
        }
        if self.signature_algo != SNP_SIG_ALGO_ECDSA_P384_SHA384 {
            return Err(SnpError::UnsupportedSignatureAlgo(self.signature_algo));
        }
        if req.require_no_debug && self.policy.debug() {
            return Err(SnpError::PolicyRejected("guest debug flag is enabled"));
        }
        if req.require_no_migrate_ma && self.policy.migrate_ma() {
            return Err(SnpError::PolicyRejected("guest migrate_ma flag is enabled"));
        }
        if !self.reported_tcb.meets_floor(&req.min_tcb) {
            return Err(SnpError::TcbBelowFloor {
                reported: self.reported_tcb,
                minimum: req.min_tcb,
            });
        }
        Ok(())
    }
}

/// AMD SEV-SNP X.509 certificate chain in DER format: ARK → ASK → VCEK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AmdCertChain {
    /// AMD Root Key certificate (DER).
    pub ark_der: Vec<u8>,
    /// AMD SEV Signing Key certificate (DER).
    pub ask_der: Vec<u8>,
    /// Versioned Chip Endorsement Key certificate (DER).
    pub vcek_der: Vec<u8>,
}

/// Verify the AMD certificate chain (ARK → ASK → VCEK), report policy/TCB, and the VCEK
/// ECDSA P-384 signature over the 1184-byte SNP report.
///
/// When `trusted_ark_der` is `Some`, `chain.ark_der` MUST match it byte-for-byte.
pub fn verify_snp_report(
    report_bytes: &[u8],
    chain: &AmdCertChain,
    trusted_ark_der: Option<&[u8]>,
    policy: &SnpPolicyRequirements,
) -> Result<SnpReport, SnpError> {
    let report = SnpReport::parse(report_bytes)?;
    report.check_policy(policy)?;

    let vcek_pubkey = verify_amd_cert_chain(chain, trusted_ark_der)?;

    let mut sig_fixed = [0u8; 96];
    sig_fixed[..48].copy_from_slice(&report.sig_r_be);
    sig_fixed[48..].copy_from_slice(&report.sig_s_be);

    UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, &vcek_pubkey)
        .verify(&report_bytes[..SNP_REPORT_SIGNED_LEN], &sig_fixed)
        .map_err(|_| SnpError::ReportSignatureInvalid)?;

    Ok(report)
}

/// Verify the ARK → ASK → VCEK X.509 certificate chain and return the VCEK's uncompressed
/// P-384 public key bytes (`0x04 || X(48) || Y(48)`).
pub fn verify_amd_cert_chain(
    chain: &AmdCertChain,
    trusted_ark_der: Option<&[u8]>,
) -> Result<Vec<u8>, SnpError> {
    if let Some(expected_ark) = trusted_ark_der {
        if chain.ark_der.as_slice() != expected_ark {
            return Err(SnpError::UntrustedArk);
        }
    }

    let ark = parse_x509_cert(&chain.ark_der, "ARK")?;
    let ask = parse_x509_cert(&chain.ask_der, "ASK")?;
    let vcek = parse_x509_cert(&chain.vcek_der, "VCEK")?;

    // 1. ARK self-signature.
    verify_cert_sig(&ark, &ark, "ARK")?;
    // 2. ASK signed by ARK.
    verify_cert_sig(&ask, &ark, "ASK")?;
    // 3. VCEK signed by ASK.
    verify_cert_sig(&vcek, &ask, "VCEK")?;

    if vcek.spki_key_alg != KeyAlg::EcP384 {
        return Err(SnpError::InvalidCertificate {
            cert: "VCEK",
            reason: "VCEK public key must be EC P-384",
        });
    }
    Ok(vcek.spki_key_bytes.to_vec())
}

// ---------------------------------------------------------------------------
// Minimal strict ASN.1 DER X.509 parser for ARK / ASK / VCEK verification
// ---------------------------------------------------------------------------

// OID bytes (value portion of ASN.1 OBJECT IDENTIFIER):
// 1.2.840.10045.4.3.3 = ecdsa-with-SHA384
const OID_ECDSA_SHA384: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03];
// 1.2.840.113549.1.1.10 = rsassaPss (AMD Milan/Genoa ARK & ASK use RSA-PSS SHA-384)
const OID_RSASSA_PSS: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A];
// 1.2.840.113549.1.1.12 = sha384WithRSAEncryption
const OID_RSA_SHA384: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C];
// 1.2.840.10045.2.1 = id-ecPublicKey
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
// 1.3.132.0.34 = secp384r1 (P-384)
const OID_SECP384R1: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22];
// 1.2.840.113549.1.1.1 = rsaEncryption
const OID_RSA_ENCRYPTION: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SigAlg {
    EcdsaSha384,
    RsaPssSha384,
    RsaPkcs1Sha384,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyAlg {
    EcP384,
    Rsa,
}

struct ParsedCert<'a> {
    tbs_raw: &'a [u8],
    sig_alg: SigAlg,
    sig_bytes: &'a [u8],
    spki_key_alg: KeyAlg,
    spki_key_bytes: &'a [u8],
}

fn verify_cert_sig(
    subject: &ParsedCert<'_>,
    issuer: &ParsedCert<'_>,
    role: &'static str,
) -> Result<(), SnpError> {
    let alg: &'static dyn signature::VerificationAlgorithm =
        match (issuer.spki_key_alg, subject.sig_alg) {
            (KeyAlg::EcP384, SigAlg::EcdsaSha384) => &ECDSA_P384_SHA384_ASN1,
            (KeyAlg::Rsa, SigAlg::RsaPssSha384) => &RSA_PSS_2048_8192_SHA384,
            (KeyAlg::Rsa, SigAlg::RsaPkcs1Sha384) => &RSA_PKCS1_2048_8192_SHA384,
            _ => return Err(SnpError::CertSignatureInvalid(role)),
        };
    UnparsedPublicKey::new(alg, issuer.spki_key_bytes)
        .verify(subject.tbs_raw, subject.sig_bytes)
        .map_err(|_| SnpError::CertSignatureInvalid(role))
}

type DerTlv<'a> = (&'a [u8], &'a [u8], &'a [u8]);
type AnyDerTlv<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);

fn read_tlv(input: &[u8], expected_tag: u8) -> Option<DerTlv<'_>> {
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

fn read_any_tlv(input: &[u8]) -> Option<AnyDerTlv<'_>> {
    let tag = *input.first()?;
    let (full, val, rest) = read_tlv(input, tag)?;
    Some((tag, full, val, rest))
}

fn parse_x509_cert<'a>(der: &'a [u8], role: &'static str) -> Result<ParsedCert<'a>, SnpError> {
    let err = |reason: &'static str| SnpError::InvalidCertificate { cert: role, reason };

    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let (_, cert_body, trailing) = read_tlv(der, 0x30).ok_or(err("outer SEQUENCE"))?;
    if !trailing.is_empty() {
        return Err(err("trailing bytes after Certificate"));
    }
    let (tbs_raw, tbs_body, rest) = read_tlv(cert_body, 0x30).ok_or(err("tbsCertificate"))?;
    let (_, sig_alg_seq, rest) = read_tlv(rest, 0x30).ok_or(err("signatureAlgorithm"))?;
    let (_, sig_bits, rest) = read_tlv(rest, 0x03).ok_or(err("signatureValue BIT STRING"))?;
    if !rest.is_empty() || sig_bits.is_empty() || sig_bits[0] != 0 {
        return Err(err("malformed signatureValue"));
    }
    let sig_bytes = &sig_bits[1..];

    let (_, sig_oid, _) = read_tlv(sig_alg_seq, 0x06).ok_or(err("signatureAlgorithm OID"))?;
    let sig_alg = if sig_oid == OID_ECDSA_SHA384 {
        SigAlg::EcdsaSha384
    } else if sig_oid == OID_RSASSA_PSS {
        SigAlg::RsaPssSha384
    } else if sig_oid == OID_RSA_SHA384 {
        SigAlg::RsaPkcs1Sha384
    } else {
        return Err(err("unsupported signatureAlgorithm OID"));
    };

    // Walk TBSCertificate:
    // [0] EXPLICIT version (optional), serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
    let mut cur = tbs_body;
    if cur.first() == Some(&0xA0) {
        let (_, _, _, next) = read_any_tlv(cur).ok_or(err("version"))?;
        cur = next;
    }
    for field in [
        "serialNumber",
        "tbs.signature",
        "issuer",
        "validity",
        "subject",
    ] {
        let (_, _, _, next) = read_any_tlv(cur).ok_or(err(field))?;
        cur = next;
    }
    let (_, spki_body, _) = read_tlv(cur, 0x30).ok_or(err("subjectPublicKeyInfo"))?;
    let (_, alg_id_body, spki_rest) = read_tlv(spki_body, 0x30).ok_or(err("spki algorithm"))?;
    let (_, spki_bits, _) = read_tlv(spki_rest, 0x03).ok_or(err("spki BIT STRING"))?;
    if spki_bits.is_empty() || spki_bits[0] != 0 {
        return Err(err("spki BIT STRING unused bits"));
    }
    let spki_key_bytes = &spki_bits[1..];

    let (_, key_oid, key_params) = read_tlv(alg_id_body, 0x06).ok_or(err("spki OID"))?;
    let spki_key_alg = if key_oid == OID_EC_PUBLIC_KEY {
        let (_, curve_oid, _) = read_tlv(key_params, 0x06).ok_or(err("EC curve OID"))?;
        if curve_oid != OID_SECP384R1 {
            return Err(err("EC curve must be secp384r1"));
        }
        KeyAlg::EcP384
    } else if key_oid == OID_RSA_ENCRYPTION {
        KeyAlg::Rsa
    } else {
        return Err(err("unsupported SPKI key algorithm"));
    };

    Ok(ParsedCert {
        tbs_raw,
        sig_alg,
        sig_bytes,
        spki_key_alg,
        spki_key_bytes,
    })
}

/// Synthetic P-384 AMD certificate chain and signed 1184-byte SNP report generator for tests.
///
/// Produces real ECDSA P-384 X.509 DER certificates (ARK → ASK → VCEK) and a real signed
/// 1184-byte AMD SEV-SNP report that passes [`verify_snp_report`] with full cryptographic
/// verification.
pub mod test_fixture {
    use super::*;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{
        EcdsaKeyPair, KeyPair, ECDSA_P384_SHA384_ASN1_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING,
    };

    /// A self-contained synthetic AMD SEV-SNP test PKI (ARK → ASK → VCEK).
    pub struct SnpTestPki {
        /// Trusted ARK DER certificate.
        pub ark_der: Vec<u8>,
        /// ASK DER certificate signed by ARK.
        pub ask_der: Vec<u8>,
        /// VCEK DER certificate signed by ASK.
        pub vcek_der: Vec<u8>,
        vcek_pkcs8: Vec<u8>,
    }

    impl SnpTestPki {
        /// Generate a fresh P-384 ARK → ASK → VCEK certificate chain.
        pub fn generate() -> Self {
            let rng = SystemRandom::new();
            let ark_doc =
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng).expect("ark");
            let ask_doc =
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng).expect("ask");
            let vcek_doc =
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng).expect("vcek");

            let ark_kp =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, ark_doc.as_ref())
                    .expect("ark kp");
            let ask_kp =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, ask_doc.as_ref())
                    .expect("ask kp");
            let vcek_kp =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, vcek_doc.as_ref())
                    .expect("vcek kp");

            let ark_der = build_p384_cert(
                "AMD-Test-ARK",
                "AMD-Test-ARK",
                ark_kp.public_key().as_ref(),
                &ark_kp,
                &rng,
            );
            let ask_der = build_p384_cert(
                "AMD-Test-ARK",
                "AMD-Test-ASK",
                ask_kp.public_key().as_ref(),
                &ark_kp,
                &rng,
            );
            let vcek_der = build_p384_cert(
                "AMD-Test-ASK",
                "AMD-Test-VCEK",
                vcek_kp.public_key().as_ref(),
                &ask_kp,
                &rng,
            );

            Self {
                ark_der,
                ask_der,
                vcek_der,
                vcek_pkcs8: vcek_doc.as_ref().to_vec(),
            }
        }

        /// Return the [`AmdCertChain`] for this test PKI.
        pub fn cert_chain(&self) -> AmdCertChain {
            AmdCertChain {
                ark_der: self.ark_der.clone(),
                ask_der: self.ask_der.clone(),
                vcek_der: self.vcek_der.clone(),
            }
        }

        /// Build and sign a 1184-byte AMD SEV-SNP report with the given parameters.
        pub fn sign_report(
            &self,
            measurement: [u8; SNP_MEASUREMENT_LEN],
            report_data: [u8; 64],
            policy: SnpGuestPolicy,
            tcb: SnpTcbVersion,
            vmpl: u32,
        ) -> Vec<u8> {
            let mut buf = vec![0u8; SNP_REPORT_LEN];
            buf[0x00..0x04].copy_from_slice(&2u32.to_le_bytes()); // version = 2
            buf[0x04..0x08].copy_from_slice(&1u32.to_le_bytes()); // guest_svn = 1
            buf[0x08..0x10].copy_from_slice(&policy.0.to_le_bytes());
            buf[0x30..0x34].copy_from_slice(&vmpl.to_le_bytes());
            buf[0x34..0x38].copy_from_slice(&SNP_SIG_ALGO_ECDSA_P384_SHA384.to_le_bytes());
            buf[0x38..0x40].copy_from_slice(&tcb.to_u64().to_le_bytes());
            buf[0x50..0x90].copy_from_slice(&report_data);
            buf[0x90..0xC0].copy_from_slice(&measurement);
            buf[0x180..0x188].copy_from_slice(&tcb.to_u64().to_le_bytes());

            let rng = SystemRandom::new();
            let vcek_fixed =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &self.vcek_pkcs8)
                    .expect("vcek fixed kp");
            let sig = vcek_fixed
                .sign(&rng, &buf[..SNP_REPORT_SIGNED_LEN])
                .expect("sign snp report");
            let sig_bytes = sig.as_ref();
            assert_eq!(sig_bytes.len(), 96);

            // Convert big-endian (r, s) to AMD's 72-byte little-endian layout.
            for i in 0..48 {
                buf[0x2A0 + i] = sig_bytes[47 - i];
                buf[0x2E8 + i] = sig_bytes[95 - i];
            }
            buf
        }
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
        // SEQUENCE { SET { SEQUENCE { OID 2.5.4.3, UTF8String cn } } }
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

    fn build_p384_cert(
        issuer_cn: &str,
        subject_cn: &str,
        subject_pub: &[u8],
        issuer_kp: &EcdsaKeyPair,
        rng: &SystemRandom,
    ) -> Vec<u8> {
        let version = der_tlv(0xA0, &der_tlv(0x02, &[2])); // v3
        let serial = der_tlv(0x02, &[0x01]);
        let sig_alg = der_seq(&[der_tlv(0x06, OID_ECDSA_SHA384)]);
        let issuer = der_cn(issuer_cn);
        let validity = der_seq(&[
            der_tlv(0x17, b"200101000000Z"),
            der_tlv(0x17, b"491231235959Z"),
        ]);
        let subject = der_cn(subject_cn);
        let spki_alg = der_seq(&[
            der_tlv(0x06, OID_EC_PUBLIC_KEY),
            der_tlv(0x06, OID_SECP384R1),
        ]);
        let spki = der_seq(&[spki_alg, der_bit_string(subject_pub)]);

        let tbs = der_seq(&[
            version,
            serial,
            sig_alg.clone(),
            issuer,
            validity,
            subject,
            spki,
        ]);
        let sig = issuer_kp.sign(rng, &tbs).expect("sign cert");
        der_seq(&[tbs, sig_alg, der_bit_string(sig.as_ref())])
    }
}

#[cfg(test)]
mod tests {
    use super::test_fixture::SnpTestPki;
    use super::*;

    #[test]
    fn valid_snp_report_and_cert_chain_verify() {
        let pki = SnpTestPki::generate();
        let measurement = [0xABu8; SNP_MEASUREMENT_LEN];
        let report_data = [0xCDu8; 64];
        let tcb = SnpTcbVersion {
            boot_loader: 3,
            tee: 0,
            snp: 14,
            microcode: 209,
        };
        let policy = SnpGuestPolicy(0x0003_0000); // SMT=1, debug=0, migrate_ma=0
        let report_bytes = pki.sign_report(measurement, report_data, policy, tcb, 0);

        let req = SnpPolicyRequirements {
            min_tcb: SnpTcbVersion {
                boot_loader: 2,
                tee: 0,
                snp: 10,
                microcode: 200,
            },
            ..Default::default()
        };

        let parsed = verify_snp_report(&report_bytes, &pki.cert_chain(), Some(&pki.ark_der), &req)
            .expect("valid report verifies");
        assert_eq!(parsed.measurement, measurement);
        assert_eq!(parsed.report_data, report_data);
        assert_eq!(parsed.reported_tcb, tcb);
    }

    #[test]
    fn debug_flag_tcb_floor_and_tampered_report_are_rejected() {
        let pki = SnpTestPki::generate();
        let measurement = [0x11u8; SNP_MEASUREMENT_LEN];
        let report_data = [0x22u8; 64];
        let tcb = SnpTcbVersion {
            boot_loader: 3,
            tee: 0,
            snp: 14,
            microcode: 209,
        };

        // 1. Debug flag enabled => rejected.
        let debug_policy = SnpGuestPolicy(1 << 19);
        let debug_report = pki.sign_report(measurement, report_data, debug_policy, tcb, 0);
        assert!(matches!(
            verify_snp_report(
                &debug_report,
                &pki.cert_chain(),
                Some(&pki.ark_der),
                &SnpPolicyRequirements::default()
            ),
            Err(SnpError::PolicyRejected(_))
        ));

        // 2. TCB below floor => rejected.
        let ok_report = pki.sign_report(measurement, report_data, SnpGuestPolicy(0), tcb, 0);
        let strict_tcb = SnpPolicyRequirements {
            min_tcb: SnpTcbVersion {
                boot_loader: 4,
                tee: 0,
                snp: 14,
                microcode: 209,
            },
            ..Default::default()
        };
        assert!(matches!(
            verify_snp_report(
                &ok_report,
                &pki.cert_chain(),
                Some(&pki.ark_der),
                &strict_tcb
            ),
            Err(SnpError::TcbBelowFloor { .. })
        ));

        // 3. Untrusted ARK => rejected.
        let other_pki = SnpTestPki::generate();
        assert_eq!(
            verify_snp_report(
                &ok_report,
                &pki.cert_chain(),
                Some(&other_pki.ark_der),
                &SnpPolicyRequirements::default()
            ),
            Err(SnpError::UntrustedArk)
        );

        // 4. Tampered report body => signature invalid.
        let mut tampered = ok_report;
        tampered[0x50] ^= 0x01;
        assert_eq!(
            verify_snp_report(
                &tampered,
                &pki.cert_chain(),
                Some(&pki.ark_der),
                &SnpPolicyRequirements::default()
            ),
            Err(SnpError::ReportSignatureInvalid)
        );
    }
}
