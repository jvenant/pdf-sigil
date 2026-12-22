use anyhow::{bail, Context, Result};
use chrono::{Datelike as _, Duration, Utc};
use p256::ecdsa::signature::{Signer as _, Verifier as _};
use p256::pkcs8::{DecodePublicKey as _, EncodePublicKey as _};
use rsa::pkcs1v15::{SigningKey as RsaSigningKey, VerifyingKey as RsaVerifyingKey};
use rsa::signature::{RandomizedSigner as _, SignatureEncoding as _};
use sha2::{Digest, Sha256};

// Standard ASN.1 OIDs (raw value bytes without tag/length)
const OID_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01];
const OID_SIGNED_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_RSA_ENCRYPTION: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
const OID_SHA256_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
const OID_ECDSA_WITH_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];

const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const OID_ORG_NAME: &[u8] = &[0x55, 0x04, 0x0A];

const OID_EXT_SUBJECT_KEY_ID: &[u8] = &[0x55, 0x1D, 0x0E];
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x0F];
const OID_EXT_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];

const OID_CONTENT_TYPE: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03];
const OID_MESSAGE_DIGEST: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04];
const OID_SIGNING_TIME: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x05];

// Custom unsigned attribute OID (1.3.6.1.4.1.59999.1) to store the native SSH/PEM/GPG signature
const OID_PDF_SIGN_NATIVE_SIG: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x83, 0xD4, 0x5F, 0x01];

pub enum CmsSigningKey {
    P256(p256::ecdsa::SigningKey),
    Rsa(rsa::RsaPrivateKey),
}

impl CmsSigningKey {
    pub fn subject_public_key_info_der(&self) -> Result<Vec<u8>> {
        match self {
            CmsSigningKey::P256(key) => {
                let vk = key.verifying_key();
                let doc = vk
                    .to_public_key_der()
                    .context("Failed to encode P-256 SubjectPublicKeyInfo DER")?;
                Ok(doc.as_bytes().to_vec())
            }
            CmsSigningKey::Rsa(key) => {
                let pub_key = rsa::RsaPublicKey::from(key);
                let doc = pub_key
                    .to_public_key_der()
                    .context("Failed to encode RSA SubjectPublicKeyInfo DER")?;
                Ok(doc.as_bytes().to_vec())
            }
        }
    }

    pub fn signature_algorithm_identifier_der(&self) -> Vec<u8> {
        match self {
            // RFC 5758 Section 3.2: ecdsa-with-SHA256 MUST omit parameters
            CmsSigningKey::P256(_) => der_sequence(&[der_oid(OID_ECDSA_WITH_SHA256)]),
            // RFC 4055: sha256WithRSAEncryption includes NULL parameters
            CmsSigningKey::Rsa(_) => der_sequence(&[der_oid(OID_SHA256_WITH_RSA), der_null()]),
        }
    }

    pub fn sign_bytes(&self, data: &[u8]) -> Vec<u8> {
        match self {
            CmsSigningKey::P256(key) => {
                let sig: p256::ecdsa::Signature = key.sign(data);
                sig.to_der().as_bytes().to_vec()
            }
            CmsSigningKey::Rsa(key) => {
                let signing_key = RsaSigningKey::<Sha256>::new(key.clone());
                let mut rng = rand::thread_rng();
                let sig = signing_key.sign_with_rng(&mut rng, data);
                sig.to_bytes().to_vec()
            }
        }
    }
}

/// Builds a complete DER-encoded CMS / PKCS#7 `ContentInfo` (`SignedData`) detached signature
/// over `byte_range_sha256`, embedding a self-signed X.509v3 certificate for `signer_cn` and
/// attaching `native_sig_encoded` in `unsignedAttrs`.
pub fn build_pkcs7_detached_signature(
    cms_key: &CmsSigningKey,
    signer_cn: &str,
    byte_range_sha256: &[u8; 32],
    native_sig_encoded: &str,
) -> Result<Vec<u8>> {
    let spki_der = cms_key.subject_public_key_info_der()?;
    let sig_alg_der = cms_key.signature_algorithm_identifier_der();

    // Deterministic positive 16-byte serial number derived from SPKI
    let spki_hash = Sha256::digest(&spki_der);
    let mut serial_bytes = [0u8; 16];
    serial_bytes.copy_from_slice(&spki_hash[..16]);
    serial_bytes[0] &= 0x7F;
    if serial_bytes[0] == 0 {
        serial_bytes[0] = 0x01;
    }

    let clean_cn = if signer_cn.trim().is_empty() {
        "PDF Signer"
    } else {
        signer_cn.trim()
    };

    let issuer_and_subject_der = build_x500_name(clean_cn, "pdf-sign");

    // Validity: now - 1 day to now + 10 years
    let now = Utc::now();
    let not_before = now - Duration::days(1);
    let not_after = now + Duration::days(3650);
    let validity_der = der_sequence(&[der_x509_time(not_before), der_x509_time(not_after)]);

    // X.509v3 Extensions:
    // 1. BasicConstraints: critical, CA:FALSE (empty sequence)
    let ext_basic_constraints = der_sequence(&[
        der_oid(OID_EXT_BASIC_CONSTRAINTS),
        der_boolean(true),
        der_octet_string(&der_sequence(&[])),
    ]);

    // 2. KeyUsage: critical, digitalSignature (bit 0) | nonRepudiation/contentCommitment (bit 1)
    //    Bits: 1100_0000 (0xC0) with 6 unused bits
    let key_usage_bitstring = der_bit_string(&[0xC0], 6);
    let ext_key_usage = der_sequence(&[
        der_oid(OID_EXT_KEY_USAGE),
        der_boolean(true),
        der_octet_string(&key_usage_bitstring),
    ]);

    // 3. SubjectKeyIdentifier: 20-byte hash prefix of SPKI
    let ext_ski = der_sequence(&[
        der_oid(OID_EXT_SUBJECT_KEY_ID),
        der_octet_string(&der_octet_string(&spki_hash[..20])),
    ]);

    let extensions_seq = der_sequence(&[ext_basic_constraints, ext_key_usage, ext_ski]);
    let extensions_explicit_3 = der_tagged(0xA3, &extensions_seq);

    // TBSCertificate
    let tbs_cert_der = der_sequence(&[
        der_tagged(0xA0, &der_integer_u64(2)), // version v3 (2)
        der_integer_bytes(&serial_bytes),      // serialNumber
        sig_alg_der.clone(),                   // signature AlgorithmIdentifier
        issuer_and_subject_der.clone(),        // issuer
        validity_der,                          // validity
        issuer_and_subject_der.clone(),        // subject
        spki_der,                              // subjectPublicKeyInfo
        extensions_explicit_3,                 // extensions [3]
    ]);

    let cert_sig_bytes = cms_key.sign_bytes(&tbs_cert_der);
    let certificate_der = der_sequence(&[
        tbs_cert_der,
        sig_alg_der.clone(),
        der_bit_string(&cert_sig_bytes, 0),
    ]);

    // CMS SignedAttributes:
    // 1. contentType = id-data
    let attr_content_type = der_sequence(&[
        der_oid(OID_CONTENT_TYPE),
        der_set(&[der_oid(OID_DATA)]),
    ]);

    // 2. signingTime = current UTC time
    let attr_signing_time = der_sequence(&[
        der_oid(OID_SIGNING_TIME),
        der_set(&[der_x509_time(now)]),
    ]);

    // 3. messageDigest = SHA-256 of PDF /ByteRange
    let attr_message_digest = der_sequence(&[
        der_oid(OID_MESSAGE_DIGEST),
        der_set(&[der_octet_string(byte_range_sha256)]),
    ]);

    // DER SET OF ordering: sort attributes by their encoded bytes
    let mut attrs = vec![attr_content_type, attr_signing_time, attr_message_digest];
    attrs.sort();

    // RFC 5652: Sign over DER SET (tag 0x31), encode in SignerInfo as [0] IMPLICIT (tag 0xA0)
    let signed_attrs_for_signing = der_set(&attrs);
    let signed_attrs_implicit = der_tagged_slices(0xA0, &attrs);

    let cms_sig_bytes = cms_key.sign_bytes(&signed_attrs_for_signing);

    // IssuerAndSerialNumber
    let issuer_and_serial = der_sequence(&[
        issuer_and_subject_der,
        der_integer_bytes(&serial_bytes),
    ]);

    // digestAlgorithm = SHA-256 (with NULL parameter for maximum CMS compatibility)
    let digest_alg_sha256 = der_sequence(&[der_oid(OID_SHA256), der_null()]);

    // unsignedAttrs [1] IMPLICIT containing the native SSH/PEM/GPG signature string
    let unsigned_attr_native = der_sequence(&[
        der_oid(OID_PDF_SIGN_NATIVE_SIG),
        der_set(&[der_utf8_string(native_sig_encoded)]),
    ]);
    let unsigned_attrs_implicit = der_tagged(0xA1, &unsigned_attr_native);

    // SignerInfo
    let signer_info = der_sequence(&[
        der_integer_u64(1),               // version 1
        issuer_and_serial,                // sid (IssuerAndSerialNumber)
        digest_alg_sha256.clone(),        // digestAlgorithm
        signed_attrs_implicit,            // signedAttrs [0] IMPLICIT
        sig_alg_der,                      // signatureAlgorithm
        der_octet_string(&cms_sig_bytes), // signature OCTET STRING
        unsigned_attrs_implicit,          // unsignedAttrs [1] IMPLICIT
    ]);

    // EncapsulatedContentInfo (detached: eContentType = id-data, eContent omitted)
    let encap_content_info = der_sequence(&[der_oid(OID_DATA)]);

    // SignedData
    let signed_data = der_sequence(&[
        der_integer_u64(1),                 // version 1
        der_set(&[digest_alg_sha256]),      // digestAlgorithms
        encap_content_info,                 // encapContentInfo
        der_tagged(0xA0, &certificate_der), // certificates [0] IMPLICIT
        der_set(&[signer_info]),            // signerInfos
    ]);

    // ContentInfo
    let content_info = der_sequence(&[
        der_oid(OID_SIGNED_DATA),
        der_tagged(0xA0, &signed_data),
    ]);

    Ok(content_info)
}

struct X509CertInfo<'a> {
    issuer_tlv: &'a [u8],
    serial_tlv: &'a [u8],
    spki_tlv: &'a [u8],
    ski: Option<&'a [u8]>,
}

/// Parses a DER-encoded CMS / PKCS#7 `ContentInfo` (`SignedData`), verifies that:
/// 1. `signedAttrs` contains a `messageDigest` matching `expected_byte_range_sha256`,
/// 2. the CMS signature over `signedAttrs` (re-tagged as DER `SET`) cryptographically verifies
///    against the matched embedded X.509 certificate's public key.
///
/// Returns the optional `OID_PDF_SIGN_NATIVE_SIG` value from `unsignedAttrs`.
pub fn verify_pkcs7_detached_signature(
    cms_der: &[u8],
    expected_byte_range_sha256: &[u8; 32],
) -> Result<Option<String>> {
    // 1. Parse outer ContentInfo SEQUENCE (allow zero-padding from PDF /Contents hex buffer)
    let (ci_tag, ci_body, _, trailing) =
        parse_der_tlv(cms_der).context("Invalid DER in CMS ContentInfo")?;
    if ci_tag != 0x30 {
        bail!("CMS ContentInfo is not a DER SEQUENCE");
    }
    if !trailing.iter().all(|&b| b == 0) {
        bail!("CMS ContentInfo has unexpected non-zero trailing bytes");
    }

    let (ct_tag, ct_oid, _, rest) =
        parse_der_tlv(ci_body).context("Missing contentType OID in CMS ContentInfo")?;
    if ct_tag != 0x06 || ct_oid != OID_SIGNED_DATA {
        bail!("CMS ContentInfo is not SignedData");
    }

    let (sd_wrap_tag, sd_wrap_body, _, _) =
        parse_der_tlv(rest).context("Missing SignedData [0] wrapper in ContentInfo")?;
    if sd_wrap_tag != 0xA0 {
        bail!("Invalid SignedData explicit tag in ContentInfo");
    }

    let (sd_tag, mut sd_rest, _, _) =
        parse_der_tlv(sd_wrap_body).context("Missing SignedData SEQUENCE")?;
    if sd_tag != 0x30 {
        bail!("SignedData is not a DER SEQUENCE");
    }

    // 2. Parse SignedData fields: version, digestAlgorithms, encapContentInfo, [0] certs, [1] crls, signerInfos
    let (ver_tag, _, _, r) = parse_der_tlv(sd_rest).context("Missing SignedData.version")?;
    if ver_tag != 0x02 {
        bail!("Invalid SignedData.version tag");
    }
    let (da_tag, _, _, r) = parse_der_tlv(r).context("Missing SignedData.digestAlgorithms")?;
    if da_tag != 0x31 {
        bail!("Invalid SignedData.digestAlgorithms tag");
    }
    let (eci_tag, _, _, r) = parse_der_tlv(r).context("Missing SignedData.encapContentInfo")?;
    if eci_tag != 0x30 {
        bail!("Invalid SignedData.encapContentInfo tag");
    }
    sd_rest = r;

    let mut certs = Vec::new();
    if let Some((0xA0, certs_body, _, r)) = parse_der_tlv(sd_rest) {
        let mut c_rest = certs_body;
        while !c_rest.is_empty() {
            let (tag, _, cert_tlv, next) =
                parse_der_tlv(c_rest).context("Malformed certificate entry in SignedData")?;
            if tag == 0x30 {
                if let Ok(info) = parse_x509_cert_info(cert_tlv) {
                    certs.push(info);
                }
            }
            c_rest = next;
        }
        sd_rest = r;
    }

    // Skip optional crls [1]
    if let Some((0xA1, _, _, r)) = parse_der_tlv(sd_rest) {
        sd_rest = r;
    }

    let (sis_tag, mut sis_body, _, _) =
        parse_der_tlv(sd_rest).context("Missing SignedData.signerInfos")?;
    if sis_tag != 0x31 || sis_body.is_empty() {
        bail!("SignedData.signerInfos is missing or empty");
    }

    // 3. Parse and verify the first SignerInfo
    let (si_tag, mut si_rest, _, _) =
        parse_der_tlv(sis_body).context("Malformed SignerInfo entry")?;
    if si_tag != 0x30 {
        bail!("SignerInfo is not a DER SEQUENCE");
    }
    let _ = &mut sis_body;

    // version
    let (si_ver_tag, _, _, r) = parse_der_tlv(si_rest).context("Missing SignerInfo.version")?;
    if si_ver_tag != 0x02 {
        bail!("Invalid SignerInfo.version tag");
    }

    // sid: IssuerAndSerialNumber (0x30) or subjectKeyIdentifier [0] (0x80)
    let (sid_tag, sid_body, _, r) = parse_der_tlv(r).context("Missing SignerInfo.sid")?;
    let matched_cert = match sid_tag {
        0x30 => {
            let (iss_tag, _, issuer_tlv, sr) =
                parse_der_tlv(sid_body).context("Missing issuer in IssuerAndSerialNumber")?;
            let (ser_tag, _, serial_tlv, _) =
                parse_der_tlv(sr).context("Missing serialNumber in IssuerAndSerialNumber")?;
            if iss_tag != 0x30 || ser_tag != 0x02 {
                bail!("Invalid IssuerAndSerialNumber fields");
            }
            certs
                .iter()
                .find(|c| c.issuer_tlv == issuer_tlv && c.serial_tlv == serial_tlv)
                .context("No embedded X.509 certificate matches SignerInfo IssuerAndSerialNumber")?
        }
        0x80 => certs
            .iter()
            .find(|c| c.ski == Some(sid_body))
            .context("No embedded X.509 certificate matches SignerInfo SubjectKeyIdentifier")?,
        _ => bail!("Unsupported SignerInfo.sid tag: 0x{:02X}", sid_tag),
    };

    // digestAlgorithm
    let (dig_alg_tag, dig_alg_body, _, r) =
        parse_der_tlv(r).context("Missing SignerInfo.digestAlgorithm")?;
    if dig_alg_tag != 0x30 {
        bail!("Invalid SignerInfo.digestAlgorithm tag");
    }
    let (dig_oid_tag, dig_oid, _, _) =
        parse_der_tlv(dig_alg_body).context("Missing OID in SignerInfo.digestAlgorithm")?;
    if dig_oid_tag != 0x06 || dig_oid != OID_SHA256 {
        bail!("Unsupported CMS digest algorithm (only SHA-256 is supported)");
    }

    // signedAttrs [0] IMPLICIT
    let (sa_tag, sa_body, _, r) =
        parse_der_tlv(r).context("Missing SignerInfo.signedAttrs [0]")?;
    if sa_tag != 0xA0 {
        bail!("CMS SignerInfo is missing signedAttrs [0]");
    }

    // Verify messageDigest inside signedAttrs
    let mut found_message_digest = false;
    let mut attr_rest = sa_body;
    while !attr_rest.is_empty() {
        let (a_tag, a_body, _, next) =
            parse_der_tlv(attr_rest).context("Malformed attribute in signedAttrs")?;
        if a_tag != 0x30 {
            bail!("Invalid attribute tag in signedAttrs");
        }
        let (oid_tag, oid, _, vr) =
            parse_der_tlv(a_body).context("Missing OID in signedAttrs attribute")?;
        if oid_tag != 0x06 {
            bail!("Invalid OID tag in signedAttrs attribute");
        }
        let (set_tag, set_body, _, _) =
            parse_der_tlv(vr).context("Missing SET in signedAttrs attribute")?;
        if set_tag != 0x31 {
            bail!("Invalid values SET tag in signedAttrs attribute");
        }
        if oid == OID_MESSAGE_DIGEST {
            if found_message_digest {
                bail!("Duplicate messageDigest attribute in CMS signedAttrs");
            }
            let (md_tag, md_bytes, _, md_rem) =
                parse_der_tlv(set_body).context("Missing messageDigest OCTET STRING")?;
            if md_tag != 0x04 || !md_rem.is_empty() {
                bail!("Invalid messageDigest attribute encoding");
            }
            if md_bytes != expected_byte_range_sha256 {
                bail!("CMS / PKCS#7 messageDigest does not match the PDF /ByteRange SHA-256 digest.");
            }
            found_message_digest = true;
        }
        attr_rest = next;
    }

    if !found_message_digest {
        bail!("CMS signedAttrs is missing the required messageDigest attribute.");
    }

    // RFC 5652 §5.4: verify signature over DER SET (tag 0x31) containing the exact signedAttrs bytes
    let signed_attrs_der_set = der_tlv(0x31, sa_body);

    // signatureAlgorithm
    let (sig_alg_tag, sig_alg_body, _, r) =
        parse_der_tlv(r).context("Missing SignerInfo.signatureAlgorithm")?;
    if sig_alg_tag != 0x30 {
        bail!("Invalid SignerInfo.signatureAlgorithm tag");
    }
    let (sig_oid_tag, sig_oid, _, _) =
        parse_der_tlv(sig_alg_body).context("Missing OID in SignerInfo.signatureAlgorithm")?;
    if sig_oid_tag != 0x06 {
        bail!("Invalid OID tag in SignerInfo.signatureAlgorithm");
    }

    // signature OCTET STRING
    let (sig_tag, sig_bytes, _, r) =
        parse_der_tlv(r).context("Missing SignerInfo.signature")?;
    if sig_tag != 0x04 {
        bail!("Invalid SignerInfo.signature tag");
    }
    si_rest = r;

    // 4. Cryptographically verify the CMS signature using the embedded certificate's SPKI
    if sig_oid == OID_ECDSA_WITH_SHA256 || sig_oid == OID_EC_PUBLIC_KEY {
        let vk = p256::ecdsa::VerifyingKey::from_public_key_der(matched_cert.spki_tlv)
            .context("Failed to parse P-256 public key from embedded X.509 certificate")?;
        let sig = p256::ecdsa::Signature::from_der(sig_bytes)
            .context("Invalid DER-encoded ECDSA signature in CMS SignerInfo")?;
        vk.verify(&signed_attrs_der_set, &sig)
            .context("CMS ECDSA-SHA256 signature verification failed")?;
    } else if sig_oid == OID_SHA256_WITH_RSA || sig_oid == OID_RSA_ENCRYPTION {
        let rsa_pub = rsa::RsaPublicKey::from_public_key_der(matched_cert.spki_tlv)
            .context("Failed to parse RSA public key from embedded X.509 certificate")?;
        let vk = RsaVerifyingKey::<Sha256>::new(rsa_pub);
        let sig = rsa::pkcs1v15::Signature::try_from(sig_bytes)
            .context("Invalid RSA PKCS#1 v1.5 signature bytes in CMS SignerInfo")?;
        vk.verify(&signed_attrs_der_set, &sig)
            .context("CMS RSA-SHA256 signature verification failed")?;
    } else {
        bail!("Unsupported CMS signature algorithm OID");
    }

    // 5. Parse optional unsignedAttrs [1] IMPLICIT for our custom native signature attribute
    if let Some((0xA1, ua_body, _, _)) = parse_der_tlv(si_rest) {
        let mut ua_rest = ua_body;
        while !ua_rest.is_empty() {
            let (a_tag, a_body, _, next) =
                parse_der_tlv(ua_rest).context("Malformed attribute in unsignedAttrs")?;
            if a_tag == 0x30 {
                if let Some((0x06, oid, _, vr)) = parse_der_tlv(a_body) {
                    if oid == OID_PDF_SIGN_NATIVE_SIG {
                        if let Some((0x31, set_body, _, _)) = parse_der_tlv(vr) {
                            if let Some((0x0C, str_bytes, _, _)) = parse_der_tlv(set_body) {
                                let s = std::str::from_utf8(str_bytes)
                                    .context("Invalid UTF-8 in native signature unsigned attribute")?;
                                return Ok(Some(s.to_string()));
                            }
                        }
                    }
                }
            }
            ua_rest = next;
        }
    }

    Ok(None)
}

fn parse_x509_cert_info(cert_tlv: &[u8]) -> Result<X509CertInfo<'_>> {
    let (c_tag, c_body, _, _) = parse_der_tlv(cert_tlv).context("Malformed X.509 certificate")?;
    if c_tag != 0x30 {
        bail!("X.509 certificate is not a SEQUENCE");
    }
    let (tbs_tag, mut r, _, _) = parse_der_tlv(c_body).context("Missing TBSCertificate")?;
    if tbs_tag != 0x30 {
        bail!("TBSCertificate is not a SEQUENCE");
    }

    // Optional version [0] EXPLICIT
    if let Some((0xA0, _, _, next)) = parse_der_tlv(r) {
        r = next;
    }

    // serialNumber
    let (ser_tag, _, serial_tlv, r) = parse_der_tlv(r).context("Missing cert serialNumber")?;
    if ser_tag != 0x02 {
        bail!("Invalid cert serialNumber tag");
    }

    // signature AlgorithmIdentifier
    let (sig_tag, _, _, r) = parse_der_tlv(r).context("Missing cert signature algorithm")?;
    if sig_tag != 0x30 {
        bail!("Invalid cert signature algorithm tag");
    }

    // issuer
    let (iss_tag, _, issuer_tlv, r) = parse_der_tlv(r).context("Missing cert issuer")?;
    if iss_tag != 0x30 {
        bail!("Invalid cert issuer tag");
    }

    // validity
    let (val_tag, _, _, r) = parse_der_tlv(r).context("Missing cert validity")?;
    if val_tag != 0x30 {
        bail!("Invalid cert validity tag");
    }

    // subject
    let (sub_tag, _, _, r) = parse_der_tlv(r).context("Missing cert subject")?;
    if sub_tag != 0x30 {
        bail!("Invalid cert subject tag");
    }

    // subjectPublicKeyInfo
    let (spki_tag, _, spki_tlv, mut r) =
        parse_der_tlv(r).context("Missing cert subjectPublicKeyInfo")?;
    if spki_tag != 0x30 {
        bail!("Invalid cert subjectPublicKeyInfo tag");
    }

    // Optional issuerUniqueID [1], subjectUniqueID [2], extensions [3]
    let mut ski = None;
    while !r.is_empty() {
        let Some((tag, body, _, next)) = parse_der_tlv(r) else {
            break;
        };
        if tag == 0xA3 {
            if let Some((0x30, mut ext_rest, _, _)) = parse_der_tlv(body) {
                while let Some((0x30, ext_body, _, ext_next)) = parse_der_tlv(ext_rest) {
                    if let Some((0x06, ext_oid, _, mut er)) = parse_der_tlv(ext_body) {
                        if ext_oid == OID_EXT_SUBJECT_KEY_ID {
                            // Skip optional critical BOOLEAN
                            if let Some((0x01, _, _, after_bool)) = parse_der_tlv(er) {
                                er = after_bool;
                            }
                            if let Some((0x04, octets, _, _)) = parse_der_tlv(er) {
                                if let Some((0x04, ski_bytes, _, _)) = parse_der_tlv(octets) {
                                    ski = Some(ski_bytes);
                                }
                            }
                        }
                    }
                    ext_rest = ext_next;
                }
            }
        }
        r = next;
    }

    Ok(X509CertInfo {
        issuer_tlv,
        serial_tlv,
        spki_tlv,
        ski,
    })
}

type DerTlv<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);

/// Parses a single DER TLV, returning `(tag, value_bytes, full_tlv_bytes, remaining_bytes)`.
fn parse_der_tlv(input: &[u8]) -> Option<DerTlv<'_>> {
    if input.len() < 2 {
        return None;
    }
    let tag = input[0];
    let b1 = input[1];
    let (len, header_len) = if (b1 & 0x80) == 0 {
        (b1 as usize, 2usize)
    } else {
        let num_octets = (b1 & 0x7F) as usize;
        if num_octets == 0 || num_octets > 4 || input.len() < 2 + num_octets {
            return None;
        }
        let mut l = 0usize;
        for i in 0..num_octets {
            l = (l << 8) | (input[2 + i] as usize);
        }
        (l, 2 + num_octets)
    };
    let end = header_len.checked_add(len)?;
    if input.len() < end {
        return None;
    }
    Some((tag, &input[header_len..end], &input[..end], &input[end..]))
}

fn build_x500_name(common_name: &str, org_name: &str) -> Vec<u8> {
    let rdn_org = der_set(&[der_sequence(&[
        der_oid(OID_ORG_NAME),
        der_utf8_string(org_name),
    ])]);
    let rdn_cn = der_set(&[der_sequence(&[
        der_oid(OID_COMMON_NAME),
        der_utf8_string(common_name),
    ])]);
    der_sequence(&[rdn_org, rdn_cn])
}

fn encode_der_length(len: usize, out: &mut Vec<u8>) {
    if len < 128 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    } else if len <= 0xFF_FFFF {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    } else {
        let len32 = u32::try_from(len).expect("DER length exceeds 4 GiB");
        out.push(0x84);
        out.extend_from_slice(&len32.to_be_bytes());
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 5 + body.len());
    out.push(tag);
    encode_der_length(body.len(), &mut out);
    out.extend_from_slice(body);
    out
}

fn der_tagged(tag: u8, body: &[u8]) -> Vec<u8> {
    der_tlv(tag, body)
}

fn der_tagged_slices(tag: u8, items: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = items.iter().map(|i| i.len()).sum();
    let mut body = Vec::with_capacity(total);
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(tag, &body)
}

fn der_sequence(items: &[Vec<u8>]) -> Vec<u8> {
    der_tagged_slices(0x30, items)
}

fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
    der_tagged_slices(0x31, items)
}

fn der_oid(oid_bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x06, oid_bytes)
}

fn der_null() -> Vec<u8> {
    vec![0x05, 0x00]
}

fn der_boolean(val: bool) -> Vec<u8> {
    vec![0x01, 0x01, if val { 0xFF } else { 0x00 }]
}

fn der_integer_u64(val: u64) -> Vec<u8> {
    if val == 0 {
        return vec![0x02, 0x01, 0x00];
    }
    let be = val.to_be_bytes();
    let first_non_zero = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
    der_integer_bytes(&be[first_non_zero..])
}

fn der_integer_bytes(unsigned_be: &[u8]) -> Vec<u8> {
    let start = unsigned_be
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(unsigned_be.len().saturating_sub(1));
    let trimmed = &unsigned_be[start..];
    let mut body = Vec::with_capacity(trimmed.len() + 1);
    if trimmed.is_empty() {
        body.push(0);
    } else {
        if (trimmed[0] & 0x80) != 0 {
            body.push(0x00);
        }
        body.extend_from_slice(trimmed);
    }
    der_tlv(0x02, &body)
}

fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

fn der_bit_string(bytes: &[u8], unused_bits: u8) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(unused_bits);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_utf8_string(s: &str) -> Vec<u8> {
    der_tlv(0x0C, s.as_bytes())
}

fn der_utc_time(s: &str) -> Vec<u8> {
    der_tlv(0x17, s.as_bytes())
}

fn der_x509_time(dt: chrono::DateTime<Utc>) -> Vec<u8> {
    if dt.year() < 2050 {
        der_utc_time(&dt.format("%y%m%d%H%M%SZ").to_string())
    } else {
        der_tlv(0x18, dt.format("%Y%m%d%H%M%SZ").to_string().as_bytes())
    }
}
