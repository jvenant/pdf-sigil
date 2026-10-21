use anyhow::{bail, Context, Result};
use ed25519_dalek::ed25519::SignatureEncoding as _;
use ed25519_dalek::pkcs8::EncodePublicKey as _;
use ed25519_dalek::Signer as _;
use rsa::pkcs1v15::SigningKey as RsaSigningKey;
use rsa::signature::RandomizedSigner as _;
use sha2::{Digest, Sha256};

// Standard ASN.1 OIDs (raw value bytes without tag/length)
const OID_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01];
const OID_SIGNED_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_SHA256_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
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

    // Validity: 2024-01-01 00:00:00Z to 2036-12-31 23:59:59Z
    let validity_der = der_sequence(&[
        der_utc_time("240101000000Z"),
        der_utc_time("361231235959Z"),
    ]);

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
    let now_utc = chrono::Utc::now().format("%y%m%d%H%M%SZ").to_string();
    let attr_signing_time = der_sequence(&[
        der_oid(OID_SIGNING_TIME),
        der_set(&[der_utc_time(&now_utc)]),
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
        der_integer_u64(1),              // version 1
        issuer_and_serial,               // sid (IssuerAndSerialNumber)
        digest_alg_sha256.clone(),       // digestAlgorithm
        signed_attrs_implicit,           // signedAttrs [0] IMPLICIT
        sig_alg_der,                     // signatureAlgorithm
        der_octet_string(&cms_sig_bytes),// signature OCTET STRING
        unsigned_attrs_implicit,         // unsignedAttrs [1] IMPLICIT
    ]);

    // EncapsulatedContentInfo (detached: eContentType = id-data, eContent omitted)
    let encap_content_info = der_sequence(&[der_oid(OID_DATA)]);

    // SignedData
    let signed_data = der_sequence(&[
        der_integer_u64(1),                         // version 1
        der_set(&[digest_alg_sha256]),              // digestAlgorithms
        encap_content_info,                         // encapContentInfo
        der_tagged(0xA0, &certificate_der),         // certificates [0] IMPLICIT
        der_set(&[signer_info]),                    // signerInfos
    ]);

    // ContentInfo
    let content_info = der_sequence(&[
        der_oid(OID_SIGNED_DATA),
        der_tagged(0xA0, &signed_data),
    ]);

    Ok(content_info)
}

/// Extracts the embedded native signature string (`OID_PDF_SIGN_NATIVE_SIG`) and verifies
/// that the `messageDigest` attribute inside the CMS `SignedData` matches `expected_byte_range_sha256`.
pub fn extract_and_check_cms_digest(
    cms_der: &[u8],
    expected_byte_range_sha256: &[u8; 32],
) -> Result<Option<String>> {
    // 1. Verify that the CMS structure contains the exact messageDigest attribute
    //    `SEQUENCE { OID(messageDigest), SET { OCTET STRING(32 bytes) } }`
    let expected_md_attr = der_sequence(&[
        der_oid(OID_MESSAGE_DIGEST),
        der_set(&[der_octet_string(expected_byte_range_sha256)]),
    ]);

    if !slice_contains(cms_der, &expected_md_attr) {
        bail!("CMS / PKCS#7 messageDigest does not match the PDF /ByteRange SHA-256 digest.");
    }

    // 2. Search for our custom native signature attribute OID_PDF_SIGN_NATIVE_SIG
    let oid_tlv = der_oid(OID_PDF_SIGN_NATIVE_SIG);
    if let Some(pos) = find_subslice(cms_der, &oid_tlv) {
        let after_oid = &cms_der[pos + oid_tlv.len()..];
        // Next is SET (0x31) -> UTF8String (0x0C)
        if let Some((_set_tag, set_body, _)) = parse_der_tlv(after_oid) {
            if let Some((str_tag, str_bytes, _)) = parse_der_tlv(set_body) {
                if str_tag == 0x0C {
                    if let Ok(s) = std::str::from_utf8(str_bytes) {
                        return Ok(Some(s.to_string()));
                    }
                }
            }
        }
    }

    Ok(None)
}

fn slice_contains(haystack: &[u8], needle: &[u8]) -> bool {
    find_subslice(haystack, needle).is_some()
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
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
    if input.len() < header_len + len {
        return None;
    }
    Some((
        tag,
        &input[header_len..header_len + len],
        &input[header_len + len..],
    ))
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
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 4 + body.len());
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
