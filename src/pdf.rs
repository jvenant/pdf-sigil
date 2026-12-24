use anyhow::{anyhow, bail, Context, Result};
use flate2::write::ZlibEncoder;
use flate2::Compression;
use image::RgbaImage;
use lopdf::{dictionary, Dictionary, Document, Object, ObjectId, Stream, StringFormat};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::Path;

use crate::cms::{build_pkcs7_detached_signature, verify_pkcs7_detached_signature};
use crate::crypto::{verify_digest_signature, LoadedKeyBundle};
use crate::stamp::StampStyle;

/// Reserved binary capacity (in bytes) for the DER-encoded CMS/PKCS#7 `/Contents` signature.
const CONTENTS_PLACEHOLDER_BYTES: usize = 8192;
/// Non-zero sentinel byte used to locate the `/Contents <AAAA...>` hex placeholder after serialization.
const CONTENTS_PLACEHOLDER_BYTE: u8 = 0xAA;
const CONTENTS_PLACEHOLDER_HEX_CHAR: u8 = b'A';
/// Fixed 10-digit `/ByteRange` placeholder patched in-place once exact byte offsets are known.
const BYTE_RANGE_PLACEHOLDER_VAL: i64 = 1_000_000_000;
const BYTE_RANGE_PLACEHOLDER: &[u8] = b"[0 1000000000 1000000000 1000000000]";
/// Window (bytes) around `/Contents` scanned first when locating the matching `/ByteRange`.
const BYTE_RANGE_SEARCH_WINDOW: usize = 4096;

/// ISO 32000 §12.5.3 Annotation flags: Print (bit 3 = 4) | Locked (bit 8 = 128).
const ANNOT_FLAG_PRINT_LOCKED: i64 = 4 | 128;
/// ISO 32000 §12.7.2 AcroForm `/SigFlags`: SignaturesExist (1) | AppendOnly (2).
const SIG_FLAGS_EXIST_APPEND_ONLY: i64 = 1 | 2;
/// Version stored in our `/PdfSlapStampMeta` catalog dictionary.
const PDF_SLAPSTAMP_META_VERSION: &str = "2.0";

/// Default A4 page dimensions in PDF points (72 pt/in) when a page lacks `/CropBox` and `/MediaBox`.
const A4_WIDTH_PT: f32 = 595.28;
const A4_HEIGHT_PT: f32 = 841.89;
const MIN_PAGE_DIM_PT: f32 = 100.0;
const MIN_STAMP_WIDTH_PT: f32 = 20.0;
const MIN_STAMP_HEIGHT_PT: f32 = 15.0;
const PREVIEW_RENDER_SCALE: f32 = 1.15;
const MAX_PAGE_TREE_DEPTH: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StampPreset {
    BottomRight,
    Custom,
}

#[derive(Debug, Clone, Copy)]
pub struct StampPlacement {
    pub style: StampStyle,
    pub png_index: usize,
    pub preset: StampPreset,
    pub width_pt: f32,
    pub height_pt: f32,
    pub margin_pt: f32,
    pub custom_x_pt: f32,
    pub custom_y_pt: f32,
}

impl Default for StampPlacement {
    fn default() -> Self {
        Self {
            style: StampStyle::Full,
            png_index: 0,
            preset: StampPreset::BottomRight,
            width_pt: 210.0,
            height_pt: 72.0,
            margin_pt: 24.0,
            custom_x_pt: 360.0,
            custom_y_pt: 24.0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PdfVerificationReport {
    pub is_encrypted: bool,
    pub is_signed: bool,
    pub signature_valid: bool,
    pub status_summary: String,
    pub signer: String,
    pub timestamp: String,
    pub key_name: String,
    pub key_format: String,
    pub algorithm: String,
    pub fingerprint: String,
    pub page_count: usize,
    pub content_digest_hex: String,
}

impl PdfVerificationReport {
    fn unsigned(page_count: usize, status_summary: String) -> Self {
        Self {
            is_encrypted: false,
            is_signed: false,
            signature_valid: false,
            status_summary,
            signer: "-".to_string(),
            timestamp: "-".to_string(),
            key_name: String::new(),
            key_format: "-".to_string(),
            algorithm: "-".to_string(),
            fingerprint: "-".to_string(),
            page_count,
            content_digest_hex: "-".to_string(),
        }
    }

    fn invalid_sig(page_count: usize, status_summary: String, signer: String, timestamp: String) -> Self {
        Self {
            is_signed: true,
            key_format: "PKCS#7".to_string(),
            signer,
            timestamp,
            ..Self::unsigned(page_count, status_summary)
        }
    }
}

fn load_and_stamp_document(
    input_pdf: &Path,
    stamp_images_by_png_and_style: &HashMap<usize, [RgbaImage; 4]>,
    base_page_stamps: &[StampPlacement],
    page_overrides: &HashMap<usize, Vec<StampPlacement>>,
) -> Result<(Document, Vec<ObjectId>, usize)> {
    let mut doc = Document::load(input_pdf)
        .with_context(|| format!("Failed to load input PDF: {}", input_pdf.display()))?;

    let pages = doc.get_pages();
    if pages.is_empty() {
        bail!("The input PDF has no pages.");
    }
    if doc.is_encrypted() || doc.trailer.has(b"Encrypt") {
        bail!("This PDF is encrypted or protected against editing. Stamping and signing cannot be applied to protected documents.");
    }
    if stamp_images_by_png_and_style.is_empty() {
        bail!("Stamp image table cannot be empty.");
    }

    // Use standard CrossReferenceTable for broad compatibility with PDF signature verifiers
    doc.reference_table.cross_reference_type = lopdf::xref::XrefType::CrossReferenceTable;

    // 1. Lazily create shared PDF Image XObjects for any (png_index, style_index) used in the document
    let mut xobjects_map: HashMap<(usize, usize), ObjectId> = HashMap::new();

    // 2. Stamp every page in the PDF (using per-page stamp list if overridden, or Page 1's stamp list)
    let page_ids: Vec<ObjectId> = pages.values().copied().collect();
    let mut stamped_pages = 0usize;
    for (page_idx, page_id) in page_ids.iter().enumerate() {
        let stamps_for_page = page_overrides
            .get(&page_idx)
            .map(Vec::as_slice)
            .unwrap_or(base_page_stamps);
        if stamps_for_page.is_empty() {
            continue;
        }
        for sp in stamps_for_page {
            let p_idx = if stamp_images_by_png_and_style.contains_key(&sp.png_index) {
                sp.png_index
            } else {
                0
            };
            let s_idx = (sp.style.index() as usize).min(3);
            if let std::collections::hash_map::Entry::Vacant(e) = xobjects_map.entry((p_idx, s_idx))
            {
                if let Some(imgs) = stamp_images_by_png_and_style.get(&p_idx) {
                    let xobj_id = add_rgba_image_xobject(&mut doc, &imgs[s_idx])?;
                    e.insert(xobj_id);
                }
            }
        }
        stamp_single_page(&mut doc, *page_id, &xobjects_map, stamps_for_page)?;
        stamped_pages += 1;
    }

    Ok((doc, page_ids, stamped_pages))
}

pub fn stamp_pdf_file(
    input_pdf: &Path,
    output_pdf: &Path,
    stamp_images_by_png_and_style: &HashMap<usize, [RgbaImage; 4]>,
    base_page_stamps: &[StampPlacement],
    page_overrides: &HashMap<usize, Vec<StampPlacement>>,
) -> Result<PdfVerificationReport> {
    let (mut doc, page_ids, stamped_pages) = load_and_stamp_document(
        input_pdf,
        stamp_images_by_png_and_style,
        base_page_stamps,
        page_overrides,
    )?;

    if stamped_pages == 0 {
        bail!("No stamps placed on any page. Drag a stamp onto the page or select a signing key.");
    }

    let mut pdf_bytes = Vec::new();
    doc.save_to(&mut pdf_bytes)
        .context("Failed to serialize stamped PDF buffer")?;

    atomic_write_file(output_pdf, &pdf_bytes)
        .with_context(|| format!("Failed to write stamped PDF to {}", output_pdf.display()))?;

    let status_summary = if stamped_pages == page_ids.len() {
        format!("Stamped {} page(s) (no digital signature)", stamped_pages)
    } else {
        format!(
            "Stamped {} of {} page(s) (no digital signature)",
            stamped_pages,
            page_ids.len()
        )
    };

    Ok(PdfVerificationReport::unsigned(page_ids.len(), status_summary))
}

#[allow(clippy::too_many_arguments)]
pub fn sign_pdf_file(
    input_pdf: &Path,
    output_pdf: &Path,
    stamp_images_by_png_and_style: &HashMap<usize, [RgbaImage; 4]>,
    base_page_stamps: &[StampPlacement],
    page_overrides: &HashMap<usize, Vec<StampPlacement>>,
    key_bundle: &LoadedKeyBundle,
    key_name: &str,
    signer_name: &str,
    timestamp: &str,
) -> Result<PdfVerificationReport> {
    let (mut doc, page_ids, _stamped_pages) = load_and_stamp_document(
        input_pdf,
        stamp_images_by_png_and_style,
        base_page_stamps,
        page_overrides,
    )?;

    let root_id = doc
        .trailer
        .get(b"Root")
        .and_then(Object::as_reference)
        .context("PDF trailer is missing /Root reference")?;

    let meta_id = attach_pdf_slapstamp_meta(
        &mut doc,
        key_bundle,
        key_name,
        signer_name,
        timestamp,
        page_ids.len(),
    );
    attach_signature_field(&mut doc, root_id, page_ids[0], meta_id, signer_name)?;

    let mut pdf_bytes = Vec::new();
    doc.save_to(&mut pdf_bytes)
        .context("Failed to serialize PDF buffer")?;

    let digest_hex = patch_byte_range_and_sign(&mut pdf_bytes, key_bundle, signer_name)?;

    atomic_write_file(output_pdf, &pdf_bytes)
        .with_context(|| format!("Failed to write signed PDF to {}", output_pdf.display()))?;

    Ok(PdfVerificationReport {
        is_encrypted: false,
        is_signed: true,
        signature_valid: true,
        status_summary: format!(
            "Signed {} page(s) with standard PKCS#7 + {} ({})",
            page_ids.len(),
            key_bundle.metadata.algorithm,
            key_bundle.metadata.format
        ),
        signer: signer_name.to_string(),
        timestamp: timestamp.to_string(),
        key_name: key_name.trim().to_string(),
        key_format: key_bundle.metadata.format.clone(),
        algorithm: key_bundle.metadata.algorithm.clone(),
        fingerprint: key_bundle.metadata.fingerprint.clone(),
        page_count: page_ids.len(),
        content_digest_hex: digest_hex,
    })
}

fn attach_pdf_slapstamp_meta(
    doc: &mut Document,
    key_bundle: &LoadedKeyBundle,
    key_name: &str,
    signer_name: &str,
    timestamp: &str,
    page_count: usize,
) -> ObjectId {
    let mut meta_dict = dictionary! {
        "Type" => "PdfSlapStampMeta",
        "Version" => pdf_hex_string(PDF_SLAPSTAMP_META_VERSION),
        "Signer" => pdf_hex_string(signer_name),
        "Timestamp" => pdf_hex_string(timestamp),
        "KeyFormat" => pdf_hex_string(&key_bundle.metadata.format),
        "Algorithm" => pdf_hex_string(&key_bundle.metadata.algorithm),
        "Fingerprint" => pdf_hex_string(&key_bundle.metadata.fingerprint),
        "PublicKey" => pdf_hex_string(&key_bundle.metadata.public_key_encoded),
        "PageCount" => page_count as i64,
    };
    if !key_name.trim().is_empty() {
        meta_dict.set("KeyName", pdf_hex_string(key_name.trim()));
    }
    doc.add_object(Object::Dictionary(meta_dict))
}

/// Inserts an ISO 32000 `/Type /Sig` dictionary + invisible `/FT /Sig` widget annotation,
/// wiring it into the first page's `/Annots`, preserving existing `/AcroForm` fields, and
/// attaching `/PdfSlapStampMeta` to `/Root`.
fn attach_signature_field(
    doc: &mut Document,
    root_id: ObjectId,
    first_page_id: ObjectId,
    meta_id: ObjectId,
    signer_name: &str,
) -> Result<()> {
    let pdf_date = chrono::Utc::now().format("D:%Y%m%d%H%M%SZ").to_string();
    let sig_dict_id = doc.add_object(dictionary! {
        "Type" => "Sig",
        "Filter" => "Adobe.PPKLite",
        "SubFilter" => "adbe.pkcs7.detached",
        "Name" => pdf_text_string(signer_name),
        "M" => Object::string_literal(pdf_date.as_str()),
        "ByteRange" => vec![
            0.into(),
            BYTE_RANGE_PLACEHOLDER_VAL.into(),
            BYTE_RANGE_PLACEHOLDER_VAL.into(),
            BYTE_RANGE_PLACEHOLDER_VAL.into(),
        ],
        "Contents" => Object::String(
            vec![CONTENTS_PLACEHOLDER_BYTE; CONTENTS_PLACEHOLDER_BYTES],
            StringFormat::Hexadecimal,
        ),
    });

    let sig_field_name = next_unique_sig_field_name(doc, root_id);
    let sig_field_id = doc.add_object(dictionary! {
        "Type" => "Annot",
        "Subtype" => "Widget",
        "FT" => "Sig",
        "Rect" => vec![0.into(), 0.into(), 0.into(), 0.into()],
        "V" => sig_dict_id,
        "T" => Object::string_literal(sig_field_name.as_str()),
        "F" => ANNOT_FLAG_PRINT_LOCKED,
        "P" => first_page_id,
    });

    // Attach widget to first page's /Annots (preserving existing annotations)
    let mut annots = doc
        .get_object(first_page_id)
        .and_then(Object::as_dict)
        .ok()
        .and_then(|d| d.get(b"Annots").ok())
        .and_then(|o| resolve_array(doc, o))
        .cloned()
        .unwrap_or_default();
    annots.push(Object::Reference(sig_field_id));
    doc.get_object_mut(first_page_id)?
        .as_dict_mut()?
        .set("Annots", Object::Array(annots));

    // Preserve existing /AcroForm fields when adding our signature field & /PdfSlapStampMeta
    let mut acroform = doc
        .get_object(root_id)
        .and_then(Object::as_dict)
        .ok()
        .and_then(|rd| rd.get(b"AcroForm").ok())
        .and_then(|o| resolve_dict(doc, o))
        .cloned()
        .unwrap_or_default();
    let mut fields = acroform
        .get(b"Fields")
        .ok()
        .and_then(|o| resolve_array(doc, o))
        .cloned()
        .unwrap_or_default();
    fields.push(Object::Reference(sig_field_id));
    acroform.set("Fields", Object::Array(fields));
    acroform.set("SigFlags", Object::Integer(SIG_FLAGS_EXIST_APPEND_ONLY));
    let acroform_id = doc.add_object(Object::Dictionary(acroform));

    let root_dict = doc
        .get_object_mut(root_id)
        .and_then(Object::as_dict_mut)
        .context("PDF /Root is not a dictionary")?;
    root_dict.set("AcroForm", Object::Reference(acroform_id));
    root_dict.set("PdfSlapStampMeta", Object::Reference(meta_id));

    Ok(())
}

/// Patches the serialized PDF's `/ByteRange` and `/Contents` placeholders in-place with a
/// detached PKCS#7 + native-key signature covering `[0..lt_pos]` and `[gt_pos + 1..eof]`.
/// Returns the hex-encoded SHA-256 digest of the signed byte ranges.
fn patch_byte_range_and_sign(
    pdf_bytes: &mut [u8],
    key_bundle: &LoadedKeyBundle,
    signer_name: &str,
) -> Result<String> {
    let hex_placeholder_len = CONTENTS_PLACEHOLDER_BYTES * 2;
    let mut needle = Vec::with_capacity(hex_placeholder_len + 2);
    needle.push(b'<');
    needle.resize(hex_placeholder_len + 1, CONTENTS_PLACEHOLDER_HEX_CHAR);
    needle.push(b'>');

    let lt_pos = find_subslice(pdf_bytes, &needle)
        .context("Failed to locate /Contents hex placeholder in serialized PDF")?;
    let gt_pos = lt_pos + 1 + hex_placeholder_len;

    let offset1 = lt_pos;
    let offset2 = gt_pos + 1;
    let len2 = pdf_bytes
        .len()
        .checked_sub(offset2)
        .context("Invalid /ByteRange offset calculation")?;

    // Locate /ByteRange placeholder in the same signature dictionary window around lt_pos
    let window_start = lt_pos.saturating_sub(BYTE_RANGE_SEARCH_WINDOW);
    let window_end = (gt_pos + BYTE_RANGE_SEARCH_WINDOW).min(pdf_bytes.len());
    let br_pos = find_subslice(&pdf_bytes[window_start..window_end], BYTE_RANGE_PLACEHOLDER)
        .map(|rel| window_start + rel)
        .or_else(|| find_subslice(pdf_bytes, BYTE_RANGE_PLACEHOLDER))
        .context("Failed to locate /ByteRange placeholder in serialized PDF")?;
    let br_formatted = format!("[0 {:<10} {:<10} {:<10}]", offset1, offset2, len2);
    if br_formatted.len() != BYTE_RANGE_PLACEHOLDER.len() {
        bail!("PDF exceeds maximum supported size for 10-digit /ByteRange");
    }
    pdf_bytes[br_pos..br_pos + BYTE_RANGE_PLACEHOLDER.len()]
        .copy_from_slice(br_formatted.as_bytes());

    let byte_range_sha256 = sha256_byte_ranges(pdf_bytes, (0, offset1, offset2, len2));

    let native_sig = key_bundle.sign_digest(&byte_range_sha256)?;
    let cms_key = key_bundle.cms_signing_key()?;
    let cms_der =
        build_pkcs7_detached_signature(&cms_key, signer_name, &byte_range_sha256, &native_sig)?;

    let cms_hex = hex::encode_upper(&cms_der);
    if cms_hex.len() > hex_placeholder_len {
        bail!(
            "Encoded PKCS#7 signature ({} hex chars) exceeds placeholder capacity ({})",
            cms_hex.len(),
            hex_placeholder_len
        );
    }

    // Fill `/Contents <...>` with the CMS hex followed by zero padding
    pdf_bytes[lt_pos + 1..gt_pos].fill(b'0');
    pdf_bytes[lt_pos + 1..lt_pos + 1 + cms_hex.len()].copy_from_slice(cms_hex.as_bytes());

    Ok(hex::encode(byte_range_sha256))
}

fn sha256_byte_ranges(bytes: &[u8], (r0, len1, r2, len2): (usize, usize, usize, usize)) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(&bytes[r0..r0 + len1]);
    hasher.update(&bytes[r2..r2 + len2]);
    hasher.finalize().into()
}

enum ByteRangeCheck {
    Valid(usize, usize, usize, usize),
    Invalid(String),
}

/// Parses `/ByteRange [r0, len1, r2, len2]` and verifies full-file coverage (no negative/overflowing
/// offsets, starts at 0, ends at EOF, and gap is delimited by `<` and `>`).
fn validate_byte_range(sig_dict: &Dictionary, raw_bytes: &[u8]) -> Result<ByteRangeCheck> {
    let br_arr = sig_dict
        .get(b"ByteRange")
        .and_then(Object::as_array)
        .context("Signature dictionary is missing a valid /ByteRange array")?;
    if br_arr.len() != 4 {
        bail!("Signature /ByteRange must contain 4 integers");
    }

    let parse_nonneg = |idx: usize| -> Option<usize> {
        let v = br_arr[idx].as_i64().ok()?;
        usize::try_from(v).ok()
    };

    let (Some(r0), Some(len1), Some(r2), Some(len2)) = (
        parse_nonneg(0),
        parse_nonneg(1),
        parse_nonneg(2),
        parse_nonneg(3),
    ) else {
        return Ok(ByteRangeCheck::Invalid(
            "INVALID: /ByteRange contains negative or non-integer values.".to_string(),
        ));
    };

    let bounds_ok = match (r0.checked_add(len1), r2.checked_add(len2)) {
        (Some(e1), Some(e2)) => {
            r0 == 0
                && e1 < r2
                && e2 == raw_bytes.len()
                && raw_bytes.get(e1) == Some(&b'<')
                && raw_bytes.get(r2 - 1) == Some(&b'>')
        }
        _ => false,
    };

    if !bounds_ok {
        return Ok(ByteRangeCheck::Invalid(
            "INVALID: /ByteRange does not cover the entire PDF file (possible incremental update or tampering)."
                .to_string(),
        ));
    }

    Ok(ByteRangeCheck::Valid(r0, len1, r2, len2))
}

/// Builds the initial `PdfVerificationReport` from `/PdfSlapStampMeta` (falling back to `/Sig` fields)
/// and returns `(report, embedded_public_key)`.
fn build_verification_report(
    doc: &Document,
    sig_dict: &Dictionary,
    total_pages: usize,
    computed_digest_hex: String,
) -> (PdfVerificationReport, String) {
    let meta_dict_opt = doc
        .trailer
        .get(b"Root")
        .and_then(Object::as_reference)
        .ok()
        .and_then(|root_id| doc.get_object(root_id).ok())
        .and_then(|o| o.as_dict().ok())
        .and_then(|rd| rd.get(b"PdfSlapStampMeta").ok())
        .and_then(|o| resolve_dict(doc, o));

    let meta_or = |key: &[u8], fallback: String| {
        meta_dict_opt
            .map(|d| get_dict_string(d, key))
            .filter(|s| !s.is_empty())
            .unwrap_or(fallback)
    };

    let report = PdfVerificationReport {
        is_encrypted: false,
        is_signed: true,
        signature_valid: false,
        status_summary: String::new(),
        signer: meta_or(b"Signer", get_dict_string(sig_dict, b"Name")),
        timestamp: meta_or(b"Timestamp", get_dict_string(sig_dict, b"M")),
        key_name: meta_dict_opt
            .map(|d| get_dict_string(d, b"KeyName"))
            .unwrap_or_default(),
        key_format: meta_or(b"KeyFormat", "PKCS#7 / CMS".to_string()),
        algorithm: meta_or(b"Algorithm", "X.509 SHA-256".to_string()),
        fingerprint: meta_or(b"Fingerprint", "-".to_string()),
        page_count: total_pages,
        content_digest_hex: computed_digest_hex,
    };
    let public_key = meta_dict_opt
        .map(|d| get_dict_string(d, b"PublicKey"))
        .unwrap_or_default();

    (report, public_key)
}

pub fn verify_pdf_file(pdf_path: &Path) -> Result<PdfVerificationReport> {
    let raw_bytes = fs::read(pdf_path)
        .with_context(|| format!("Failed to read PDF file: {}", pdf_path.display()))?;
    let doc = Document::load_mem(&raw_bytes)
        .with_context(|| format!("Failed to parse PDF file: {}", pdf_path.display()))?;
    let total_pages = doc.get_pages().len();

    if doc.is_encrypted() || doc.trailer.has(b"Encrypt") {
        return Ok(PdfVerificationReport {
            is_encrypted: true,
            ..PdfVerificationReport::unsigned(
                total_pages,
                "Protected PDF: Document is encrypted and prevents editing.".to_string(),
            )
        });
    }

    // Deterministically locate the active /Type /Sig dictionary (AcroForm fields first, else sorted ObjectId)
    let Some(sig_dict) = find_primary_sig_dict(&doc) else {
        return Ok(PdfVerificationReport::unsigned(
            total_pages,
            "No digital signature (/Type /Sig) found in this PDF.".to_string(),
        ));
    };

    let byte_range = match validate_byte_range(sig_dict, &raw_bytes)? {
        ByteRangeCheck::Valid(r0, len1, r2, len2) => (r0, len1, r2, len2),
        ByteRangeCheck::Invalid(reason) => {
            return Ok(PdfVerificationReport::invalid_sig(
                total_pages,
                reason,
                get_dict_string(sig_dict, b"Name"),
                get_dict_string(sig_dict, b"M"),
            ));
        }
    };

    let byte_range_sha256 = sha256_byte_ranges(&raw_bytes, byte_range);
    let cms_bytes = sig_dict
        .get(b"Contents")
        .and_then(Object::as_str)
        .context("Signature dictionary is missing /Contents")?;

    let (mut report, public_key) =
        build_verification_report(&doc, sig_dict, total_pages, hex::encode(byte_range_sha256));

    // 1. Cryptographically verify the CMS / PKCS#7 signature & messageDigest over /ByteRange
    let native_sig_opt = match verify_pkcs7_detached_signature(cms_bytes, &byte_range_sha256) {
        Ok(opt) => opt,
        Err(err) => {
            report.status_summary = format!("INVALID: {:#}", err);
            return Ok(report);
        }
    };

    // 2. If /PdfSlapStampMeta declares a PublicKey, require and verify the native cryptographic signature
    if !public_key.is_empty() {
        let Some(native_sig) = native_sig_opt else {
            report.status_summary =
                "INVALID: /PdfSlapStampMeta specifies a public key, but the native signature attribute is missing from CMS."
                    .to_string();
            return Ok(report);
        };
        if let Err(err) = verify_digest_signature(
            &report.key_format,
            &public_key,
            &byte_range_sha256,
            &native_sig,
        ) {
            report.status_summary = format!("INVALID: {:#}", err);
            return Ok(report);
        }
    }

    report.signature_valid = true;
    report.status_summary =
        "VALID: Standard PKCS#7 (/ByteRange) & cryptographic key signature verified.".to_string();
    Ok(report)
}

fn resolve_dict<'a>(doc: &'a Document, obj: &'a Object) -> Option<&'a Dictionary> {
    match obj {
        Object::Dictionary(d) => Some(d),
        Object::Reference(id) => doc.get_object(*id).and_then(Object::as_dict).ok(),
        _ => None,
    }
}

fn resolve_array<'a>(doc: &'a Document, obj: &'a Object) -> Option<&'a Vec<Object>> {
    match obj {
        Object::Array(arr) => Some(arr),
        Object::Reference(id) => doc.get_object(*id).and_then(Object::as_array).ok(),
        _ => None,
    }
}

fn acroform_field_dicts(doc: &Document, root_id: ObjectId) -> Vec<&Dictionary> {
    let Ok(root_dict) = doc.get_object(root_id).and_then(Object::as_dict) else {
        return Vec::new();
    };
    let Some(af) = root_dict.get(b"AcroForm").ok().and_then(|o| resolve_dict(doc, o)) else {
        return Vec::new();
    };
    let Some(fields) = af.get(b"Fields").ok().and_then(|o| resolve_array(doc, o)) else {
        return Vec::new();
    };
    fields.iter().filter_map(|f| resolve_dict(doc, f)).collect()
}

fn is_sig_dict(dict: &Dictionary) -> bool {
    dict.get(b"Type").and_then(Object::as_name).ok() == Some(b"Sig")
        || (dict.has(b"ByteRange") && dict.has(b"Contents"))
}

fn find_primary_sig_dict(doc: &Document) -> Option<&Dictionary> {
    // Prefer signature dictionaries referenced via /Root -> /AcroForm -> /Fields (last signature wins)
    if let Ok(root_id) = doc.trailer.get(b"Root").and_then(Object::as_reference) {
        for fd in acroform_field_dicts(doc, root_id).into_iter().rev() {
            if let Some(vd) = fd.get(b"V").ok().and_then(|o| resolve_dict(doc, o)) {
                if is_sig_dict(vd) {
                    return Some(vd);
                }
            }
        }
    }

    // Fallback: deterministic highest ObjectId matching /Type /Sig
    let mut sig_ids: Vec<ObjectId> = doc
        .objects
        .iter()
        .filter_map(|(&id, obj)| obj.as_dict().ok().filter(|d| is_sig_dict(d)).map(|_| id))
        .collect();
    sig_ids.sort();
    sig_ids
        .last()
        .and_then(|id| doc.get_object(*id).ok())
        .and_then(|o| o.as_dict().ok())
}

fn next_unique_sig_field_name(doc: &Document, root_id: ObjectId) -> String {
    let existing: HashSet<String> = acroform_field_dicts(doc, root_id)
        .into_iter()
        .map(|d| get_dict_string(d, b"T"))
        .filter(|name| !name.is_empty())
        .collect();

    (1usize..)
        .map(|idx| format!("Signature{}", idx))
        .find(|candidate| !existing.contains(candidate))
        .unwrap()
}

fn atomic_write_file(dest: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = dest.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let file_name = dest
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("output.pdf");
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = parent.join(format!(".{}.pdf-slapstamp-tmp-{}-{}", file_name, std::process::id(), nonce));

    let write_res = (|| -> std::io::Result<()> {
        let mut f = fs::File::create(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, dest) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn pdf_hex_string(s: &str) -> Object {
    Object::String(s.as_bytes().to_vec(), StringFormat::Hexadecimal)
}

/// Encodes a standard PDF Text String (ASCII literal when pure ASCII, UTF-16BE with BOM otherwise).
fn pdf_text_string(s: &str) -> Object {
    if s.is_ascii() {
        Object::string_literal(s)
    } else {
        let mut bytes = Vec::with_capacity(2 + s.len() * 2);
        bytes.push(0xFE);
        bytes.push(0xFF);
        for unit in s.encode_utf16() {
            bytes.extend_from_slice(&unit.to_be_bytes());
        }
        Object::String(bytes, StringFormat::Hexadecimal)
    }
}

fn get_dict_string(dict: &Dictionary, key: &[u8]) -> String {
    dict.get(key)
        .ok()
        .and_then(|obj| match obj {
            Object::String(bytes, _) => {
                if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
                    let utf16: Vec<u16> = bytes[2..]
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|&c| u16::from_be_bytes(c))
                        .collect();
                    String::from_utf16(&utf16).ok()
                } else {
                    std::str::from_utf8(bytes).ok().map(|s| s.to_string())
                }
            }
            Object::Name(bytes) => std::str::from_utf8(bytes).ok().map(|s| s.to_string()),
            _ => None,
        })
        .unwrap_or_default()
}

fn add_rgba_image_xobject(doc: &mut Document, img: &RgbaImage) -> Result<ObjectId> {
    let (width, height) = (img.width() as i64, img.height() as i64);
    let pixel_count = (img.width() * img.height()) as usize;
    let mut rgb_raw = Vec::with_capacity(pixel_count * 3);
    let mut alpha_raw = Vec::with_capacity(pixel_count);

    for pixel in img.pixels() {
        rgb_raw.extend_from_slice(&pixel.0[..3]);
        alpha_raw.push(pixel.0[3]);
    }

    // Soft-mask (/SMask) XObject for alpha channel
    let smask_dict = dictionary! {
        "Type" => "XObject",
        "Subtype" => "Image",
        "Width" => width,
        "Height" => height,
        "ColorSpace" => "DeviceGray",
        "BitsPerComponent" => 8,
        "Filter" => "FlateDecode",
    };
    let smask_id = doc.add_object(Object::Stream(Stream::new(smask_dict, zlib_compress(&alpha_raw)?)));

    // Main RGB Image XObject referencing the soft-mask
    let img_dict = dictionary! {
        "Type" => "XObject",
        "Subtype" => "Image",
        "Width" => width,
        "Height" => height,
        "ColorSpace" => "DeviceRGB",
        "BitsPerComponent" => 8,
        "Filter" => "FlateDecode",
        "SMask" => smask_id,
    };
    Ok(doc.add_object(Object::Stream(Stream::new(img_dict, zlib_compress(&rgb_raw)?))))
}

pub fn get_first_page_dimensions(pdf_path: &Path) -> Option<(f32, f32)> {
    let doc = Document::load(pdf_path).ok()?;
    let first_page_id = *doc.get_pages().values().next()?;
    let (_x0, _y0, box_w, box_h) = get_page_display_box(&doc, first_page_id);
    let rotate = get_page_rotation(&doc, first_page_id);
    if rotate == 90 || rotate == 270 {
        Some((box_h, box_w))
    } else {
        Some((box_w, box_h))
    }
}

/// Renders the specified 0-based page of `pdf_path` to an `RgbaImage` using `hayro`,
/// returning `(rendered_rgba, page_width_pt, page_height_pt, total_pages)`.
pub fn render_pdf_page_preview(
    pdf_path: &Path,
    page_index: usize,
) -> Option<(RgbaImage, f32, f32, usize)> {
    let bytes = fs::read(pdf_path).ok()?;
    let pdf = hayro::hayro_syntax::Pdf::new(bytes).ok()?;
    let pages = pdf.pages();
    let total_pages = pages.len();
    if total_pages == 0 {
        return None;
    }
    let clamped_idx = page_index.min(total_pages - 1);
    let page = pages.get(clamped_idx)?;
    let (page_w, page_h) = page.render_dimensions();

    let cache = hayro::RenderCache::new();
    let interpreter_settings = hayro::hayro_interpret::InterpreterSettings::default();
    let render_settings = hayro::RenderSettings::default();
    let pixmap_settings = hayro::PixmapSettings {
        x_scale: PREVIEW_RENDER_SCALE,
        y_scale: PREVIEW_RENDER_SCALE,
        bg_color: hayro::vello_cpu::color::palette::css::WHITE,
    };

    let pixmap = hayro::render(
        page,
        &cache,
        &interpreter_settings,
        &render_settings,
        &pixmap_settings,
    );
    let w = u32::from(pixmap.width());
    let h = u32::from(pixmap.height());
    let rgba_img = RgbaImage::from_raw(w, h, pixmap.data_as_u8_slice().to_vec())?;
    Some((
        rgba_img,
        page_w.max(MIN_PAGE_DIM_PT),
        page_h.max(MIN_PAGE_DIM_PT),
        total_pages,
    ))
}

pub fn compute_stamp_xy(page_w: f32, page_h: f32, placement: &StampPlacement) -> (f32, f32) {
    let w = placement.width_pt.max(MIN_STAMP_WIDTH_PT);
    let h = placement.height_pt.max(MIN_STAMP_HEIGHT_PT);
    let m = placement.margin_pt.max(0.0);

    match placement.preset {
        StampPreset::BottomRight => ((page_w - w - m).max(0.0), m),
        StampPreset::Custom => (
            placement.custom_x_pt.clamp(0.0, (page_w - w).max(0.0)),
            placement.custom_y_pt.clamp(0.0, (page_h - h).max(0.0)),
        ),
    }
}

/// Maps a visual stamp rectangle `(rel_x, rel_y, w, h)` in rotated page coordinates into the
/// 6-element PDF `cm` affine transformation matrix `[a, b, c, d, e, f]` in unrotated CropBox space.
fn stamp_ctm_for_rotation(
    rotate: i64,
    (x0, y0, box_w, box_h): (f32, f32, f32, f32),
    rel_x: f32,
    rel_y: f32,
    w: f32,
    h: f32,
) -> [f32; 6] {
    match rotate {
        90 => [0.0, w, -h, 0.0, x0 + box_w - rel_y, y0 + rel_x],
        180 => [-w, 0.0, 0.0, -h, x0 + box_w - rel_x, y0 + box_h - rel_y],
        270 => [0.0, -w, h, 0.0, x0 + rel_y, y0 + box_h - rel_x],
        _ => [w, 0.0, 0.0, h, x0 + rel_x, y0 + rel_y],
    }
}

/// Wraps existing page `/Contents` in `[q, ...existing..., draw_ops]` (where `draw_ops` starts
/// with `Q`) so leftover page CTM/clipping state cannot displace or clip stamps.
fn wrap_page_contents(doc: &mut Document, page_id: ObjectId, draw_ops: String) -> Result<()> {
    let push_state_id = doc.add_object(Object::Stream(Stream::new(Dictionary::new(), b"q\n".to_vec())));
    let draw_stream_id = doc.add_object(Object::Stream(Stream::new(Dictionary::new(), draw_ops.into_bytes())));

    let existing_contents = doc
        .get_object(page_id)
        .and_then(Object::as_dict)
        .ok()
        .and_then(|d| d.get(b"Contents").ok().cloned());

    let new_contents = match existing_contents {
        Some(Object::Reference(id)) => vec![push_state_id.into(), id.into(), draw_stream_id.into()],
        Some(Object::Array(mut arr)) => {
            arr.insert(0, push_state_id.into());
            arr.push(draw_stream_id.into());
            arr
        }
        Some(Object::Stream(s)) => {
            let old_id = doc.add_object(Object::Stream(s));
            vec![push_state_id.into(), old_id.into(), draw_stream_id.into()]
        }
        _ => vec![push_state_id.into(), draw_stream_id.into()],
    };

    doc.get_object_mut(page_id)
        .and_then(Object::as_dict_mut)
        .map_err(|_| anyhow!("Page object {:?} is not a dictionary", page_id))?
        .set("Contents", Object::Array(new_contents));
    Ok(())
}

fn stamp_single_page(
    doc: &mut Document,
    page_id: ObjectId,
    xobjects_map: &HashMap<(usize, usize), ObjectId>,
    placements: &[StampPlacement],
) -> Result<()> {
    let display_box = get_page_display_box(doc, page_id);
    let rotate = get_page_rotation(doc, page_id);
    let (vis_w, vis_h) = if rotate == 90 || rotate == 270 {
        (display_box.3, display_box.2)
    } else {
        (display_box.2, display_box.3)
    };

    // Leading `Q` pops the prepended `q` stream that isolates original page graphics state
    let mut draw_ops = String::from("\nQ\n");
    let mut drew_any = false;
    for placement in placements {
        let s_idx = (placement.style.index() as usize).min(3);
        let Some((p_idx, &stamp_xobject_id)) = xobjects_map
            .get(&(placement.png_index, s_idx))
            .map(|id| (placement.png_index, id))
            .or_else(|| xobjects_map.get(&(0, s_idx)).map(|id| (0, id)))
        else {
            continue;
        };
        let xobj_name = format!("SigStampImg_{}_{}", p_idx, s_idx);
        ensure_page_xobject_resource(doc, page_id, xobj_name.as_bytes(), stamp_xobject_id)?;

        let w = placement.width_pt.max(MIN_STAMP_WIDTH_PT);
        let h = placement.height_pt.max(MIN_STAMP_HEIGHT_PT);
        let (rel_x, rel_y) = compute_stamp_xy(vis_w, vis_h, placement);
        let [a, b, c, d, e, f] = stamp_ctm_for_rotation(rotate, display_box, rel_x, rel_y, w, h);

        draw_ops.push_str(&format!(
            "q\n{:.2} {:.2} {:.2} {:.2} {:.2} {:.2} cm\n/{} Do\nQ\n",
            a, b, c, d, e, f, xobj_name
        ));
        drew_any = true;
    }

    if drew_any {
        wrap_page_contents(doc, page_id, draw_ops)?;
    }
    Ok(())
}

fn ensure_page_xobject_resource(
    doc: &mut Document,
    page_id: ObjectId,
    xobj_name: &[u8],
    xobj_id: ObjectId,
) -> Result<()> {
    let inherited_resources = find_inherited_dict_value(doc, page_id, b"Resources");

    let page_has_own_resources = doc
        .get_object(page_id)
        .and_then(Object::as_dict)
        .map(|d| d.has(b"Resources"))
        .unwrap_or(false);

    if !page_has_own_resources {
        let res_obj = inherited_resources.unwrap_or_else(|| Object::Dictionary(Dictionary::new()));
        let page_dict = doc.get_object_mut(page_id)?.as_dict_mut()?;
        page_dict.set("Resources", res_obj);
    }

    let res_ref_opt = doc
        .get_object(page_id)?
        .as_dict()?
        .get(b"Resources")
        .ok()
        .and_then(|o| o.as_reference().ok());

    let xobj_ref_opt = {
        let res_dict_opt = match res_ref_opt {
            Some(res_id) => doc.get_object(res_id).and_then(Object::as_dict).ok(),
            None => doc.get_object(page_id)?.as_dict()?.get(b"Resources").ok().and_then(|o| o.as_dict().ok()),
        };
        res_dict_opt
            .and_then(|rd| rd.get(b"XObject").ok())
            .and_then(|xo| xo.as_reference().ok())
    };

    if let Some(xobj_dict_id) = xobj_ref_opt {
        let xobj_dict = doc.get_object_mut(xobj_dict_id)?.as_dict_mut()?;
        xobj_dict.set(xobj_name.to_vec(), Object::Reference(xobj_id));
        return Ok(());
    }

    let res_dict = match res_ref_opt {
        Some(res_id) => doc.get_object_mut(res_id)?.as_dict_mut()?,
        None => doc.get_object_mut(page_id)?.as_dict_mut()?.get_mut(b"Resources")?.as_dict_mut()?,
    };
    if !res_dict.has(b"XObject") {
        res_dict.set("XObject", Object::Dictionary(Dictionary::new()));
    }
    let xobj_dict = res_dict.get_mut(b"XObject")?.as_dict_mut()?;
    xobj_dict.set(xobj_name.to_vec(), Object::Reference(xobj_id));

    Ok(())
}

/// Returns the page's visible box `(x0, y0, width, height)`, preferring `/CropBox` over `/MediaBox`.
fn get_page_display_box(doc: &Document, page_id: ObjectId) -> (f32, f32, f32, f32) {
    let box_obj = find_inherited_dict_value(doc, page_id, b"CropBox")
        .or_else(|| find_inherited_dict_value(doc, page_id, b"MediaBox"));
    if let Some(ref obj) = box_obj {
        if let Some(arr) = resolve_array(doc, obj) {
            if arr.len() >= 4 {
                let x0 = obj_to_f32(&arr[0]).unwrap_or(0.0);
                let y0 = obj_to_f32(&arr[1]).unwrap_or(0.0);
                let x1 = obj_to_f32(&arr[2]).unwrap_or(A4_WIDTH_PT);
                let y1 = obj_to_f32(&arr[3]).unwrap_or(A4_HEIGHT_PT);
                let w = (x1 - x0).abs().max(MIN_PAGE_DIM_PT);
                let h = (y1 - y0).abs().max(MIN_PAGE_DIM_PT);
                return (x0.min(x1), y0.min(y1), w, h);
            }
        }
    }
    (0.0, 0.0, A4_WIDTH_PT, A4_HEIGHT_PT)
}

fn get_page_rotation(doc: &Document, page_id: ObjectId) -> i64 {
    let raw = find_inherited_dict_value(doc, page_id, b"Rotate")
        .and_then(|o| o.as_i64().ok())
        .unwrap_or(0);
    ((raw % 360) + 360) % 360
}

fn find_inherited_dict_value(doc: &Document, start_id: ObjectId, key: &[u8]) -> Option<Object> {
    let mut current_id = Some(start_id);
    for _ in 0..MAX_PAGE_TREE_DEPTH {
        let id = current_id?;
        let dict = doc.get_object(id).ok()?.as_dict().ok()?;
        if let Ok(val) = dict.get(key) {
            return Some(val.clone());
        }
        current_id = dict.get(b"Parent").ok().and_then(|p| p.as_reference().ok());
    }
    None
}

fn obj_to_f32(obj: &Object) -> Option<f32> {
    match obj {
        Object::Real(v) => Some(*v as f32),
        Object::Integer(v) => Some(*v as f32),
        _ => None,
    }
}

fn zlib_compress(data: &[u8]) -> Result<Vec<u8>> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data)?;
    Ok(encoder.finish()?)
}

/// Helper to create a valid multi-page sample PDF file (used for testing or demo).
pub fn create_sample_pdf(path: &Path, num_pages: usize) -> Result<()> {
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();

    let font_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica",
    });

    let resources_id = doc.add_object(dictionary! {
        "Font" => dictionary! {
            "F1" => font_id,
        },
    });

    let mut page_ids = Vec::new();
    let count = num_pages.max(1);
    for idx in 1..=count {
        let content_str = format!(
            "BT /F1 18 Tf 50 770 Td (Sample Document - Page {} of {}) Tj ET",
            idx, count
        );
        let content_id = doc.add_object(Stream::new(Dictionary::new(), content_str.into_bytes()));
        let page_id = doc.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
            "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
            "Resources" => resources_id,
            "Contents" => content_id,
        });
        page_ids.push(Object::Reference(page_id));
    }

    doc.objects.insert(
        pages_id,
        Object::Dictionary(dictionary! {
            "Type" => "Pages",
            "Kids" => page_ids,
            "Count" => count as i64,
        }),
    );

    let catalog_id = doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
    });

    doc.trailer.set("Root", catalog_id);
    doc.save(path)?;
    Ok(())
}
