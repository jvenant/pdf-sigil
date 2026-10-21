use anyhow::{anyhow, bail, Context, Result};
use flate2::write::ZlibEncoder;
use flate2::Compression;
use image::RgbaImage;
use lopdf::{dictionary, Dictionary, Document, Object, ObjectId, Stream, StringFormat};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::Path;

use crate::cms::{build_pkcs7_detached_signature, extract_and_check_cms_digest};
use crate::crypto::{verify_digest_signature, LoadedKeyBundle};
use crate::stamp::StampStyle;

const CONTENTS_PLACEHOLDER_BYTES: usize = 8192;
const BYTE_RANGE_PLACEHOLDER: &[u8] = b"[0 1000000000 1000000000 1000000000]";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StampPreset {
    BottomRight,
    BottomLeft,
    TopRight,
    TopLeft,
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
    pub is_signed: bool,
    pub signature_valid: bool,
    pub status_summary: String,
    pub signer: String,
    pub timestamp: String,
    pub key_format: String,
    pub algorithm: String,
    pub fingerprint: String,
    pub page_count: usize,
    pub content_digest_hex: String,
}

pub fn sign_pdf_file(
    input_pdf: &Path,
    output_pdf: &Path,
    stamp_images_by_png_and_style: &[[RgbaImage; 4]],
    base_page_stamps: &[StampPlacement],
    page_overrides: &HashMap<usize, Vec<StampPlacement>>,
    key_bundle: &LoadedKeyBundle,
    signer_name: &str,
    timestamp: &str,
) -> Result<PdfVerificationReport> {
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
        bail!("At least one handwritten signature PNG is required.");
    }

    // Use standard CrossReferenceTable for broad compatibility with PDF signature verifiers
    doc.reference_table.cross_reference_type = lopdf::xref::XrefType::CrossReferenceTable;

    // 1. Lazily create shared PDF Image XObjects for any (png_index, style_index) used in the document
    let mut xobjects_map: HashMap<(usize, usize), ObjectId> = HashMap::new();
    let max_png_idx = stamp_images_by_png_and_style.len() - 1;

    // 2. Stamp every page in the PDF (using per-page stamp list if overridden, or Page 1's stamp list)
    let page_ids: Vec<ObjectId> = pages.values().copied().collect();
    for (page_idx, page_id) in page_ids.iter().enumerate() {
        let stamps_for_page = page_overrides
            .get(&page_idx)
            .map(Vec::as_slice)
            .unwrap_or(base_page_stamps);
        if stamps_for_page.is_empty() {
            continue;
        }
        for sp in stamps_for_page {
            let p_idx = sp.png_index.min(max_png_idx);
            let s_idx = (sp.style.index() as usize).min(3);
            if !xobjects_map.contains_key(&(p_idx, s_idx)) {
                let xobj_id =
                    add_rgba_image_xobject(&mut doc, &stamp_images_by_png_and_style[p_idx][s_idx])?;
                xobjects_map.insert((p_idx, s_idx), xobj_id);
            }
        }
        stamp_single_page(&mut doc, *page_id, &xobjects_map, max_png_idx, stamps_for_page)?;
    }

    let first_page_id = page_ids[0];

    // 3. Attach /PdfSignMeta dictionary to the Catalog (/Root)
    let mut meta_dict = Dictionary::new();
    meta_dict.set("Type", Object::Name(b"PdfSignMeta".to_vec()));
    meta_dict.set("Version", pdf_hex_string("2.0"));
    meta_dict.set("Signer", pdf_hex_string(signer_name));
    meta_dict.set("Timestamp", pdf_hex_string(timestamp));
    meta_dict.set("KeyFormat", pdf_hex_string(&key_bundle.metadata.format));
    meta_dict.set("Algorithm", pdf_hex_string(&key_bundle.metadata.algorithm));
    meta_dict.set(
        "Fingerprint",
        pdf_hex_string(&key_bundle.metadata.fingerprint),
    );
    meta_dict.set(
        "PublicKey",
        pdf_hex_string(&key_bundle.metadata.public_key_encoded),
    );
    meta_dict.set("PageCount", Object::Integer(page_ids.len() as i64));

    let meta_id = doc.add_object(Object::Dictionary(meta_dict));

    // 4. Create standard ISO 32000 Signature Dictionary (/Type /Sig) & AcroForm Widget (/FT /Sig)
    let pdf_date = chrono::Utc::now().format("D:%Y%m%d%H%M%SZ").to_string();
    let mut sig_dict = Dictionary::new();
    sig_dict.set("Type", Object::Name(b"Sig".to_vec()));
    sig_dict.set("Filter", Object::Name(b"Adobe.PPKLite".to_vec()));
    sig_dict.set("SubFilter", Object::Name(b"adbe.pkcs7.detached".to_vec()));
    sig_dict.set("Name", Object::string_literal(signer_name));
    sig_dict.set("M", Object::string_literal(pdf_date.as_str()));
    sig_dict.set(
        "ByteRange",
        Object::Array(vec![
            Object::Integer(0),
            Object::Integer(1_000_000_000),
            Object::Integer(1_000_000_000),
            Object::Integer(1_000_000_000),
        ]),
    );
    sig_dict.set(
        "Contents",
        Object::String(
            vec![0xAA; CONTENTS_PLACEHOLDER_BYTES],
            StringFormat::Hexadecimal,
        ),
    );
    let sig_dict_id = doc.add_object(Object::Dictionary(sig_dict));

    let mut sig_field_dict = Dictionary::new();
    sig_field_dict.set("Type", Object::Name(b"Annot".to_vec()));
    sig_field_dict.set("Subtype", Object::Name(b"Widget".to_vec()));
    sig_field_dict.set("FT", Object::Name(b"Sig".to_vec()));
    sig_field_dict.set(
        "Rect",
        Object::Array(vec![
            Object::Integer(0),
            Object::Integer(0),
            Object::Integer(0),
            Object::Integer(0),
        ]),
    );
    sig_field_dict.set("V", Object::Reference(sig_dict_id));
    sig_field_dict.set("T", Object::string_literal("Signature1"));
    sig_field_dict.set("F", Object::Integer(132));
    sig_field_dict.set("P", Object::Reference(first_page_id));
    let sig_field_id = doc.add_object(Object::Dictionary(sig_field_dict));

    // Attach sig_field_id to first page's /Annots
    {
        let existing_annots = doc
            .get_object(first_page_id)
            .and_then(Object::as_dict)
            .ok()
            .and_then(|d| d.get(b"Annots").ok().cloned());
        let new_annots = match existing_annots {
            Some(Object::Array(mut arr)) => {
                arr.push(Object::Reference(sig_field_id));
                Object::Array(arr)
            }
            Some(Object::Reference(ref_id)) => {
                if let Ok(Object::Array(mut arr)) = doc.get_object(ref_id).cloned() {
                    arr.push(Object::Reference(sig_field_id));
                    Object::Array(arr)
                } else {
                    Object::Array(vec![Object::Reference(sig_field_id)])
                }
            }
            _ => Object::Array(vec![Object::Reference(sig_field_id)]),
        };
        let page_dict = doc.get_object_mut(first_page_id)?.as_dict_mut()?;
        page_dict.set("Annots", new_annots);
    }

    // Attach /AcroForm and /PdfSignMeta to Catalog (/Root)
    let root_id = doc
        .trailer
        .get(b"Root")
        .and_then(Object::as_reference)
        .context("PDF trailer is missing /Root reference")?;

    {
        let mut acroform = Dictionary::new();
        acroform.set(
            "Fields",
            Object::Array(vec![Object::Reference(sig_field_id)]),
        );
        acroform.set("SigFlags", Object::Integer(3));
        let acroform_id = doc.add_object(Object::Dictionary(acroform));

        let root_dict = doc
            .get_object_mut(root_id)
            .and_then(Object::as_dict_mut)
            .context("PDF /Root is not a dictionary")?;
        root_dict.set("AcroForm", Object::Reference(acroform_id));
        root_dict.set("PdfSignMeta", Object::Reference(meta_id));
    }

    // 5. Serialize the PDF into memory and patch /ByteRange and /Contents in-place
    let mut pdf_bytes = Vec::new();
    doc.save_to(&mut pdf_bytes)
        .context("Failed to serialize PDF buffer")?;

    let hex_placeholder_len = CONTENTS_PLACEHOLDER_BYTES * 2;
    let mut needle = Vec::with_capacity(hex_placeholder_len + 2);
    needle.push(b'<');
    needle.resize(hex_placeholder_len + 1, b'A');
    needle.push(b'>');

    let lt_pos = find_subslice(&pdf_bytes, &needle)
        .context("Failed to locate /Contents hex placeholder in serialized PDF")?;
    let gt_pos = lt_pos + 1 + hex_placeholder_len;

    let offset1 = lt_pos;
    let offset2 = gt_pos + 1;
    let len2 = pdf_bytes
        .len()
        .checked_sub(offset2)
        .context("Invalid /ByteRange offset calculation")?;

    let br_pos = find_subslice(&pdf_bytes, BYTE_RANGE_PLACEHOLDER)
        .context("Failed to locate /ByteRange placeholder in serialized PDF")?;
    let br_formatted = format!("[0 {:<10} {:<10} {:<10}]", offset1, offset2, len2);
    if br_formatted.len() != BYTE_RANGE_PLACEHOLDER.len() {
        bail!("PDF exceeds maximum supported size for 10-digit /ByteRange");
    }
    pdf_bytes[br_pos..br_pos + BYTE_RANGE_PLACEHOLDER.len()]
        .copy_from_slice(br_formatted.as_bytes());

    // 6. Compute SHA-256 over the exact /ByteRange slices: [0..offset1] and [offset2..offset2+len2]
    let mut hasher = Sha256::new();
    hasher.update(&pdf_bytes[0..offset1]);
    hasher.update(&pdf_bytes[offset2..offset2 + len2]);
    let byte_range_sha256: [u8; 32] = hasher.finalize().into();
    let digest_hex = hex::encode(byte_range_sha256);

    // 7. Sign the /ByteRange digest with both the native key and the CMS/PKCS#7 X.509 wrapper
    let native_sig = key_bundle.sign_digest(&byte_range_sha256)?;
    let cms_key = key_bundle.cms_signing_key()?;
    let cms_der = build_pkcs7_detached_signature(
        &cms_key,
        signer_name,
        &byte_range_sha256,
        &native_sig,
    )?;

    let cms_hex = hex::encode_upper(&cms_der);
    if cms_hex.len() > hex_placeholder_len {
        bail!(
            "Encoded PKCS#7 signature ({} hex chars) exceeds placeholder capacity ({})",
            cms_hex.len(),
            hex_placeholder_len
        );
    }

    // Fill `/Contents <...>` with the CMS hex followed by zero padding
    for b in &mut pdf_bytes[lt_pos + 1..gt_pos] {
        *b = b'0';
    }
    pdf_bytes[lt_pos + 1..lt_pos + 1 + cms_hex.len()].copy_from_slice(cms_hex.as_bytes());

    fs::write(output_pdf, &pdf_bytes)
        .with_context(|| format!("Failed to write signed PDF to {}", output_pdf.display()))?;

    Ok(PdfVerificationReport {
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
        key_format: key_bundle.metadata.format.clone(),
        algorithm: key_bundle.metadata.algorithm.clone(),
        fingerprint: key_bundle.metadata.fingerprint.clone(),
        page_count: page_ids.len(),
        content_digest_hex: digest_hex,
    })
}

pub fn verify_pdf_file(pdf_path: &Path) -> Result<PdfVerificationReport> {
    let raw_bytes = fs::read(pdf_path)
        .with_context(|| format!("Failed to read PDF file: {}", pdf_path.display()))?;
    let doc = Document::load_mem(&raw_bytes)
        .with_context(|| format!("Failed to parse PDF file: {}", pdf_path.display()))?;
    let total_pages = doc.get_pages().len();

    // Find /Type /Sig dictionary in the PDF
    let sig_dict_opt = doc.objects.values().find_map(|obj| {
        let dict = obj.as_dict().ok()?;
        if dict.type_name().ok() == Some("Sig") || dict.has(b"ByteRange") && dict.has(b"Contents") {
            Some(dict)
        } else {
            None
        }
    });

    let sig_dict = match sig_dict_opt {
        Some(d) => d,
        None => {
            return Ok(PdfVerificationReport {
                is_signed: false,
                signature_valid: false,
                status_summary: "No digital signature (/Type /Sig) found in this PDF.".to_string(),
                signer: "-".to_string(),
                timestamp: "-".to_string(),
                key_format: "-".to_string(),
                algorithm: "-".to_string(),
                fingerprint: "-".to_string(),
                page_count: total_pages,
                content_digest_hex: "-".to_string(),
            });
        }
    };

    // Extract /ByteRange [r0, len1, r2, len2]
    let br_arr = sig_dict
        .get(b"ByteRange")
        .and_then(Object::as_array)
        .context("Signature dictionary is missing a valid /ByteRange array")?;
    if br_arr.len() != 4 {
        bail!("Signature /ByteRange must contain 4 integers");
    }
    let r0 = br_arr[0].as_i64().context("Invalid ByteRange[0]")? as usize;
    let len1 = br_arr[1].as_i64().context("Invalid ByteRange[1]")? as usize;
    let r2 = br_arr[2].as_i64().context("Invalid ByteRange[2]")? as usize;
    let len2 = br_arr[3].as_i64().context("Invalid ByteRange[3]")? as usize;

    if r0 + len1 > raw_bytes.len() || r2 + len2 > raw_bytes.len() || r0 + len1 >= r2 {
        return Ok(PdfVerificationReport {
            is_signed: true,
            signature_valid: false,
            status_summary: "INVALID: /ByteRange bounds exceed file length.".to_string(),
            signer: get_dict_string(sig_dict, b"Name"),
            timestamp: get_dict_string(sig_dict, b"M"),
            key_format: "PKCS#7".to_string(),
            algorithm: "-".to_string(),
            fingerprint: "-".to_string(),
            page_count: total_pages,
            content_digest_hex: "-".to_string(),
        });
    }

    let mut hasher = Sha256::new();
    hasher.update(&raw_bytes[r0..r0 + len1]);
    hasher.update(&raw_bytes[r2..r2 + len2]);
    let byte_range_sha256: [u8; 32] = hasher.finalize().into();
    let computed_digest_hex = hex::encode(byte_range_sha256);

    let cms_bytes = sig_dict
        .get(b"Contents")
        .and_then(Object::as_str)
        .context("Signature dictionary is missing /Contents")?;

    // Check optional /PdfSignMeta for rich key metadata
    let meta_dict_opt = doc
        .trailer
        .get(b"Root")
        .and_then(Object::as_reference)
        .ok()
        .and_then(|root_id| doc.get_object(root_id).ok())
        .and_then(|o| o.as_dict().ok())
        .and_then(|rd| rd.get(b"PdfSignMeta").ok())
        .and_then(|o| o.as_reference().ok())
        .and_then(|meta_id| doc.get_object(meta_id).ok())
        .and_then(|o| o.as_dict().ok());

    let signer = meta_dict_opt
        .map(|d| get_dict_string(d, b"Signer"))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| get_dict_string(sig_dict, b"Name"));
    let timestamp = meta_dict_opt
        .map(|d| get_dict_string(d, b"Timestamp"))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| get_dict_string(sig_dict, b"M"));
    let key_format = meta_dict_opt
        .map(|d| get_dict_string(d, b"KeyFormat"))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "PKCS#7 / CMS".to_string());
    let algorithm = meta_dict_opt
        .map(|d| get_dict_string(d, b"Algorithm"))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "X.509 SHA-256".to_string());
    let fingerprint = meta_dict_opt
        .map(|d| get_dict_string(d, b"Fingerprint"))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "-".to_string());
    let public_key = meta_dict_opt
        .map(|d| get_dict_string(d, b"PublicKey"))
        .unwrap_or_default();

    // 1. Verify CMS /ByteRange messageDigest and extract native signature if present
    let native_sig_opt = match extract_and_check_cms_digest(cms_bytes, &byte_range_sha256) {
        Ok(opt) => opt,
        Err(err) => {
            return Ok(PdfVerificationReport {
                is_signed: true,
                signature_valid: false,
                status_summary: format!("INVALID: {}", err),
                signer,
                timestamp,
                key_format,
                algorithm,
                fingerprint,
                page_count: total_pages,
                content_digest_hex: computed_digest_hex,
            });
        }
    };

    // 2. If native signature and /PdfSignMeta public key are present, verify the native key signature too
    if let Some(native_sig) = native_sig_opt {
        if !public_key.is_empty() {
            if let Err(err) =
                verify_digest_signature(&key_format, &public_key, &byte_range_sha256, &native_sig)
            {
                return Ok(PdfVerificationReport {
                    is_signed: true,
                    signature_valid: false,
                    status_summary: format!("INVALID: {}", err),
                    signer,
                    timestamp,
                    key_format,
                    algorithm,
                    fingerprint,
                    page_count: total_pages,
                    content_digest_hex: computed_digest_hex,
                });
            }
        }
    }

    Ok(PdfVerificationReport {
        is_signed: true,
        signature_valid: true,
        status_summary:
            "VALID: Standard PKCS#7 (/ByteRange) & cryptographic key signature verified."
                .to_string(),
        signer,
        timestamp,
        key_format,
        algorithm,
        fingerprint,
        page_count: total_pages,
        content_digest_hex: computed_digest_hex,
    })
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

fn get_dict_string(dict: &Dictionary, key: &[u8]) -> String {
    dict.get(key)
        .ok()
        .and_then(|obj| match obj {
            Object::String(bytes, _) => std::str::from_utf8(bytes).ok().map(|s| s.to_string()),
            Object::Name(bytes) => std::str::from_utf8(bytes).ok().map(|s| s.to_string()),
            _ => None,
        })
        .unwrap_or_default()
}

fn add_rgba_image_xobject(doc: &mut Document, img: &RgbaImage) -> Result<ObjectId> {
    let width = img.width();
    let height = img.height();
    let mut rgb_raw = Vec::with_capacity((width * height * 3) as usize);
    let mut alpha_raw = Vec::with_capacity((width * height) as usize);

    for pixel in img.pixels() {
        rgb_raw.push(pixel.0[0]);
        rgb_raw.push(pixel.0[1]);
        rgb_raw.push(pixel.0[2]);
        alpha_raw.push(pixel.0[3]);
    }

    let rgb_compressed = zlib_compress(&rgb_raw)?;
    let alpha_compressed = zlib_compress(&alpha_raw)?;

    // Soft-mask (/SMask) XObject for alpha channel
    let mut smask_dict = Dictionary::new();
    smask_dict.set("Type", Object::Name(b"XObject".to_vec()));
    smask_dict.set("Subtype", Object::Name(b"Image".to_vec()));
    smask_dict.set("Width", Object::Integer(width as i64));
    smask_dict.set("Height", Object::Integer(height as i64));
    smask_dict.set("ColorSpace", Object::Name(b"DeviceGray".to_vec()));
    smask_dict.set("BitsPerComponent", Object::Integer(8));
    smask_dict.set("Filter", Object::Name(b"FlateDecode".to_vec()));

    let smask_stream = Stream::new(smask_dict, alpha_compressed);
    let smask_id = doc.add_object(Object::Stream(smask_stream));

    // Main RGB Image XObject
    let mut img_dict = Dictionary::new();
    img_dict.set("Type", Object::Name(b"XObject".to_vec()));
    img_dict.set("Subtype", Object::Name(b"Image".to_vec()));
    img_dict.set("Width", Object::Integer(width as i64));
    img_dict.set("Height", Object::Integer(height as i64));
    img_dict.set("ColorSpace", Object::Name(b"DeviceRGB".to_vec()));
    img_dict.set("BitsPerComponent", Object::Integer(8));
    img_dict.set("Filter", Object::Name(b"FlateDecode".to_vec()));
    img_dict.set("SMask", Object::Reference(smask_id));

    let img_stream = Stream::new(img_dict, rgb_compressed);
    Ok(doc.add_object(Object::Stream(img_stream)))
}

pub fn get_first_page_dimensions(pdf_path: &Path) -> Option<(f32, f32)> {
    let doc = Document::load(pdf_path).ok()?;
    let first_page_id = *doc.get_pages().values().next()?;
    let (_x0, _y0, w, h) = get_page_media_box(&doc, first_page_id);
    Some((w, h))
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
        x_scale: 1.15,
        y_scale: 1.15,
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
    Some((rgba_img, page_w.max(100.0), page_h.max(100.0), total_pages))
}

pub fn compute_stamp_xy(page_w: f32, page_h: f32, placement: &StampPlacement) -> (f32, f32) {
    let w = placement.width_pt.max(20.0);
    let h = placement.height_pt.max(15.0);
    let m = placement.margin_pt.max(0.0);

    match placement.preset {
        StampPreset::BottomRight => ((page_w - w - m).max(0.0), m),
        StampPreset::BottomLeft => (m, m),
        StampPreset::TopRight => ((page_w - w - m).max(0.0), (page_h - h - m).max(0.0)),
        StampPreset::TopLeft => (m, (page_h - h - m).max(0.0)),
        StampPreset::Custom => (
            placement.custom_x_pt.clamp(0.0, (page_w - w).max(0.0)),
            placement.custom_y_pt.clamp(0.0, (page_h - h).max(0.0)),
        ),
    }
}

fn stamp_single_page(
    doc: &mut Document,
    page_id: ObjectId,
    xobjects_map: &HashMap<(usize, usize), ObjectId>,
    max_png_idx: usize,
    placements: &[StampPlacement],
) -> Result<()> {
    let (x0, y0, page_w, page_h) = get_page_media_box(doc, page_id);

    let mut draw_ops = String::new();
    for placement in placements {
        let p_idx = placement.png_index.min(max_png_idx);
        let s_idx = (placement.style.index() as usize).min(3);
        let Some(&stamp_xobject_id) = xobjects_map.get(&(p_idx, s_idx)) else {
            continue;
        };
        let xobj_name = format!("SigStampImg_{}_{}", p_idx, s_idx);
        ensure_page_xobject_resource(doc, page_id, xobj_name.as_bytes(), stamp_xobject_id)?;

        let w = placement.width_pt.max(20.0);
        let h = placement.height_pt.max(15.0);
        let (rel_x, rel_y) = compute_stamp_xy(page_w, page_h, placement);
        let (x, y) = (x0 + rel_x, y0 + rel_y);

        draw_ops.push_str(&format!(
            "\nq\n{:.2} 0 0 {:.2} {:.2} {:.2} cm\n/{} Do\nQ\n",
            w, h, x, y, xobj_name
        ));
    }

    if draw_ops.is_empty() {
        return Ok(());
    }

    let draw_stream_id = doc.add_object(Object::Stream(Stream::new(
        Dictionary::new(),
        draw_ops.into_bytes(),
    )));

    // Append draw_stream_id to page's /Contents
    let existing_contents = doc
        .get_object(page_id)
        .and_then(Object::as_dict)
        .ok()
        .and_then(|d| d.get(b"Contents").ok().cloned());

    let new_contents = match existing_contents {
        Some(Object::Reference(id)) => {
            Object::Array(vec![Object::Reference(id), Object::Reference(draw_stream_id)])
        }
        Some(Object::Array(mut arr)) => {
            arr.push(Object::Reference(draw_stream_id));
            Object::Array(arr)
        }
        Some(Object::Stream(s)) => {
            let old_id = doc.add_object(Object::Stream(s));
            Object::Array(vec![
                Object::Reference(old_id),
                Object::Reference(draw_stream_id),
            ])
        }
        _ => Object::Reference(draw_stream_id),
    };

    let page_dict = doc
        .get_object_mut(page_id)
        .and_then(Object::as_dict_mut)
        .map_err(|_| anyhow!("Page object {:?} is not a dictionary", page_id))?;
    page_dict.set("Contents", new_contents);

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

    let res_dict_target_id = if let Some(res_id) = res_ref_opt {
        res_id
    } else {
        page_id
    };

    let xobj_ref_opt = if res_dict_target_id == page_id {
        doc.get_object(page_id)?
            .as_dict()?
            .get(b"Resources")?
            .as_dict()
            .ok()
            .and_then(|rd| rd.get(b"XObject").ok())
            .and_then(|xo| xo.as_reference().ok())
    } else {
        doc.get_object(res_dict_target_id)?
            .as_dict()
            .ok()
            .and_then(|rd| rd.get(b"XObject").ok())
            .and_then(|xo| xo.as_reference().ok())
    };

    if let Some(xobj_dict_id) = xobj_ref_opt {
        let xobj_dict = doc.get_object_mut(xobj_dict_id)?.as_dict_mut()?;
        xobj_dict.set(xobj_name.to_vec(), Object::Reference(xobj_id));
        return Ok(());
    }

    if res_dict_target_id == page_id {
        let page_dict = doc.get_object_mut(page_id)?.as_dict_mut()?;
        let res_dict = page_dict.get_mut(b"Resources")?.as_dict_mut()?;
        if !res_dict.has(b"XObject") {
            res_dict.set("XObject", Object::Dictionary(Dictionary::new()));
        }
        let xobj_dict = res_dict.get_mut(b"XObject")?.as_dict_mut()?;
        xobj_dict.set(xobj_name.to_vec(), Object::Reference(xobj_id));
    } else {
        let res_dict = doc.get_object_mut(res_dict_target_id)?.as_dict_mut()?;
        if !res_dict.has(b"XObject") {
            res_dict.set("XObject", Object::Dictionary(Dictionary::new()));
        }
        let xobj_dict = res_dict.get_mut(b"XObject")?.as_dict_mut()?;
        xobj_dict.set(xobj_name.to_vec(), Object::Reference(xobj_id));
    }

    Ok(())
}

fn get_page_media_box(doc: &Document, page_id: ObjectId) -> (f32, f32, f32, f32) {
    if let Some(obj) = find_inherited_dict_value(doc, page_id, b"MediaBox") {
        let arr_opt = match obj {
            Object::Array(arr) => Some(arr),
            Object::Reference(r) => doc
                .get_object(r)
                .ok()
                .and_then(|o| o.as_array().ok().cloned()),
            _ => None,
        };
        if let Some(arr) = arr_opt {
            if arr.len() >= 4 {
                let x0 = obj_to_f32(&arr[0]).unwrap_or(0.0);
                let y0 = obj_to_f32(&arr[1]).unwrap_or(0.0);
                let x1 = obj_to_f32(&arr[2]).unwrap_or(595.28);
                let y1 = obj_to_f32(&arr[3]).unwrap_or(841.89);
                let w = (x1 - x0).abs().max(100.0);
                let h = (y1 - y0).abs().max(100.0);
                return (x0.min(x1), y0.min(y1), w, h);
            }
        }
    }
    (0.0, 0.0, 595.28, 841.89)
}

fn find_inherited_dict_value(doc: &Document, start_id: ObjectId, key: &[u8]) -> Option<Object> {
    let mut current_id = Some(start_id);
    let mut depth = 0;
    while let Some(id) = current_id {
        if depth > 16 {
            break;
        }
        depth += 1;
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
        Object::Real(v) => Some(*v),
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
