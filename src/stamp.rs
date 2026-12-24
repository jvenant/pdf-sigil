use ab_glyph::{FontVec, PxScale};
use anyhow::{Context, Result};
use font_kit::family_name::FamilyName;
use font_kit::properties::Properties;
use font_kit::source::SystemSource;
use image::{imageops, Rgba, RgbaImage};
use imageproc::drawing::{draw_filled_rect_mut, draw_hollow_rect_mut, draw_text_mut, text_size};
use imageproc::rect::Rect;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

use crate::crypto::short_fingerprint;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StampStyle {
    Full = 0,
    LightMetadata = 1,
    SignatureOnly = 2,
    MetadataOnly = 3,
}

impl StampStyle {
    pub const ALL: [Self; 4] = [Self::Full, Self::LightMetadata, Self::SignatureOnly, Self::MetadataOnly];

    pub fn from_index(idx: i32) -> Self {
        match idx {
            1 => Self::LightMetadata,
            2 => Self::SignatureOnly,
            3 => Self::MetadataOnly,
            _ => Self::Full,
        }
    }

    pub fn index(self) -> i32 {
        self as i32
    }

    pub fn default_dimensions_pt(self) -> (f32, f32) {
        match self {
            Self::Full => (210.0, 72.0),
            Self::LightMetadata => (175.0, 68.0),
            Self::SignatureOnly => (145.0, 58.0),
            Self::MetadataOnly => (185.0, 64.0),
        }
    }

    pub fn render_dimensions_px(self) -> (u32, u32) {
        let (w_pt, h_pt) = self.default_dimensions_pt();
        ((w_pt * 3.0).round() as u32, (h_pt * 3.0).round() as u32)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StampData {
    pub signer_name: String,
    pub timestamp: String,
    pub key_name: String,
    pub algorithm: String,
    pub fingerprint: String,
    pub bg_opacity_percent: u8,
    pub has_signing_key: bool,
}

impl StampData {
    pub fn eq_ignoring_timestamp(&self, other: &Self) -> bool {
        self.signer_name == other.signer_name
            && self.key_name == other.key_name
            && self.algorithm == other.algorithm
            && self.fingerprint == other.fingerprint
            && self.bg_opacity_percent == other.bg_opacity_percent
            && self.has_signing_key == other.has_signing_key
    }
}

pub fn render_all_styles(handwritten: Option<&RgbaImage>, data: &StampData) -> [RgbaImage; 4] {
    StampStyle::ALL.map(|style| {
        let (w_px, h_px) = style.render_dimensions_px();
        render_signature_stamp_styled(handwritten, data, style, w_px, h_px)
    })
}

static SYSTEM_FONT: OnceLock<Option<FontVec>> = OnceLock::new();

fn load_system_font() -> Option<FontVec> {
    let source = SystemSource::new();
    let candidates = [
        FamilyName::SansSerif,
        FamilyName::Title("DejaVu Sans".into()),
        FamilyName::Title("Liberation Sans".into()),
        FamilyName::Title("Noto Sans".into()),
        FamilyName::Title("Arial".into()),
    ];

    for family in candidates {
        let Ok(handle) = source.select_best_match(&[family], &Properties::new()) else {
            continue;
        };
        let (bytes, font_index) = match handle {
            font_kit::handle::Handle::Path { path, font_index } => {
                let Ok(bytes) = fs::read(&path) else {
                    continue;
                };
                (bytes, font_index)
            }
            font_kit::handle::Handle::Memory { bytes, font_index } => ((*bytes).clone(), font_index),
        };
        if let Ok(font) = FontVec::try_from_vec_and_index(bytes, font_index) {
            return Some(font);
        }
    }

    None
}

fn get_font() -> Option<&'static FontVec> {
    SYSTEM_FONT.get_or_init(load_system_font).as_ref()
}

pub fn load_handwritten_png(path: &Path) -> Result<RgbaImage> {
    let img = image::open(path)
        .with_context(|| format!("Failed to open signature PNG image: {}", path.display()))?;
    Ok(img.to_rgba8())
}

/// Renders a signature stamp in the chosen `StampStyle`.
pub fn render_signature_stamp_styled(
    handwritten: Option<&RgbaImage>,
    data: &StampData,
    style: StampStyle,
    width_px: u32,
    height_px: u32,
) -> RgbaImage {
    let w = width_px.max(240);
    let h = height_px.max(90);

    let opacity = (data.bg_opacity_percent.min(100) as f32) / 100.0;
    let bg_alpha = (opacity * 255.0).round() as u8;
    let border_alpha = (opacity * 220.0).round() as u8;

    let bg_color = Rgba([248, 250, 253, bg_alpha]);
    let border_color = Rgba([30, 64, 138, border_alpha]);
    let accent_color = Rgba([29, 78, 216, 255]);
    let divider_color = Rgba([203, 213, 225, 220]);

    let mut canvas = RgbaImage::from_pixel(w, h, bg_color);

    // Style 2: SignatureOnly -> Pure handwritten signature (or typed signer name if <none>)
    if style == StampStyle::SignatureOnly {
        let pad = 8;
        let zone_w = w.saturating_sub(pad * 2);
        let zone_h = h.saturating_sub(pad * 2);
        if handwritten.is_some() {
            draw_signature_in_zone(&mut canvas, handwritten, pad, pad, zone_w, zone_h);
        } else if let Some(font) = get_font() {
            let signer_clean = if data.signer_name.trim().is_empty() {
                if data.has_signing_key {
                    "Digitally Signed"
                } else {
                    "Signed"
                }
            } else {
                data.signer_name.trim()
            };
            let scale = PxScale::from(((h as f32) * 0.28).clamp(14.0, 38.0));
            draw_text_line(
                &mut canvas,
                font,
                scale,
                pad + 6,
                (h.saturating_sub(32)) / 2,
                zone_w.saturating_sub(12),
                signer_clean,
                Rgba([29, 78, 216, 255]),
            );
        }
        return canvas;
    }

    // Draw outer border (2px) when opacity > 0
    if border_alpha > 0 {
        draw_hollow_rect_mut(&mut canvas, Rect::at(0, 0).of_size(w, h), border_color);
        draw_hollow_rect_mut(&mut canvas, Rect::at(1, 1).of_size(w - 2, h - 2), border_color);
    }

    let signer_clean = if data.signer_name.trim().is_empty() {
        "Unknown Signer"
    } else {
        data.signer_name.trim()
    };
    let short_fp = if data.fingerprint.trim().is_empty() {
        "N/A".to_string()
    } else {
        short_fingerprint(&data.fingerprint)
    };
    let alg_clean = if data.algorithm.trim().is_empty() {
        "Key"
    } else {
        data.algorithm.trim()
    };

    // Style 1: LightMetadata -> Handwritten signature on top + compact "Signer | Date" (or Date) line at bottom
    if style == StampStyle::LightMetadata {
        let short_date = data
            .timestamp
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ");
        let summary = if data.signer_name.trim().is_empty() {
            if data.has_signing_key {
                format!("{}  |  {}", signer_clean, short_date)
            } else {
                short_date
            }
        } else {
            format!("{}  |  {}", data.signer_name.trim(), short_date)
        };

        if handwritten.is_none() {
            if let Some(font) = get_font() {
                let scale = PxScale::from(((h as f32) * 0.22).clamp(12.0, 28.0));
                draw_text_line(
                    &mut canvas,
                    font,
                    scale,
                    14,
                    (h.saturating_sub(24)) / 2,
                    w.saturating_sub(28),
                    &summary,
                    Rgba([15, 23, 42, 255]),
                );
            }
            return canvas;
        }

        let sig_h = ((h as f32) * 0.72) as u32;
        draw_signature_in_zone(
            &mut canvas,
            handwritten,
            10,
            6,
            w.saturating_sub(20),
            sig_h.saturating_sub(8),
        );

        let line_y = sig_h + 2;
        if line_y < h && w > 28 {
            draw_filled_rect_mut(&mut canvas, Rect::at(14, line_y as i32).of_size(w - 28, 1), divider_color);
        }

        if let Some(font) = get_font() {
            let scale = PxScale::from(((h as f32) * 0.135).clamp(11.0, 24.0));
            draw_text_line(
                &mut canvas,
                font,
                scale,
                14,
                sig_h + 7,
                w.saturating_sub(28),
                &summary,
                Rgba([15, 23, 42, 255]),
            );
        }
        return canvas;
    }

    // Left accent bar (6px) for Full and MetadataOnly styles
    let accent_width = 6.min(w);
    draw_filled_rect_mut(&mut canvas, Rect::at(0, 0).of_size(accent_width, h), accent_color);

    let text_x = if style == StampStyle::MetadataOnly || handwritten.is_none() {
        accent_width + 14
    } else {
        // Style 0: Full -> left 36% for handwritten signature PNG, right 64% for key & signing metadata
        let sig_zone_x = accent_width + 8;
        let sig_zone_w = ((w as f32) * 0.36) as u32;
        let sig_zone_h = h.saturating_sub(16);
        let sig_zone_y = 8;

        draw_signature_in_zone(
            &mut canvas,
            handwritten,
            sig_zone_x,
            sig_zone_y,
            sig_zone_w,
            sig_zone_h,
        );

        let div_x = sig_zone_x + sig_zone_w + 6;
        let div_w = w.saturating_sub(div_x).min(2);
        if div_w > 0 && h > 24 {
            draw_filled_rect_mut(&mut canvas, Rect::at(div_x as i32, 12).of_size(div_w, h - 24), divider_color);
        }
        div_x + 12
    };

    let max_text_w = w.saturating_sub(text_x + 10);

    if let Some(font) = get_font() {
        let color_header = Rgba([29, 78, 216, 255]);
        let color_primary = Rgba([15, 23, 42, 255]);
        let color_secondary = Rgba([51, 65, 85, 255]);
        let color_muted = Rgba([71, 85, 105, 255]);

        let base_scale = (h as f32) * 0.135;
        let header_scale = PxScale::from((base_scale * 0.92).clamp(11.0, 26.0));
        let body_scale = PxScale::from(base_scale.clamp(12.0, 28.0));
        let small_scale = PxScale::from((base_scale * 0.85).clamp(10.0, 22.0));

        let (start_y, step_y, lines) = if data.has_signing_key {
            let key_name_clean = data.key_name.trim();
            if !key_name_clean.is_empty() {
                let compact_base = (h as f32) * 0.12;
                let c_header = PxScale::from((compact_base * 0.92).clamp(11.0, 23.0));
                let c_body = PxScale::from(compact_base.clamp(11.0, 25.0));
                let c_small = PxScale::from((compact_base * 0.84).clamp(10.0, 19.5));
                (
                    ((h as f32) * 0.09).round() as u32,
                    ((h as f32) * 0.175).round() as u32,
                    vec![
                        ("DIGITALLY SIGNED".to_string(), c_header, color_header),
                        (format!("Signer: {}", signer_clean), c_body, color_primary),
                        (format!("Date:   {}", data.timestamp), c_small, color_secondary),
                        (format!("Key:    {}", key_name_clean), c_small, color_secondary),
                        (format!("Algo:   {} [{}]", alg_clean, short_fp), c_small, color_muted),
                    ],
                )
            } else {
                (
                    ((h as f32) * 0.13).round() as u32,
                    ((h as f32) * 0.21).round() as u32,
                    vec![
                        ("DIGITALLY SIGNED".to_string(), header_scale, color_header),
                        (format!("Signer: {}", signer_clean), body_scale, color_primary),
                        (format!("Date:   {}", data.timestamp), small_scale, color_secondary),
                        (format!("Key:    {} [{}]", alg_clean, short_fp), small_scale, color_muted),
                    ],
                )
            }
        } else if !data.signer_name.trim().is_empty() {
            (
                ((h as f32) * 0.18).round() as u32,
                ((h as f32) * 0.24).round() as u32,
                vec![
                    ("SIGNED".to_string(), header_scale, color_header),
                    (format!("Signer: {}", data.signer_name.trim()), body_scale, color_primary),
                    (format!("Date:   {}", data.timestamp), small_scale, color_secondary),
                ],
            )
        } else {
            (
                ((h as f32) * 0.25).round() as u32,
                ((h as f32) * 0.28).round() as u32,
                vec![
                    ("SIGNED".to_string(), header_scale, color_header),
                    (format!("Date:   {}", data.timestamp), small_scale, color_secondary),
                ],
            )
        };

        for (i, (text, scale, color)) in lines.iter().enumerate() {
            draw_text_line(&mut canvas, font, *scale, text_x, start_y + step_y * (i as u32), max_text_w, text, *color);
        }
    }

    canvas
}

fn draw_signature_in_zone(
    canvas: &mut RgbaImage,
    handwritten: Option<&RgbaImage>,
    zone_x: u32,
    zone_y: u32,
    zone_w: u32,
    zone_h: u32,
) {
    if let Some(sig_img) = handwritten {
        if sig_img.width() > 0 && sig_img.height() > 0 && zone_w > 10 && zone_h > 10 {
            let scale_x = (zone_w as f32) / (sig_img.width() as f32);
            let scale_y = (zone_h as f32) / (sig_img.height() as f32);
            let scale = scale_x.min(scale_y);

            let target_w = ((sig_img.width() as f32) * scale).round().max(1.0) as u32;
            let target_h = ((sig_img.height() as f32) * scale).round().max(1.0) as u32;

            let resized =
                imageops::resize(sig_img, target_w, target_h, imageops::FilterType::Lanczos3);

            let offset_x = zone_x + (zone_w.saturating_sub(target_w)) / 2;
            let offset_y = zone_y + (zone_h.saturating_sub(target_h)) / 2;

            imageops::overlay(canvas, &resized, offset_x as i64, offset_y as i64);
        }
    } else {
        // <none> selected: no signature image or cursive placeholder drawn
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_text_line(
    canvas: &mut RgbaImage,
    font: &FontVec,
    scale: PxScale,
    start_x: u32,
    start_y: u32,
    max_width: u32,
    text: &str,
    color: Rgba<u8>,
) {
    let (measured_w, orig_h) = text_size(scale, font, text);
    let fitted_scale = if max_width > 0 && measured_w > max_width {
        let ratio = (max_width as f32) / (measured_w as f32);
        PxScale::from((scale.x * ratio).max(10.0))
    } else {
        scale
    };
    let (_, fitted_h) = text_size(fitted_scale, font, text);
    let y_offset = orig_h.saturating_sub(fitted_h) / 2;
    draw_text_mut(
        canvas,
        color,
        start_x as i32,
        (start_y + y_offset) as i32,
        fitted_scale,
        font,
        text,
    );
}

/// Composites the stamp over a subtle checkerboard pattern for the GUI preview
/// so the user can visually see the background transparency level.
pub fn composite_over_checkerboard(stamp: &RgbaImage) -> RgbaImage {
    let tile = 14u32;
    let light = Rgba([255, 255, 255, 255]);
    let dark = Rgba([232, 236, 242, 255]);
    let mut out = RgbaImage::from_fn(stamp.width(), stamp.height(), |x, y| {
        if ((x / tile) + (y / tile)) % 2 == 1 {
            dark
        } else {
            light
        }
    });
    imageops::overlay(&mut out, stamp, 0, 0);
    out
}
