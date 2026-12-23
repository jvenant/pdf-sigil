use ab_glyph::{Font, FontVec, PxScale, ScaleFont};
use anyhow::{Context, Result};
use font_kit::family_name::FamilyName;
use font_kit::properties::Properties;
use font_kit::source::SystemSource;
use image::{imageops, Rgba, RgbaImage};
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

#[derive(Debug, Clone)]
pub struct StampData {
    pub signer_name: String,
    pub timestamp: String,
    pub key_name: String,
    pub algorithm: String,
    pub fingerprint: String,
    pub bg_opacity_percent: u8,
    pub has_signing_key: bool,
}

static SYSTEM_FONT: OnceLock<Option<FontVec>> = OnceLock::new();

fn load_system_font() -> Option<FontVec> {
    // 1. Try font-kit (DirectWrite on Windows, Fontconfig on Linux, CoreText on macOS)
    if let Ok(handle) = SystemSource::new().select_best_match(&[FamilyName::SansSerif], &Properties::new()) {
        match handle {
            font_kit::handle::Handle::Path { path, .. } => {
                if let Ok(bytes) = fs::read(&path) {
                    if let Ok(font) = FontVec::try_from_vec(bytes) {
                        return Some(font);
                    }
                }
            }
            font_kit::handle::Handle::Memory { bytes, .. } => {
                if let Ok(font) = FontVec::try_from_vec((*bytes).clone()) {
                    return Some(font);
                }
            }
        }
    }

    // 2. Explicit cross-platform fallback paths (Windows & Linux)
    let fallback_paths = [
        // Windows standard fonts
        r"C:\Windows\Fonts\segoeui.ttf",
        r"C:\Windows\Fonts\arial.ttf",
        r"C:\Windows\Fonts\calibri.ttf",
        r"C:\Windows\Fonts\tahoma.ttf",
        // Linux common paths
        "/usr/share/fonts/TTF/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/liberation/LiberationSans-Regular.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
        "/usr/share/fonts/gnu-free/FreeSans.ttf",
    ];

    for p in fallback_paths {
        if let Ok(bytes) = fs::read(p) {
            if let Ok(font) = FontVec::try_from_vec(bytes) {
                return Some(font);
            }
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
    let mut canvas = RgbaImage::new(w, h);

    let opacity = (data.bg_opacity_percent.min(100) as f32) / 100.0;
    let bg_alpha = (opacity * 255.0).round() as u8;
    let border_alpha = (opacity * 220.0).round() as u8;

    let bg_color = Rgba([248, 250, 253, bg_alpha]);
    let border_color = Rgba([30, 64, 138, border_alpha]);
    let accent_color = Rgba([29, 78, 216, 255]);
    let divider_color = Rgba([203, 213, 225, 220]);

    if bg_alpha > 0 {
        for y in 0..h {
            for x in 0..w {
                canvas.put_pixel(x, y, bg_color);
            }
        }
    }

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
        let border_thickness = 2;
        for y in 0..h {
            for x in 0..w {
                if x < border_thickness
                    || x >= w - border_thickness
                    || y < border_thickness
                    || y >= h - border_thickness
                {
                    canvas.put_pixel(x, y, border_color);
                }
            }
        }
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
        for x in 14..w.saturating_sub(14) {
            if line_y < h {
                canvas.put_pixel(x, line_y, divider_color);
            }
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
    for y in 0..h {
        for x in 0..accent_width {
            canvas.put_pixel(x, y, accent_color);
        }
    }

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
        if div_x < w {
            for y in 12..h.saturating_sub(12) {
                canvas.put_pixel(div_x, y, divider_color);
                if div_x + 1 < w {
                    canvas.put_pixel(div_x + 1, y, divider_color);
                }
            }
        }
        div_x + 12
    };

    let max_text_w = w.saturating_sub(text_x + 10);

    if let Some(font) = get_font() {
        let base_scale = (h as f32) * 0.135;
        let header_scale = PxScale::from((base_scale * 0.92).clamp(11.0, 26.0));
        let body_scale = PxScale::from(base_scale.clamp(12.0, 28.0));
        let small_scale = PxScale::from((base_scale * 0.85).clamp(10.0, 22.0));

        if data.has_signing_key {
            let header_line = "DIGITALLY SIGNED";
            let line_signer = format!("Signer: {}", signer_clean);
            let line_date = format!("Date:   {}", data.timestamp);
            let key_name_clean = data.key_name.trim();

            if !key_name_clean.is_empty() {
                let compact_base = (h as f32) * 0.12;
                let c_header_scale = PxScale::from((compact_base * 0.92).clamp(11.0, 23.0));
                let c_body_scale = PxScale::from(compact_base.clamp(11.0, 25.0));
                let c_small_scale = PxScale::from((compact_base * 0.84).clamp(10.0, 19.5));

                let line_key_name = format!("Key:    {}", key_name_clean);
                let line_algo = format!("Algo:   {} [{}]", alg_clean, short_fp);

                let step_y = ((h as f32) * 0.175).round() as u32;
                let start_y = ((h as f32) * 0.09).round() as u32;

                draw_text_line(
                    &mut canvas,
                    font,
                    c_header_scale,
                    text_x,
                    start_y,
                    max_text_w,
                    header_line,
                    Rgba([29, 78, 216, 255]),
                );
                draw_text_line(
                    &mut canvas,
                    font,
                    c_body_scale,
                    text_x,
                    start_y + step_y,
                    max_text_w,
                    &line_signer,
                    Rgba([15, 23, 42, 255]),
                );
                draw_text_line(
                    &mut canvas,
                    font,
                    c_small_scale,
                    text_x,
                    start_y + step_y * 2,
                    max_text_w,
                    &line_date,
                    Rgba([51, 65, 85, 255]),
                );
                draw_text_line(
                    &mut canvas,
                    font,
                    c_small_scale,
                    text_x,
                    start_y + step_y * 3,
                    max_text_w,
                    &line_key_name,
                    Rgba([51, 65, 85, 255]),
                );
                draw_text_line(
                    &mut canvas,
                    font,
                    c_small_scale,
                    text_x,
                    start_y + step_y * 4,
                    max_text_w,
                    &line_algo,
                    Rgba([71, 85, 105, 255]),
                );
            } else {
                let line_key = format!("Key:    {} [{}]", alg_clean, short_fp);

                let step_y = ((h as f32) * 0.21).round() as u32;
                let start_y = ((h as f32) * 0.13).round() as u32;

                draw_text_line(
                    &mut canvas,
                    font,
                    header_scale,
                    text_x,
                    start_y,
                    max_text_w,
                    header_line,
                    Rgba([29, 78, 216, 255]),
                );
                draw_text_line(
                    &mut canvas,
                    font,
                    body_scale,
                    text_x,
                    start_y + step_y,
                    max_text_w,
                    &line_signer,
                    Rgba([15, 23, 42, 255]),
                );
                draw_text_line(
                    &mut canvas,
                    font,
                    small_scale,
                    text_x,
                    start_y + step_y * 2,
                    max_text_w,
                    &line_date,
                    Rgba([51, 65, 85, 255]),
                );
                draw_text_line(
                    &mut canvas,
                    font,
                    small_scale,
                    text_x,
                    start_y + step_y * 3,
                    max_text_w,
                    &line_key,
                    Rgba([71, 85, 105, 255]),
                );
            }
        } else {
            let header_line = "SIGNED";
            let line_date = format!("Date:   {}", data.timestamp);
            let has_name = !data.signer_name.trim().is_empty();

            if has_name {
                let line_signer = format!("Signer: {}", data.signer_name.trim());
                let step_y = ((h as f32) * 0.24).round() as u32;
                let start_y = ((h as f32) * 0.18).round() as u32;

                draw_text_line(
                    &mut canvas,
                    font,
                    header_scale,
                    text_x,
                    start_y,
                    max_text_w,
                    header_line,
                    Rgba([29, 78, 216, 255]),
                );
                draw_text_line(
                    &mut canvas,
                    font,
                    body_scale,
                    text_x,
                    start_y + step_y,
                    max_text_w,
                    &line_signer,
                    Rgba([15, 23, 42, 255]),
                );
                draw_text_line(
                    &mut canvas,
                    font,
                    small_scale,
                    text_x,
                    start_y + step_y * 2,
                    max_text_w,
                    &line_date,
                    Rgba([51, 65, 85, 255]),
                );
            } else {
                let step_y = ((h as f32) * 0.28).round() as u32;
                let start_y = ((h as f32) * 0.25).round() as u32;

                draw_text_line(
                    &mut canvas,
                    font,
                    header_scale,
                    text_x,
                    start_y,
                    max_text_w,
                    header_line,
                    Rgba([29, 78, 216, 255]),
                );
                draw_text_line(
                    &mut canvas,
                    font,
                    small_scale,
                    text_x,
                    start_y + step_y,
                    max_text_w,
                    &line_date,
                    Rgba([51, 65, 85, 255]),
                );
            }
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

            alpha_blend(canvas, &resized, offset_x, offset_y);
        }
    } else {
        // <none> selected: no signature image or cursive placeholder drawn
    }
}

fn measure_text_width(font: &FontVec, scale: PxScale, text: &str) -> f32 {
    let scaled_font = font.as_scaled(scale);
    let mut width = 0.0f32;
    let mut prev_glyph_id = None;
    for ch in text.chars() {
        let glyph_id = scaled_font.glyph_id(ch);
        if let Some(prev) = prev_glyph_id {
            width += scaled_font.kern(prev, glyph_id);
        }
        prev_glyph_id = Some(glyph_id);
        width += scaled_font.h_advance(glyph_id);
    }
    width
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
    let orig_ascent = font.as_scaled(scale).ascent();
    let measured_w = measure_text_width(font, scale, text);
    let fitted_scale = if max_width > 0 && measured_w > (max_width as f32) {
        let ratio = (max_width as f32) / measured_w;
        PxScale::from((scale.x * ratio).max(10.0))
    } else {
        scale
    };

    let scaled_font = font.as_scaled(fitted_scale);
    let ascent = scaled_font.ascent();
    let y_offset = ((orig_ascent - ascent) * 0.5).max(0.0);
    let mut caret_x = start_x as f32;
    let baseline_y = (start_y as f32) + y_offset + ascent;
    let limit_x = (start_x + max_width) as f32;
    let mut prev_glyph_id = None;

    for ch in text.chars() {
        let glyph_id = scaled_font.glyph_id(ch);
        if let Some(prev) = prev_glyph_id {
            caret_x += scaled_font.kern(prev, glyph_id);
        }
        prev_glyph_id = Some(glyph_id);

        let advance = scaled_font.h_advance(glyph_id);
        if caret_x + advance > limit_x + 0.5 {
            break;
        }

        let glyph =
            glyph_id.with_scale_and_position(fitted_scale, ab_glyph::point(caret_x, baseline_y));
        if let Some(outlined) = scaled_font.outline_glyph(glyph) {
            let bounds = outlined.px_bounds();
            outlined.draw(|gx, gy, coverage| {
                let px = bounds.min.x as i32 + gx as i32;
                let py = bounds.min.y as i32 + gy as i32;
                if px >= 0 && py >= 0 && (px as u32) < canvas.width() && (py as u32) < canvas.height() {
                    let alpha = (coverage * (color.0[3] as f32)).round().clamp(0.0, 255.0) as u8;
                    if alpha > 0 {
                        blend_pixel(
                            canvas,
                            px as u32,
                            py as u32,
                            Rgba([color.0[0], color.0[1], color.0[2], alpha]),
                        );
                    }
                }
            });
        }

        caret_x += advance;
    }
}

fn alpha_blend(dst: &mut RgbaImage, src: &RgbaImage, offset_x: u32, offset_y: u32) {
    for sy in 0..src.height() {
        let dy = offset_y + sy;
        if dy >= dst.height() {
            break;
        }
        for sx in 0..src.width() {
            let dx = offset_x + sx;
            if dx >= dst.width() {
                break;
            }
            let sp = *src.get_pixel(sx, sy);
            if sp.0[3] > 0 {
                blend_pixel(dst, dx, dy, sp);
            }
        }
    }
}

fn blend_pixel(dst: &mut RgbaImage, x: u32, y: u32, src: Rgba<u8>) {
    let dp = *dst.get_pixel(x, y);
    let sa = (src.0[3] as f32) / 255.0;
    let da = (dp.0[3] as f32) / 255.0;
    let out_a = sa + da * (1.0 - sa);
    if out_a <= 0.0 {
        return;
    }

    let r = ((src.0[0] as f32) * sa + (dp.0[0] as f32) * da * (1.0 - sa)) / out_a;
    let g = ((src.0[1] as f32) * sa + (dp.0[1] as f32) * da * (1.0 - sa)) / out_a;
    let b = ((src.0[2] as f32) * sa + (dp.0[2] as f32) * da * (1.0 - sa)) / out_a;

    dst.put_pixel(
        x,
        y,
        Rgba([
            r.round().clamp(0.0, 255.0) as u8,
            g.round().clamp(0.0, 255.0) as u8,
            b.round().clamp(0.0, 255.0) as u8,
            (out_a * 255.0).round().clamp(0.0, 255.0) as u8,
        ]),
    );
}

/// Composites the stamp over a subtle checkerboard pattern for the GUI preview
/// so the user can visually see the background transparency level.
pub fn composite_over_checkerboard(stamp: &RgbaImage) -> RgbaImage {
    let w = stamp.width();
    let h = stamp.height();
    let mut out = RgbaImage::new(w, h);
    let tile = 14u32;
    let light = Rgba([255, 255, 255, 255]);
    let dark = Rgba([232, 236, 242, 255]);

    for y in 0..h {
        for x in 0..w {
            let is_dark = ((x / tile) + (y / tile)) % 2 == 1;
            out.put_pixel(x, y, if is_dark { dark } else { light });
        }
    }

    alpha_blend(&mut out, stamp, 0, 0);
    out
}
