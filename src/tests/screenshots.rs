use super::make_test_dir;
use crate::pdf::render_pdf_page_preview;
use crate::stamp::{composite_over_checkerboard, render_all_styles, StampData};
use crate::{AppWindow, StampSectionItem, VisualStampItem};
use image::{RgbImage, Rgba, RgbaImage};
use lopdf::content::{Content, Operation};
use lopdf::{dictionary, Document, Object, Stream};
use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{Platform, WindowAdapter};
use slint::{ComponentHandle, Image, ModelRc, PhysicalSize, Rgb8Pixel, Rgba8Pixel, SharedPixelBuffer, SharedString, VecModel};
use std::path::Path;
use std::rc::Rc;

struct HeadlessPlatform {
    window: Rc<MinimalSoftwareWindow>,
}

impl Platform for HeadlessPlatform {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
        Ok(self.window.clone())
    }
}

fn rgba_to_slint_image(img: &RgbaImage) -> Image {
    let buf = SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(img.as_raw(), img.width(), img.height());
    Image::from_rgba8(buf)
}

fn create_demo_agreement_pdf(path: &Path) -> anyhow::Result<()> {
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();

    let font_reg = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica",
    });
    let font_bold = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica-Bold",
    });
    let resources_id = doc.add_object(dictionary! {
        "Font" => dictionary! {
            "F1" => font_reg,
            "F2" => font_bold,
        },
    });

    let mut ops = vec![
        Operation::new("BT", vec![]),
        Operation::new("Tf", vec!["F2".into(), 18.into()]),
        Operation::new("Td", vec![60.into(), 760.into()]),
        Operation::new("Tj", vec![Object::string_literal("SERVICE AGREEMENT")]),
        Operation::new("ET", vec![]),
        // Thin divider line
        Operation::new("RG", vec![0.75.into(), 0.78.into(), 0.82.into()]),
        Operation::new("w", vec![0.8.into()]),
        Operation::new("m", vec![60.into(), 746.into()]),
        Operation::new("l", vec![535.into(), 746.into()]),
        Operation::new("S", vec![]),
    ];

    let lines: &[(&str, i64, i64, i64, &str)] = &[
        ("F1", 10, 60, 722, "Reference: AGR-2026-0412    Date: December 24, 2026"),
        ("F2", 12, 60, 682, "1. Scope of Services"),
        ("F1", 10, 60, 662, "The Provider agrees to deliver software engineering, security review, and"),
        ("F1", 10, 60, 646, "cryptographic architecture consulting as specified in Statement of Work A."),
        ("F2", 12, 60, 606, "2. Confidentiality & Integrity"),
        ("F1", 10, 60, 586, "All deliverables and records exchanged under this agreement shall remain"),
        ("F1", 10, 60, 570, "confidential. Digital signatures attached to this document cover the full"),
        ("F1", 10, 60, 554, "file byte range to ensure authenticity and tamper-evidence."),
        ("F2", 12, 60, 514, "3. Term & Acceptance"),
        ("F1", 10, 60, 494, "This agreement takes effect upon cryptographic execution by both parties."),
        ("F1", 10, 60, 478, "Any post-signature modification invalidates the embedded CMS signature."),
        ("F1", 9, 60, 148, "Client Signature"),
        ("F1", 9, 325, 148, "Authorized Signer"),
    ];

    for (font, size, x, y, text) in lines {
        ops.push(Operation::new("BT", vec![]));
        ops.push(Operation::new("Tf", vec![(*font).into(), (*size).into()]));
        ops.push(Operation::new("Td", vec![(*x).into(), (*y).into()]));
        ops.push(Operation::new("Tj", vec![Object::string_literal(*text)]));
        ops.push(Operation::new("ET", vec![]));
    }

    // Signature baselines
    ops.extend([
        Operation::new("RG", vec![0.55.into(), 0.60.into(), 0.68.into()]),
        Operation::new("w", vec![0.8.into()]),
        Operation::new("m", vec![60.into(), 164.into()]),
        Operation::new("l", vec![240.into(), 164.into()]),
        Operation::new("m", vec![325.into(), 164.into()]),
        Operation::new("l", vec![535.into(), 164.into()]),
        Operation::new("S", vec![]),
    ]);

    let content_id = doc.add_object(Stream::new(dictionary! {}, Content { operations: ops }.encode()?));
    let page_id = doc.add_object(dictionary! {
        "Type" => "Page",
        "Parent" => pages_id,
        "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
        "Resources" => resources_id,
        "Contents" => content_id,
    });
    doc.objects.insert(
        pages_id,
        Object::Dictionary(dictionary! {
            "Type" => "Pages",
            "Kids" => vec![page_id.into()],
            "Count" => 1,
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

fn draw_demo_signature_png() -> RgbaImage {
    let mut img = RgbaImage::new(260, 96);
    let ink = Rgba([18, 42, 138, 255]);
    for step in 0..900 {
        let t = step as f32 / 900.0;
        let x = 18.0 + t * 224.0;
        let y = 52.0
            - (t * std::f32::consts::PI * 5.2).sin() * 20.0 * (1.0 - 0.35 * t)
            + (t * std::f32::consts::PI * 11.0).cos() * 5.0;
        let ix = x.round() as i32;
        let iy = y.round() as i32;
        for dy in -2..=2 {
            for dx in -2..=2 {
                if dx * dx + dy * dy <= 4 {
                    let px = ix + dx;
                    let py = iy + dy;
                    if px >= 0 && py >= 0 && (px as u32) < img.width() && (py as u32) < img.height() {
                        img.put_pixel(px as u32, py as u32, ink);
                    }
                }
            }
        }
    }
    img
}

fn render_window_to_png(window: &Rc<MinimalSoftwareWindow>, width: u32, height: u32, out_path: &Path) -> anyhow::Result<()> {
    window.set_size(PhysicalSize::new(width, height));
    window.request_redraw();
    slint::platform::update_timers_and_animations();

    let mut buffer = vec![Rgb8Pixel::default(); (width * height) as usize];
    window.draw_if_needed(|renderer| {
        renderer.render(&mut buffer, width as usize);
    });

    let mut raw = Vec::with_capacity((width * height * 3) as usize);
    for p in &buffer {
        raw.push(p.r);
        raw.push(p.g);
        raw.push(p.b);
    }
    let rgb_img = RgbImage::from_raw(width, height, raw).expect("valid RGB buffer");
    rgb_img.save(out_path)?;
    Ok(())
}

#[test]
#[ignore = "Generates docs/screenshots/*.png on demand"]
fn generate_docs_screenshots() -> anyhow::Result<()> {
    let temp_dir = make_test_dir("screenshots")?;
    let demo_pdf = temp_dir.join("service-agreement.pdf");
    create_demo_agreement_pdf(&demo_pdf)?;

    let (page_rgba, page_w_pt, page_h_pt, page_count) =
        render_pdf_page_preview(&demo_pdf, 0).expect("render demo agreement PDF");

    let window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    let _ = slint::platform::set_platform(Box::new(HeadlessPlatform { window: window.clone() }));

    let app = AppWindow::new()?;

    let signer_name = "Alice Martin <alice@example.com>";
    let fp = "SHA256:136ONGidYQSbds43894BO+XIR38SZxDubCKaU5FiDDk";
    let stamp_data = StampData {
        signer_name: signer_name.to_string(),
        timestamp: "2026-12-24 14:30:00 +01:00".to_string(),
        key_name: "alice_ed25519".to_string(),
        algorithm: "OpenSSH (ssh-ed25519)".to_string(),
        fingerprint: fp.to_string(),
        bg_opacity_percent: 85,
        has_signing_key: true,
    };

    let sig_png = draw_demo_signature_png();
    let with_png_styles = render_all_styles(Some(&sig_png), &stamp_data);
    let no_png_styles = render_all_styles(None, &stamp_data);

    let make_section = |png_index: i32, title: &str, can_remove: bool, styles: &[RgbaImage; 4]| StampSectionItem {
        png_index,
        title: title.into(),
        can_remove,
        card_previews: ModelRc::new(VecModel::from(
            styles.iter().map(|img| rgba_to_slint_image(&composite_over_checkerboard(img))).collect::<Vec<_>>(),
        )),
        on_page_images: ModelRc::new(VecModel::from(
            styles.iter().map(rgba_to_slint_image).collect::<Vec<_>>(),
        )),
    };

    app.set_input_pdf_path("/home/alice/Documents/service-agreement.pdf".into());
    app.set_output_pdf_path("/home/alice/Documents/service-agreement_signed.pdf".into());
    app.set_input_pdf_crypto_summary("Unsigned PDF (1 page(s))".into());
    app.set_input_pdf_crypto_details("".into());
    app.set_input_pdf_is_signed(false);
    app.set_input_pdf_is_valid(false);
    app.set_input_pdf_has_error(false);

    app.set_key_labels(ModelRc::new(VecModel::from(vec![
        SharedString::from("None (Stamp only)"),
        SharedString::from("1. alice_ed25519"),
    ])));
    app.set_selected_key_index(1);
    app.set_signer_name(signer_name.into());
    app.set_detected_key_format("OpenSSH".into());
    app.set_detected_key_algo("ssh-ed25519".into());
    app.set_detected_key_fp(fp.into());
    app.set_key_is_valid(true);
    app.set_key_needs_passphrase(false);
    app.set_stamp_bg_opacity(85.0);

    app.set_stamp_sections(ModelRc::new(VecModel::from(vec![
        make_section(0, "alice_signature.png", true, &with_png_styles),
        make_section(1, "Metadata only (No PNG)", false, &no_png_styles),
    ])));
    app.set_selected_png_index(0);
    app.set_selected_stamp_style(0);

    app.set_pdf_page_preview_image(rgba_to_slint_image(&page_rgba));
    app.set_has_pdf_page_preview(true);
    app.set_page_width_pt(page_w_pt);
    app.set_page_height_pt(page_h_pt);
    app.set_preview_page_index(0);
    app.set_preview_page_count(page_count as i32);

    app.set_page_stamps(ModelRc::new(VecModel::from(vec![VisualStampItem {
        style_index: 0,
        x_pt: 325.0,
        y_pt: 170.0,
        w_pt: 210.0,
        h_pt: 72.0,
        img: rgba_to_slint_image(&with_png_styles[0]),
    }])));
    app.set_selected_stamp_index(0);

    app.set_output_pdf_status_summary("✓ Valid signature • Alice Martin <alice@example.com> • 1 page(s)".into());
    app.set_output_pdf_crypto_details(format!("Key: alice_ed25519 • OpenSSH (ssh-ed25519) • Fingerprint: {}", fp).into());
    app.set_output_pdf_file_exists(true);
    app.set_output_pdf_is_signed(true);
    app.set_output_pdf_key_valid(true);
    app.set_output_pdf_has_error(false);
    app.set_sign_action_succeeded(true);
    app.set_sign_status_error(false);

    app.show()?;

    let out_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("docs").join("screenshots");
    std::fs::create_dir_all(&out_dir)?;

    // 1. Main window screenshot
    render_window_to_png(&window, 1160, 820, &out_dir.join("main-window.png"))?;

    // 2. Key Manager modal screenshot
    app.set_show_key_popup(true);
    app.set_key_popup_mode(1);
    app.set_keygen_type_index(0);
    app.set_keygen_signer_comment(signer_name.into());
    app.set_keygen_priv_out_path("/home/alice/.ssh/alice_signing_ed25519".into());
    app.set_keygen_pub_out_path("/home/alice/.ssh/alice_signing_ed25519.pub".into());
    render_window_to_png(&window, 1160, 820, &out_dir.join("key-manager.png"))?;

    let _ = std::fs::remove_dir_all(&temp_dir);
    Ok(())
}
