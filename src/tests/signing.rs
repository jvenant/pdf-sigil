use super::make_test_dir;
use crate::crypto::{generate_keypair, load_private_key_from_path, KeyGenKind};
use crate::pdf::{
    create_sample_pdf, get_first_page_dimensions, render_pdf_page_preview, sign_pdf_file,
    stamp_pdf_file, verify_pdf_file, StampPlacement,
};
use crate::stamp::{load_handwritten_png, render_all_styles, StampData, StampStyle};
use image::{Rgba, RgbaImage};
use lopdf::{Document, Object};
use std::collections::HashMap;
use std::path::Path;

#[test]
fn test_end_to_end_sign_and_verify_all_key_types() -> anyhow::Result<()> {
    let temp_dir = make_test_dir("e2e")?;

    // 1. Create a 3-page sample PDF
    let input_pdf = temp_dir.join("sample_3pages.pdf");
    create_sample_pdf(&input_pdf, 3)?;

    // 2. Create a handmade signature PNG
    let sig_png_path = temp_dir.join("handwritten.png");
    let mut sig_img = RgbaImage::new(240, 90);
    for x in 20..220 {
        let y = 45 + (((x as f32) * 0.1).sin() * 20.0) as u32;
        sig_img.put_pixel(x, y, Rgba([10, 30, 140, 255]));
        sig_img.put_pixel(x, y + 1, Rgba([10, 30, 140, 255]));
    }
    sig_img.save(&sig_png_path)?;
    let loaded_png = load_handwritten_png(&sig_png_path)?;

    let test_cases = [
        (KeyGenKind::OpenSshEd25519, "ssh_ed25519", "secret123"),
        (KeyGenKind::PemEd25519, "pem_ed25519", ""),
        (KeyGenKind::PemRsa2048, "pem_rsa", ""),
        (KeyGenKind::OpenPgpEd25519, "pgp_ed25519", "pgpsecret"),
    ];

    for (kind, prefix, pass) in test_cases {
        let priv_path = temp_dir.join(format!("{}_priv", prefix));
        let pub_path = temp_dir.join(format!("{}_pub", prefix));
        let signed_pdf = temp_dir.join(format!("{}_signed.pdf", prefix));

        let meta = generate_keypair(kind, "José Signer <signer@example.org>", pass, &priv_path, &pub_path)?;
        assert!(!meta.fingerprint.is_empty());

        let bundle = load_private_key_from_path(&priv_path, pass)?;
        let timestamp = "2026-10-20 17:15:00 +01:00";
        let kname = format!("{}_priv", prefix);
        let stamp_data = StampData {
            signer_name: bundle.metadata.signer_identity.clone(),
            timestamp: timestamp.to_string(),
            key_name: kname.clone(),
            algorithm: bundle.metadata.algorithm.clone(),
            fingerprint: bundle.metadata.fingerprint.clone(),
            bg_opacity_percent: 30,
            has_signing_key: true,
        };
        let stamp_imgs = HashMap::from([(0, render_all_styles(Some(&loaded_png), &stamp_data))]);

        let sign_report = sign_pdf_file(
            &input_pdf,
            &signed_pdf,
            &stamp_imgs,
            &[StampPlacement::default()],
            &HashMap::new(),
            &bundle,
            &kname,
            &bundle.metadata.signer_identity,
            timestamp,
        )?;
        assert!(sign_report.signature_valid);
        assert_eq!(sign_report.page_count, 3);
        assert_eq!(sign_report.key_name, kname);

        // Verify signed PDF
        let verify_report = verify_pdf_file(&signed_pdf)?;
        assert!(
            verify_report.is_signed && verify_report.signature_valid,
            "Verification failed for {:?}: {}",
            kind,
            verify_report.status_summary
        );
        assert_eq!(verify_report.page_count, 3);
        assert_eq!(verify_report.key_name, kname);

        // Also verify with external Poppler `pdfsig` tool if available
        if Path::new("/usr/bin/pdfsig").exists() {
            let output = std::process::Command::new("/usr/bin/pdfsig").arg("-nocert").arg(&signed_pdf).output()?;
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            println!("pdfsig output for {:?}:\n{}{}", kind, stdout, stderr);
            assert!(
                stdout.contains("Signature is Valid."),
                "pdfsig did not report valid signature for {:?}:\nSTDOUT:\n{}\nSTDERR:\n{}",
                kind,
                stdout,
                stderr
            );
        }
    }

    let _ = std::fs::remove_dir_all(&temp_dir);
    Ok(())
}

#[test]
fn test_rotated_and_cropped_pdf_stamping() -> anyhow::Result<()> {
    let temp_dir = make_test_dir("rotated")?;
    let input_pdf = temp_dir.join("rotated.pdf");
    create_sample_pdf(&input_pdf, 1)?;

    // Add /Rotate 90 and /CropBox [10 20 500 700] to page 1
    let mut doc = Document::load(&input_pdf)?;
    let first_page_id = *doc.get_pages().values().next().unwrap();
    let page_dict = doc.get_object_mut(first_page_id)?.as_dict_mut()?;
    page_dict.set("Rotate", Object::Integer(90));
    page_dict.set("CropBox", Object::Array(vec![10.into(), 20.into(), 500.into(), 700.into()]));
    doc.save(&input_pdf)?;

    // Visual dimensions must swap CropBox width (490) and height (680) due to /Rotate 90
    let (vis_w, vis_h) = get_first_page_dimensions(&input_pdf).expect("dimensions");
    assert!((vis_w - 680.0).abs() < 0.1);
    assert!((vis_h - 490.0).abs() < 0.1);

    let priv_path = temp_dir.join("rot_key");
    let pub_path = temp_dir.join("rot_key.pub");
    generate_keypair(KeyGenKind::PemEd25519, "Rot", "", &priv_path, &pub_path)?;
    let bundle = load_private_key_from_path(&priv_path, "")?;
    let stamp_data = StampData {
        signer_name: "Rot".to_string(),
        timestamp: "2026-10-20 12:00:00 +00:00".to_string(),
        key_name: "rot_key".to_string(),
        algorithm: bundle.metadata.algorithm.clone(),
        fingerprint: bundle.metadata.fingerprint.clone(),
        bg_opacity_percent: 80,
        has_signing_key: true,
    };
    let blank_png = RgbaImage::new(100, 40);
    let stamp_imgs = HashMap::from([(0, render_all_styles(Some(&blank_png), &stamp_data))]);

    let signed_pdf = temp_dir.join("rotated_signed.pdf");
    let rep = sign_pdf_file(
        &input_pdf,
        &signed_pdf,
        &stamp_imgs,
        &[StampPlacement::default()],
        &HashMap::new(),
        &bundle,
        "rot_key",
        "Rot",
        "2026-10-20 12:00:00 +00:00",
    )?;
    assert!(rep.signature_valid);
    assert!(verify_pdf_file(&signed_pdf)?.signature_valid);

    let _ = std::fs::remove_dir_all(&temp_dir);
    Ok(())
}

#[test]
fn test_stamp_only_without_key() -> anyhow::Result<()> {
    let temp_dir = make_test_dir("stamp_only")?;
    let input_pdf = temp_dir.join("sample_3pages.pdf");
    create_sample_pdf(&input_pdf, 3)?;

    let mut sig_img = RgbaImage::new(200, 70);
    for x in 15..185 {
        sig_img.put_pixel(x, 35, Rgba([15, 35, 130, 255]));
    }

    // Render all 4 styles without a cryptographic signing key (both with and without signer name)
    for signer in ["", "Jane Doe"] {
        let stamp_data = StampData {
            signer_name: signer.to_string(),
            timestamp: "2026-12-22 16:00:00 +00:00".to_string(),
            key_name: String::new(),
            algorithm: String::new(),
            fingerprint: String::new(),
            bg_opacity_percent: 60,
            has_signing_key: false,
        };
        let imgs = render_all_styles(Some(&sig_img), &stamp_data);
        for img in &imgs {
            assert!(img.width() > 0 && img.height() > 0);
        }
    }

    let stamp_data = StampData {
        signer_name: "Jane Doe".to_string(),
        timestamp: "2026-12-22 16:00:00 +00:00".to_string(),
        key_name: String::new(),
        algorithm: String::new(),
        fingerprint: String::new(),
        bg_opacity_percent: 40,
        has_signing_key: false,
    };
    let stamp_imgs = HashMap::from([(0, render_all_styles(Some(&sig_img), &stamp_data))]);
    let stamped_pdf = temp_dir.join("sample_stamped.pdf");

    // Stamping with 0 placed stamps and no key must return an error
    assert!(stamp_pdf_file(&input_pdf, &stamped_pdf, &stamp_imgs, &[], &HashMap::new()).is_err());

    // Stamping with a placed stamp succeeds and produces an unsigned stamped PDF
    let rep = stamp_pdf_file(
        &input_pdf,
        &stamped_pdf,
        &stamp_imgs,
        &[StampPlacement {
            style: StampStyle::SignatureOnly,
            ..StampPlacement::default()
        }],
        &HashMap::new(),
    )?;
    assert!(!rep.is_signed);
    assert!(!rep.signature_valid);
    assert_eq!(rep.page_count, 3);

    // Verify the output PDF is valid, has 3 pages, has no /Sig or /PdfSlapStampMeta, and has embedded stamp XObjects
    let verify_rep = verify_pdf_file(&stamped_pdf)?;
    assert!(!verify_rep.is_encrypted);
    assert!(!verify_rep.is_signed);
    assert!(!verify_rep.signature_valid);
    assert_eq!(verify_rep.page_count, 3);

    let doc = Document::load(&stamped_pdf)?;
    let root_id = doc.trailer.get(b"Root")?.as_reference()?;
    let root_dict = doc.get_object(root_id)?.as_dict()?;
    assert!(!root_dict.has(b"PdfSlapStampMeta"));
    assert!(!root_dict.has(b"AcroForm"));

    let first_page_id = *doc.get_pages().values().next().unwrap();
    let page_dict = doc.get_object(first_page_id)?.as_dict()?;
    let res_obj = page_dict.get(b"Resources")?;
    let res_dict = match res_obj {
        Object::Reference(id) => doc.get_object(*id)?.as_dict()?,
        Object::Dictionary(d) => d,
        _ => panic!("expected Resources dict"),
    };
    let xobjs = match res_dict.get(b"XObject")? {
        Object::Reference(id) => doc.get_object(*id)?.as_dict()?,
        Object::Dictionary(d) => d,
        _ => panic!("expected XObject dict"),
    };
    assert!(xobjs.has(b"SigStampImg_0_2"));

    // Confirm hayro can render the stamped PDF page cleanly
    let preview = render_pdf_page_preview(&stamped_pdf, 0);
    assert!(preview.is_some());

    let _ = std::fs::remove_dir_all(&temp_dir);
    Ok(())
}
