use super::make_test_dir;
use crate::crypto::{generate_keypair, load_private_key_from_path, KeyGenKind};
use crate::pdf::{create_sample_pdf, sign_pdf_file, verify_pdf_file, StampPlacement};
use crate::stamp::{render_all_styles, StampData};
use image::RgbaImage;
use std::collections::HashMap;

#[test]
fn test_tamper_detection_and_security() -> anyhow::Result<()> {
    let temp_dir = make_test_dir("tamper")?;
    let input_pdf = temp_dir.join("input.pdf");
    create_sample_pdf(&input_pdf, 1)?;

    let priv_path = temp_dir.join("key");
    let pub_path = temp_dir.join("key.pub");
    let signed_pdf = temp_dir.join("signed.pdf");

    generate_keypair(KeyGenKind::OpenSshEd25519, "Tamper Tester", "pw", &priv_path, &pub_path)?;
    let bundle = load_private_key_from_path(&priv_path, "pw")?;
    let stamp_data = StampData {
        signer_name: "Tamper Tester".to_string(),
        timestamp: "2026-10-20 12:00:00 +00:00".to_string(),
        key_name: "key".to_string(),
        algorithm: bundle.metadata.algorithm.clone(),
        fingerprint: bundle.metadata.fingerprint.clone(),
        bg_opacity_percent: 50,
        has_signing_key: true,
    };
    let blank_png = RgbaImage::new(100, 40);
    let stamp_imgs = HashMap::from([(0, render_all_styles(Some(&blank_png), &stamp_data))]);

    sign_pdf_file(
        &input_pdf,
        &signed_pdf,
        &stamp_imgs,
        &[StampPlacement::default()],
        &HashMap::new(),
        &bundle,
        "key",
        "Tamper Tester",
        "2026-10-20 12:00:00 +00:00",
    )?;

    let orig_bytes = std::fs::read(&signed_pdf)?;
    assert!(verify_pdf_file(&signed_pdf)?.signature_valid);

    // 1. Tamper with PDF body content ("Sample Document" -> "Tamper Document")
    {
        let mut tampered = orig_bytes.clone();
        let pos = tampered.windows(b"Sample".len()).position(|w| w == b"Sample").expect("expected Sample text in PDF");
        tampered[pos..pos + 6].copy_from_slice(b"Tamper");
        let p = temp_dir.join("tampered_body.pdf");
        std::fs::write(&p, &tampered)?;
        let rep = verify_pdf_file(&p)?;
        assert!(rep.is_signed && !rep.signature_valid, "body tamper must fail");
    }

    // 2. Append trailing bytes after %%EOF (incremental update attack)
    {
        let mut appended = orig_bytes.clone();
        appended.extend_from_slice(b"\n% appended incremental update\n");
        let p = temp_dir.join("appended.pdf");
        std::fs::write(&p, &appended)?;
        let rep = verify_pdf_file(&p)?;
        assert!(rep.is_signed && !rep.signature_valid, "trailing bytes outside /ByteRange must fail");
    }

    // 3. Corrupt the CMS ECDSA signature bytes inside /Contents while leaving messageDigest intact
    {
        let mut corrupted = orig_bytes.clone();
        // Locate /Contents <...> hex block and flip a hex char in the CMS signature (just before OID_PDF_SLAPSTAMP_NATIVE_SIG)
        let native_oid_hex = b"06092B0601040183D45F01";
        let oid_pos = corrupted
            .windows(native_oid_hex.len())
            .position(|w| w == native_oid_hex)
            .expect("expected native signature OID in /Contents hex");
        // Flip a byte ~20 hex chars before unsignedAttrs (inside SignerInfo.signature)
        let target = oid_pos - 24;
        corrupted[target] = if corrupted[target] == b'0' { b'1' } else { b'0' };
        let p = temp_dir.join("corrupted_cms_sig.pdf");
        std::fs::write(&p, &corrupted)?;
        let rep = verify_pdf_file(&p)?;
        assert!(rep.is_signed && !rep.signature_valid, "corrupted CMS signature must fail cryptographic verification");
    }

    // 4. Strip OID_PDF_SLAPSTAMP_NATIVE_SIG from /Contents (keeping CMS signature valid!)
    {
        let mut stripped = orig_bytes.clone();
        let native_oid_hex = b"06092B0601040183D45F01";
        let oid_pos = stripped
            .windows(native_oid_hex.len())
            .position(|w| w == native_oid_hex)
            .expect("expected native signature OID in /Contents hex");
        // Change OID last byte from 01 -> 02 so OID_PDF_SLAPSTAMP_NATIVE_SIG is absent
        stripped[oid_pos + native_oid_hex.len() - 1] = b'2';
        let p = temp_dir.join("stripped_native_sig.pdf");
        std::fs::write(&p, &stripped)?;
        let rep = verify_pdf_file(&p)?;
        assert!(
            rep.is_signed && !rep.signature_valid,
            "stripping native signature attribute must fail when /PdfSlapStampMeta has PublicKey"
        );
    }

    let _ = std::fs::remove_dir_all(&temp_dir);
    Ok(())
}

#[test]
fn test_passphrase_validation() -> anyhow::Result<()> {
    let temp_dir = make_test_dir("passphrase")?;

    // OpenSSH wrong passphrase must fail
    let ssh_priv = temp_dir.join("ssh_k");
    let ssh_pub = temp_dir.join("ssh_k.pub");
    generate_keypair(KeyGenKind::OpenSshEd25519, "SSH", "goodpass", &ssh_priv, &ssh_pub)?;
    assert!(load_private_key_from_path(&ssh_priv, "wrongpass").is_err());
    assert!(load_private_key_from_path(&ssh_priv, "").is_err());

    // OpenPGP wrong/empty passphrase must fail immediately on load
    let pgp_priv = temp_dir.join("pgp_k");
    let pgp_pub = temp_dir.join("pgp_k.pub");
    generate_keypair(KeyGenKind::OpenPgpEd25519, "PGP", "goodpgp", &pgp_priv, &pgp_pub)?;
    assert!(load_private_key_from_path(&pgp_priv, "wrongpgp").is_err());
    assert!(load_private_key_from_path(&pgp_priv, "").is_err());

    // PEM key generation must reject non-empty passphrase instead of silently writing plaintext
    assert!(generate_keypair(KeyGenKind::PemEd25519, "PEM", "should_fail", &temp_dir.join("pem_ed"), &temp_dir.join("pem_ed.pub")).is_err());
    assert!(generate_keypair(KeyGenKind::PemRsa2048, "PEM", "should_fail", &temp_dir.join("pem_rsa"), &temp_dir.join("pem_rsa.pub")).is_err());

    let _ = std::fs::remove_dir_all(&temp_dir);
    Ok(())
}
