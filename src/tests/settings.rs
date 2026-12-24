use super::make_test_dir;
use crate::settings::AppSettings;

#[test]
fn test_settings_round_trip() -> anyhow::Result<()> {
    let temp_dir = make_test_dir("settings")?;
    let conf = temp_dir.join("settings.conf");
    let s = AppSettings {
        private_key_paths: vec!["/tmp/id_ed25519".to_string(), "/tmp/rsa_key.pem".to_string()],
        selected_key_index: 2,
        signature_png_paths: vec!["/tmp/sig1.png".to_string(), "/tmp/sig2.png".to_string()],
        selected_png_index: 2,
        signer_name: "Alice".to_string(),
        stamp_bg_opacity: 42.0,
        ..AppSettings::default()
    };
    s.save_to_path(&conf)?;

    let loaded = AppSettings::load_from_path(&conf);
    assert_eq!(loaded.private_key_paths, vec!["/tmp/id_ed25519", "/tmp/rsa_key.pem"]);
    assert_eq!(loaded.selected_key_index, 2);
    assert_eq!(loaded.signature_png_paths, vec!["/tmp/sig1.png", "/tmp/sig2.png"]);
    assert_eq!(loaded.selected_png_index, 2);
    assert_eq!(loaded.signer_name, "Alice");
    assert!((loaded.stamp_bg_opacity - 42.0).abs() < 0.01);

    // Index 0 ("None (Stamp only)") persists cleanly even when keys are saved
    let s_none = AppSettings { selected_key_index: 0, ..s };
    s_none.save_to_path(&conf)?;
    let loaded_none = AppSettings::load_from_path(&conf);
    assert_eq!(loaded_none.selected_key_index, 0);
    assert_eq!(loaded_none.private_key_paths.len(), 2);

    let _ = std::fs::remove_dir_all(&temp_dir);
    Ok(())
}
