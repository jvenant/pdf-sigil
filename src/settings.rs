use std::fs;
use std::path::{Path, PathBuf};

use crate::AppWindow;

#[derive(Debug, Clone)]
pub struct AppSettings {
    pub input_pdf_path: String,
    pub output_pdf_path: String,
    pub private_key_path: String,
    pub signature_png_path: String,
    pub signature_png_paths: Vec<String>,
    pub signer_name: String,
    pub placement_preset_index: i32,
    pub stamp_width_pt: String,
    pub stamp_height_pt: String,
    pub stamp_margin_pt: String,
    pub stamp_custom_x_pt: String,
    pub stamp_custom_y_pt: String,
    pub stamp_bg_opacity: f32,
    pub keygen_type_index: i32,
    pub keygen_signer_comment: String,
    pub keygen_priv_out_path: String,
    pub keygen_pub_out_path: String,
}

impl Default for AppSettings {
    fn default() -> Self {
        let (priv_default, pub_default) = std::env::current_dir()
            .map(|cwd| {
                (
                    cwd.join("signing_key_ed25519")
                        .to_string_lossy()
                        .to_string(),
                    cwd.join("signing_key_ed25519.pub")
                        .to_string_lossy()
                        .to_string(),
                )
            })
            .unwrap_or_default();

        Self {
            input_pdf_path: String::new(),
            output_pdf_path: String::new(),
            private_key_path: String::new(),
            signature_png_path: String::new(),
            signature_png_paths: Vec::new(),
            signer_name: String::new(),
            placement_preset_index: 0,
            stamp_width_pt: "210".to_string(),
            stamp_height_pt: "72".to_string(),
            stamp_margin_pt: "24".to_string(),
            stamp_custom_x_pt: "360".to_string(),
            stamp_custom_y_pt: "24".to_string(),
            stamp_bg_opacity: 85.0,
            keygen_type_index: 0,
            keygen_signer_comment: "Alice Martin <alice@example.com>".to_string(),
            keygen_priv_out_path: priv_default,
            keygen_pub_out_path: pub_default,
        }
    }
}

impl AppSettings {
    pub fn config_file_path() -> PathBuf {
        #[cfg(target_os = "windows")]
        {
            if let Some(appdata) = std::env::var_os("APPDATA") {
                return PathBuf::from(appdata).join("pdf-sign").join("settings.conf");
            }
        }

        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
            if !xdg.is_empty() {
                return PathBuf::from(xdg).join("pdf-sign").join("settings.conf");
            }
        }

        if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
            return PathBuf::from(home)
                .join(".config")
                .join("pdf-sign")
                .join("settings.conf");
        }

        PathBuf::from(".pdf-sign-settings.conf")
    }

    pub fn load() -> Self {
        let path = Self::config_file_path();
        Self::load_from_path(&path)
    }

    pub fn load_from_path(path: &Path) -> Self {
        let mut settings = Self::default();
        let Ok(content) = fs::read_to_string(path) else {
            return settings;
        };

        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let Some((key, val)) = trimmed.split_once('=') else {
                continue;
            };
            let key = key.trim();
            let val = val.trim();

            match key {
                "input_pdf_path" => settings.input_pdf_path = val.to_string(),
                "output_pdf_path" => settings.output_pdf_path = val.to_string(),
                "private_key_path" => settings.private_key_path = val.to_string(),
                "signature_png_path" => {
                    settings.signature_png_path = val.to_string();
                    if !val.is_empty() && !settings.signature_png_paths.contains(&val.to_string()) {
                        settings.signature_png_paths.push(val.to_string());
                    }
                }
                "signature_png_item" => {
                    if !val.is_empty() && !settings.signature_png_paths.contains(&val.to_string()) {
                        settings.signature_png_paths.push(val.to_string());
                    }
                }
                "signer_name" => settings.signer_name = val.to_string(),
                "placement_preset_index" => {
                    if let Ok(v) = val.parse::<i32>() {
                        settings.placement_preset_index = v.clamp(0, 4);
                    }
                }
                "stamp_width_pt" => {
                    if !val.is_empty() {
                        settings.stamp_width_pt = val.to_string();
                    }
                }
                "stamp_height_pt" => {
                    if !val.is_empty() {
                        settings.stamp_height_pt = val.to_string();
                    }
                }
                "stamp_margin_pt" => {
                    if !val.is_empty() {
                        settings.stamp_margin_pt = val.to_string();
                    }
                }
                "stamp_custom_x_pt" => {
                    if !val.is_empty() {
                        settings.stamp_custom_x_pt = val.to_string();
                    }
                }
                "stamp_custom_y_pt" => {
                    if !val.is_empty() {
                        settings.stamp_custom_y_pt = val.to_string();
                    }
                }
                "stamp_bg_opacity" => {
                    if let Ok(v) = val.parse::<f32>() {
                        settings.stamp_bg_opacity = v.clamp(0.0, 100.0);
                    }
                }
                "keygen_type_index" => {
                    if let Ok(v) = val.parse::<i32>() {
                        settings.keygen_type_index = v.clamp(0, 3);
                    }
                }
                "keygen_signer_comment" => settings.keygen_signer_comment = val.to_string(),
                "keygen_priv_out_path" => {
                    if !val.is_empty() {
                        settings.keygen_priv_out_path = val.to_string();
                    }
                }
                "keygen_pub_out_path" => {
                    if !val.is_empty() {
                        settings.keygen_pub_out_path = val.to_string();
                    }
                }
                _ => {}
            }
        }

        settings
    }

    pub fn save(&self) {
        let path = Self::config_file_path();
        let _ = self.save_to_path(&path);
    }

    pub fn save_to_path(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let sanitize = |s: &str| s.replace(['\r', '\n'], " ");

        let mut body = format!(
            "# pdf-sign persistent user settings\n\
             input_pdf_path={}\n\
             output_pdf_path={}\n\
             private_key_path={}\n\
             signature_png_path={}\n\
             signer_name={}\n\
             stamp_bg_opacity={:.0}\n\
             keygen_type_index={}\n\
             keygen_signer_comment={}\n\
             keygen_priv_out_path={}\n\
             keygen_pub_out_path={}\n",
            sanitize(&self.input_pdf_path),
            sanitize(&self.output_pdf_path),
            sanitize(&self.private_key_path),
            sanitize(&self.signature_png_path),
            sanitize(&self.signer_name),
            self.stamp_bg_opacity,
            self.keygen_type_index,
            sanitize(&self.keygen_signer_comment),
            sanitize(&self.keygen_priv_out_path),
            sanitize(&self.keygen_pub_out_path),
        );

        for png_item in &self.signature_png_paths {
            let clean = sanitize(png_item);
            if !clean.trim().is_empty() {
                body.push_str(&format!("signature_png_item={}\n", clean.trim()));
            }
        }

        fs::write(path, body)
    }

    pub fn apply_to_ui(&self, app: &AppWindow) {
        app.set_input_pdf_path(self.input_pdf_path.as_str().into());
        app.set_output_pdf_path(self.output_pdf_path.as_str().into());
        app.set_private_key_path(self.private_key_path.as_str().into());
        app.set_signature_png_path(self.signature_png_path.as_str().into());
        app.set_signer_name(self.signer_name.as_str().into());
        app.set_placement_preset_index(0);
        app.set_stamp_width_pt("210".into());
        app.set_stamp_height_pt("72".into());
        app.set_stamp_margin_pt("24".into());
        app.set_stamp_custom_x_pt("360".into());
        app.set_stamp_custom_y_pt("24".into());
        app.set_stamp_bg_opacity(self.stamp_bg_opacity);
        app.set_keygen_type_index(self.keygen_type_index);
        app.set_keygen_signer_comment(self.keygen_signer_comment.as_str().into());
        app.set_keygen_priv_out_path(self.keygen_priv_out_path.as_str().into());
        app.set_keygen_pub_out_path(self.keygen_pub_out_path.as_str().into());
    }

    pub fn capture_from_ui(app: &AppWindow) -> Self {
        let signature_png_paths = crate::get_saved_signature_png_paths();
        Self {
            input_pdf_path: app.get_input_pdf_path().to_string(),
            output_pdf_path: app.get_output_pdf_path().to_string(),
            private_key_path: app.get_private_key_path().to_string(),
            signature_png_path: app.get_signature_png_path().to_string(),
            signature_png_paths,
            signer_name: app.get_signer_name().to_string(),
            placement_preset_index: app.get_placement_preset_index(),
            stamp_width_pt: app.get_stamp_width_pt().to_string(),
            stamp_height_pt: app.get_stamp_height_pt().to_string(),
            stamp_margin_pt: app.get_stamp_margin_pt().to_string(),
            stamp_custom_x_pt: app.get_stamp_custom_x_pt().to_string(),
            stamp_custom_y_pt: app.get_stamp_custom_y_pt().to_string(),
            stamp_bg_opacity: app.get_stamp_bg_opacity(),
            keygen_type_index: app.get_keygen_type_index(),
            keygen_signer_comment: app.get_keygen_signer_comment().to_string(),
            keygen_priv_out_path: app.get_keygen_priv_out_path().to_string(),
            keygen_pub_out_path: app.get_keygen_pub_out_path().to_string(),
        }
    }
}
