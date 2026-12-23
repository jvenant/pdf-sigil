use std::fs;
use std::path::{Path, PathBuf};

use crate::AppWindow;

#[derive(Debug, Clone)]
pub struct AppSettings {
    pub private_key_paths: Vec<String>,
    pub selected_key_index: i32,
    pub signature_png_paths: Vec<String>,
    pub selected_png_index: i32,
    pub signer_name: String,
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
            private_key_paths: Vec::new(),
            selected_key_index: 0,
            signature_png_paths: Vec::new(),
            selected_png_index: 0,
            signer_name: String::new(),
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
                return PathBuf::from(appdata).join("pdf-sigil").join("settings.conf");
            }
        }

        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
            if !xdg.is_empty() {
                return PathBuf::from(xdg).join("pdf-sigil").join("settings.conf");
            }
        }

        if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
            return PathBuf::from(home)
                .join(".config")
                .join("pdf-sigil")
                .join("settings.conf");
        }

        PathBuf::from(".pdf-sigil-settings.conf")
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

        let mut legacy_active_png = String::new();
        let mut has_explicit_png_index = false;
        let mut legacy_active_key = String::new();
        let mut has_explicit_key_index = false;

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
                "private_key_path" => {
                    if !val.is_empty() {
                        legacy_active_key = val.to_string();
                        if !settings.private_key_paths.contains(&legacy_active_key) {
                            settings.private_key_paths.push(legacy_active_key.clone());
                        }
                    }
                }
                "private_key_item" => {
                    if !val.is_empty() && !settings.private_key_paths.contains(&val.to_string()) {
                        settings.private_key_paths.push(val.to_string());
                    }
                }
                "selected_key_index" => {
                    if let Ok(v) = val.parse::<i32>() {
                        settings.selected_key_index = v.max(0);
                        has_explicit_key_index = true;
                    }
                }
                "signature_png_path" => {
                    if !val.is_empty() {
                        legacy_active_png = val.to_string();
                        if !settings.signature_png_paths.contains(&legacy_active_png) {
                            settings.signature_png_paths.push(legacy_active_png.clone());
                        }
                    }
                }
                "signature_png_item" => {
                    if !val.is_empty() && !settings.signature_png_paths.contains(&val.to_string()) {
                        settings.signature_png_paths.push(val.to_string());
                    }
                }
                "selected_png_index" => {
                    if let Ok(v) = val.parse::<i32>() {
                        settings.selected_png_index = v.max(0);
                        has_explicit_png_index = true;
                    }
                }
                "signer_name" => settings.signer_name = val.to_string(),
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

        if !has_explicit_key_index && !legacy_active_key.is_empty() {
            if let Some(pos) = settings
                .private_key_paths
                .iter()
                .position(|p| p == &legacy_active_key)
            {
                settings.selected_key_index = (pos + 1) as i32;
            }
        }
        let max_k = settings.private_key_paths.len() as i32;
        settings.selected_key_index = settings.selected_key_index.clamp(0, max_k);

        if !has_explicit_png_index && !legacy_active_png.is_empty() {
            if let Some(pos) = settings
                .signature_png_paths
                .iter()
                .position(|p| p == &legacy_active_png)
            {
                settings.selected_png_index = (pos + 1) as i32;
            }
        }

        let max_idx = settings.signature_png_paths.len() as i32;
        settings.selected_png_index = settings.selected_png_index.clamp(0, max_idx);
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
            "# pdf-sigil persistent user settings\n\
             selected_key_index={}\n\
             selected_png_index={}\n\
             signer_name={}\n\
             stamp_bg_opacity={:.0}\n\
             keygen_type_index={}\n\
             keygen_signer_comment={}\n\
             keygen_priv_out_path={}\n\
             keygen_pub_out_path={}\n",
            self.selected_key_index.max(0),
            self.selected_png_index.max(0),
            sanitize(&self.signer_name),
            self.stamp_bg_opacity,
            self.keygen_type_index,
            sanitize(&self.keygen_signer_comment),
            sanitize(&self.keygen_priv_out_path),
            sanitize(&self.keygen_pub_out_path),
        );

        for key_item in &self.private_key_paths {
            let clean = sanitize(key_item);
            if !clean.trim().is_empty() {
                body.push_str(&format!("private_key_item={}\n", clean.trim()));
            }
        }

        for png_item in &self.signature_png_paths {
            let clean = sanitize(png_item);
            if !clean.trim().is_empty() {
                body.push_str(&format!("signature_png_item={}\n", clean.trim()));
            }
        }

        fs::write(path, body)
    }

    pub fn apply_to_ui(&self, app: &AppWindow) {
        // Intentionally leave input_pdf_path and output_pdf_path empty on start.
        // selected_key_index is applied by sync_key_labels_to_ui after key_labels is populated.
        app.set_input_pdf_path("".into());
        app.set_output_pdf_path("".into());
        app.set_selected_png_index(self.selected_png_index);
        app.set_signer_name(self.signer_name.as_str().into());
        app.set_stamp_bg_opacity(self.stamp_bg_opacity);
        app.set_keygen_type_index(self.keygen_type_index);
        app.set_keygen_signer_comment(self.keygen_signer_comment.as_str().into());
        app.set_keygen_priv_out_path(self.keygen_priv_out_path.as_str().into());
        app.set_keygen_pub_out_path(self.keygen_pub_out_path.as_str().into());
    }

    pub fn capture_from_ui(app: &AppWindow) -> Self {
        let private_key_paths = crate::get_saved_private_key_paths();
        let signature_png_paths = crate::get_saved_signature_png_paths();
        Self {
            private_key_paths,
            selected_key_index: app.get_selected_key_index().max(0),
            signature_png_paths,
            selected_png_index: app.get_selected_png_index().max(0),
            signer_name: crate::get_manual_signer_name(),
            stamp_bg_opacity: app.get_stamp_bg_opacity(),
            keygen_type_index: app.get_keygen_type_index(),
            keygen_signer_comment: app.get_keygen_signer_comment().to_string(),
            keygen_priv_out_path: app.get_keygen_priv_out_path().to_string(),
            keygen_pub_out_path: app.get_keygen_pub_out_path().to_string(),
        }
    }
}
