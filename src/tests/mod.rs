mod screenshots;
mod security;
mod settings;
mod signing;

use std::path::PathBuf;

pub(super) fn make_test_dir(name: &str) -> anyhow::Result<PathBuf> {
    let dir = std::env::temp_dir().join(format!("pdf_slapstamp_test_{}", name));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}
