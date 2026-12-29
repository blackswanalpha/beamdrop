//! Persistent user settings (laptop name, download folder, update checks).

use crate::protocol::{clean_name, normalize_device_name};
use directories::{BaseDirs, UserDirs};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Settings {
    pub device_name: String,
    pub download_dir: PathBuf,
    /// Look for new versions on GitHub in the background.
    pub check_updates: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            device_name: default_device_name(),
            download_dir: default_download_dir(),
            check_updates: true,
        }
    }
}

impl Settings {
    /// Load settings from disk. Missing or malformed files fall back to safe defaults.
    pub fn load(path: &Path) -> Self {
        let Ok(text) = fs::read_to_string(path) else {
            return Self::default();
        };
        let Ok(mut settings) = serde_json::from_str::<Settings>(&text) else {
            return Self::default();
        };
        settings.device_name = normalize_device_name(&settings.device_name)
            .unwrap_or_else(|_| default_device_name());
        // A relative folder would depend on where BeamDrop was started from.
        if !settings.download_dir.is_absolute() {
            settings.download_dir = default_download_dir();
        }
        settings
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Could not create the settings folder: {e}"))?;
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("Could not encode settings: {e}"))?;
        // Replace the file in one step: a crash or a full disk halfway through
        // must not cost the settings that were already there.
        let new = path.with_extension("json.new");
        fs::write(&new, json)
            .and_then(|()| fs::rename(&new, path))
            .map_err(|e| format!("Could not save settings: {e}"))
    }
}

pub fn default_device_name() -> String {
    let raw = hostname::get()
        .ok()
        .and_then(|name| name.into_string().ok())
        .unwrap_or_else(|| "My Device".to_string());
    // Many host names contain the full model name and are too long.
    let short: String = clean_name(&raw).chars().take(32).collect();
    normalize_device_name(&short).unwrap_or_else(|_| "My Device".to_string())
}

pub fn default_download_dir() -> PathBuf {
    if let Some(dirs) = UserDirs::new() {
        if let Some(downloads) = dirs.download_dir() {
            return downloads.join("BeamDrop");
        }
    }
    BaseDirs::new()
        .map(|dirs| dirs.home_dir().join("Downloads").join("BeamDrop"))
        .unwrap_or_else(|| PathBuf::from("BeamDrop Downloads"))
}

/// `%APPDATA%\BeamDrop\settings.json` on Windows, `~/.config/BeamDrop/settings.json` on Linux,
/// and `~/Library/Application Support/BeamDrop/settings.json` on macOS.
pub fn settings_path() -> Option<PathBuf> {
    BaseDirs::new().map(|dirs| dirs.config_dir().join("BeamDrop").join("settings.json"))
}

pub fn load_settings() -> Settings {
    settings_path()
        .map(|path| Settings::load(&path))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_settings_fall_back_to_defaults() {
        let dir = std::env::temp_dir().join(format!("beamdrop-config-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("settings.json");
        fs::write(&path, "{ not valid json").unwrap();
        let settings = Settings::load(&path);
        assert!(!settings.device_name.is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn settings_from_before_updates_existed_keep_their_values() {
        let old = r#"{"device_name":"Studio Laptop","download_dir":"C:/in"}"#;
        let settings: Settings = serde_json::from_str(old).unwrap();
        assert_eq!(settings.device_name, "Studio Laptop");
        assert!(settings.check_updates);
    }

    #[test]
    fn settings_round_trip() {
        let dir = std::env::temp_dir().join(format!("beamdrop-config-test-{}", uuid::Uuid::new_v4()));
        let path = dir.join("nested").join("settings.json");
        let original = Settings {
            device_name: "Studio Laptop".into(),
            download_dir: dir.join("incoming"),
            check_updates: false,
        };
        original.save(&path).unwrap();
        let loaded = Settings::load(&path);
        assert_eq!(loaded, original);
        fs::remove_dir_all(dir).unwrap();
    }
}
