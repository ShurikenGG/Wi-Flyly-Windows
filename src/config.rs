use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedPeer {
    pub id: String,
    pub name: String,
    pub os: String,
    pub added_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub device_name: String,
    pub download_dir: PathBuf,
    pub auto_sort: bool,
    pub clipboard_auto_sync: bool,
    pub discoverable: bool,
    pub dark_theme: bool,
    pub trusted_peers: HashMap<String, TrustedPeer>,
}

impl Default for AppConfig {
    fn default() -> Self {
        let host = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Windows PC".to_string());
        let downloads = dirs::download_dir()
            .unwrap_or_else(|| PathBuf::from("C:\\Users\\Public\\Downloads"))
            .join("Wi-Flyly");

        Self {
            device_name: host,
            download_dir: downloads,
            auto_sort: true,
            clipboard_auto_sync: false,
            discoverable: true,
            dark_theme: true,
            trusted_peers: HashMap::new(),
        }
    }
}

impl AppConfig {
    pub fn data_dir() -> PathBuf {
        let base = dirs::data_local_dir().unwrap_or_else(|| PathBuf::from("."));
        let dir = base.join("Wi-Flyly");
        let _ = fs::create_dir_all(&dir);
        dir
    }

    pub fn config_path() -> PathBuf {
        Self::data_dir().join("config.json")
    }

    pub fn load() -> Self {
        let path = Self::config_path();
        if let Ok(raw) = fs::read_to_string(&path) {
            if let Ok(cfg) = serde_json::from_str::<AppConfig>(&raw) {
                return cfg;
            }
        }
        let cfg = Self::default();
        let _ = cfg.save();
        cfg
    }

    pub fn save(&self) -> std::io::Result<()> {
        let _ = fs::create_dir_all(&self.download_dir);
        let json = serde_json::to_string_pretty(self)?;
        fs::write(Self::config_path(), json)
    }

    pub fn is_trusted(&self, peer_id: &str) -> bool {
        self.trusted_peers.contains_key(peer_id)
    }
}
