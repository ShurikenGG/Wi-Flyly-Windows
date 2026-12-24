use crate::config::AppConfig;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::sync::RwLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub id: String,
    pub direction: String, // "sent" | "received"
    pub peer_name: String,
    pub file_name: String,
    pub saved_path: String,
    pub size: u64,
    pub timestamp_ms: u64,
    pub success: bool,
}

pub struct HistoryStore {
    entries: RwLock<Vec<HistoryEntry>>,
}

impl HistoryStore {
    pub fn load() -> Self {
        let path = Self::file_path();
        let entries = fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<HistoryEntry>>(&s).ok())
            .unwrap_or_default();
        Self {
            entries: RwLock::new(entries),
        }
    }

    fn file_path() -> PathBuf {
        AppConfig::data_dir().join("history.json")
    }

    pub fn record(&self, entry: HistoryEntry) {
        let mut list = self.entries.write().unwrap();
        list.insert(0, entry);
        if list.len() > 250 {
            list.truncate(250);
        }
        if let Ok(json) = serde_json::to_string_pretty(&*list) {
            let _ = fs::write(Self::file_path(), json);
        }
    }

    pub fn list(&self) -> Vec<HistoryEntry> {
        self.entries.read().unwrap().clone()
    }

    pub fn clear(&self) {
        let mut list = self.entries.write().unwrap();
        list.clear();
        let _ = fs::write(Self::file_path(), "[]");
    }
}
