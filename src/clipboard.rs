use crate::protocol::ClipboardPayload;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_CLIPBOARD_BYTES: usize = 256 * 1024;

pub struct ClipboardGuard {
    recent_ids: RwLock<VecDeque<String>>,
    last_seen: RwLock<String>,
}

impl Default for ClipboardGuard {
    fn default() -> Self {
        Self {
            recent_ids: RwLock::new(VecDeque::with_capacity(32)),
            last_seen: RwLock::new(String::new()),
        }
    }
}

impl ClipboardGuard {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn accept_incoming(&self, payload: &ClipboardPayload) -> Result<bool, String> {
        if payload.text.len() > MAX_CLIPBOARD_BYTES {
            return Err("Clipboard text exceeds 256 KiB limit".into());
        }
        {
            let mut ids = self.recent_ids.write().unwrap();
            if ids.contains(&payload.id) {
                return Ok(false); // Already handled
            }
            push_bounded(&mut ids, payload.id.clone(), 32);
        }
        // Remember it so that auto-sync does not send it straight back.
        self.changed(&payload.text);

        write_system_text(&payload.text)?;
        Ok(true)
    }

    /// Records the text and reports whether it differs from the last one seen.
    pub fn changed(&self, text: &str) -> bool {
        let hash = hash_text(text);
        let mut last = self.last_seen.write().unwrap();
        if *last == hash {
            return false;
        }
        *last = hash;
        true
    }

    /// Text typed into the web portal goes straight to this PC's clipboard.
    pub fn set_from_web(&self, text: &str) -> Result<(), String> {
        if text.len() > MAX_CLIPBOARD_BYTES {
            return Err("Clipboard text exceeds 256 KiB limit".into());
        }
        write_system_text(text)
    }

    pub fn prepare_outgoing(&self, text: String) -> Result<ClipboardPayload, String> {
        if text.is_empty() {
            return Err("Clipboard is empty".into());
        }
        if text.len() > MAX_CLIPBOARD_BYTES {
            return Err("Clipboard exceeds 256 KiB".into());
        }
        let id = uuid::Uuid::new_v4().to_string();
        push_bounded(&mut self.recent_ids.write().unwrap(), id.clone(), 32);
        self.changed(&text);

        let kind = if text.trim_start().starts_with("http://") || text.trim_start().starts_with("https://") {
            "url"
        } else {
            "text"
        };

        let created_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        Ok(ClipboardPayload {
            id,
            kind: kind.to_string(),
            text,
            created_at,
        })
    }

    pub fn read_system_text() -> Result<String, String> {
        let mut cb = arboard::Clipboard::new().map_err(|e| e.to_string())?;
        cb.get_text().map_err(|e| e.to_string())
    }
}

fn write_system_text(text: &str) -> Result<(), String> {
    let mut cb = arboard::Clipboard::new().map_err(|e| e.to_string())?;
    cb.set_text(text.to_string())
        .map_err(|e| format!("Clipboard write failed: {e}"))
}

fn hash_text(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

fn push_bounded(q: &mut VecDeque<String>, val: String, cap: usize) {
    if q.len() >= cap {
        q.pop_front();
    }
    q.push_back(val);
}
