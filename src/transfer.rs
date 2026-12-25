use crate::config::AppConfig;
use crate::history::{HistoryEntry, HistoryStore};
use crate::protocol::{FileOffsetState, TransferFileMeta, TransferOfferRequest, TransferStateResponse};
use crate::storage::{
    cleanup_part_file, finalize_part_file, hash_prefix, part_paths, prepare_resume_offset,
    resolve_destination_path, sanitize_relative_path, PartJournal,
};
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferProgressSnapshot {
    pub transfer_id: String,
    pub direction: String, // "incoming" | "outgoing"
    pub peer_id: String,
    pub peer_name: String,
    pub state: String,
    pub current_file: String,
    pub total_bytes: u64,
    pub transferred_bytes: u64,
    pub speed_bps: u64,
    pub eta_seconds: u64,
}

pub struct IncomingFileRecord {
    pub meta: TransferFileMeta,
    pub clean_rel_path: PathBuf,
    pub part_path: PathBuf,
    pub journal_path: PathBuf,
    pub offset: u64,
    pub completed: bool,
}

pub struct IncomingTransferSession {
    pub transfer_id: String,
    pub peer_id: String,
    pub peer_name: String,
    pub state: String, // "pending" | "accepted" | "paused" | "completed" | "rejected"
    pub files: HashMap<String, IncomingFileRecord>,
    pub file_order: Vec<String>,
    pub total_bytes: u64,
    pub transferred_bytes: u64,
    pub window_start: Instant,
    pub window_bytes: u64,
    pub speed_bps: u64,
}

pub struct OutgoingTransferSession {
    pub transfer_id: String,
    pub peer_id: String,
    pub peer_name: String,
    pub state: String,
    pub current_file: String,
    pub total_bytes: u64,
    pub transferred_bytes: u64,
    pub window_start: Instant,
    pub window_bytes: u64,
    pub speed_bps: u64,
}

pub struct TransferManager {
    pub config: Arc<RwLock<AppConfig>>,
    pub history: Arc<HistoryStore>,
    pub incoming: RwLock<HashMap<String, IncomingTransferSession>>,
    pub outgoing: RwLock<HashMap<String, OutgoingTransferSession>>,
}

impl TransferManager {
    pub fn new(config: Arc<RwLock<AppConfig>>, history: Arc<HistoryStore>) -> Arc<Self> {
        Arc::new(Self {
            config,
            history,
            incoming: RwLock::new(HashMap::new()),
            outgoing: RwLock::new(HashMap::new()),
        })
    }

    pub fn register_incoming_offer(
        &self,
        peer_id: String,
        peer_name: String,
        auto_accept: bool,
        offer: TransferOfferRequest,
    ) -> Result<(u16, TransferStateResponse), String> {
        let base_dir = self.config.read().unwrap().download_dir.clone();
        let mut files = HashMap::new();
        let mut file_order = Vec::new();
        let mut total_bytes = 0u64;
        let mut already_done = 0u64;
        let mut offset_states = Vec::new();

        if offer.files.is_empty() {
            return Err("Offer contains no files".into());
        }
        if self.owned_by_other(&offer.transfer_id, &peer_id) {
            return Err("Transfer id already in use".into());
        }

        for f in offer.files {
            if files.contains_key(&f.file_id) {
                return Err("Duplicate file id".into());
            }
            let clean_rel = sanitize_relative_path(&f.path)?;
            let (part_path, journal_path) = part_paths(&base_dir, &offer.transfer_id, &f.file_id);

            let mut resume_offset = 0u64;
            if journal_path.exists() {
                if let Ok(raw) = fs::read_to_string(&journal_path) {
                    if let Ok(j) = serde_json::from_str::<PartJournal>(&raw) {
                        if j.expected_size == f.size && j.modified == f.modified {
                            resume_offset = prepare_resume_offset(&part_path).unwrap_or(0);
                            if resume_offset > f.size {
                                resume_offset = 0;
                            }
                        } else {
                            cleanup_part_file(&part_path, &journal_path);
                        }
                    }
                }
            }

            let journal = PartJournal {
                transfer_id: offer.transfer_id.clone(),
                file_id: f.file_id.clone(),
                rel_path: f.path.clone(),
                expected_size: f.size,
                mime: f.mime.clone(),
                modified: f.modified,
            };
            if let Ok(json) = serde_json::to_string(&journal) {
                let _ = fs::write(&journal_path, json);
            }

            total_bytes += f.size;
            already_done += resume_offset;
            offset_states.push(FileOffsetState {
                file_id: f.file_id.clone(),
                offset: resume_offset,
            });
            file_order.push(f.file_id.clone());
            files.insert(
                f.file_id.clone(),
                IncomingFileRecord {
                    meta: f,
                    clean_rel_path: clean_rel,
                    part_path,
                    journal_path,
                    offset: resume_offset,
                    completed: false,
                },
            );
        }

        let state = if auto_accept { "accepted" } else { "pending" }.to_string();
        let status_code = if auto_accept { 200 } else { 202 };

        let session = IncomingTransferSession {
            transfer_id: offer.transfer_id.clone(),
            peer_id,
            peer_name,
            state: state.clone(),
            files,
            file_order,
            total_bytes,
            transferred_bytes: already_done,
            window_start: Instant::now(),
            window_bytes: 0,
            speed_bps: 0,
        };

        self.incoming
            .write()
            .unwrap()
            .insert(offer.transfer_id, session);

        Ok((
            status_code,
            TransferStateResponse {
                state,
                files: offset_states,
            },
        ))
    }

    pub fn owned_by_other(&self, tid: &str, peer_id: &str) -> bool {
        self.incoming
            .read()
            .unwrap()
            .get(tid)
            .is_some_and(|s| s.peer_id != peer_id)
    }

    pub fn get_incoming_state(&self, tid: &str) -> Option<TransferStateResponse> {
        let map = self.incoming.read().unwrap();
        let s = map.get(tid)?;
        let files = s
            .file_order
            .iter()
            .filter_map(|fid| {
                s.files.get(fid).map(|f| FileOffsetState {
                    file_id: fid.clone(),
                    offset: f.offset,
                })
            })
            .collect();
        Some(TransferStateResponse {
            state: s.state.clone(),
            files,
        })
    }

    pub fn set_incoming_state(&self, tid: &str, new_state: &str) -> bool {
        let mut map = self.incoming.write().unwrap();
        if let Some(s) = map.get_mut(tid) {
            s.state = new_state.to_string();
            return true;
        }
        false
    }

    pub fn cancel_incoming(&self, tid: &str) {
        if let Some(session) = self.incoming.write().unwrap().remove(tid) {
            for f in session.files.values() {
                if !f.completed {
                    cleanup_part_file(&f.part_path, &f.journal_path);
                }
            }
        }
    }

    pub fn prepare_chunk_write(
        &self,
        tid: &str,
        fid: &str,
        requested_offset: u64,
    ) -> Result<(PathBuf, u64), u16> {
        let map = self.incoming.read().unwrap();
        let s = map.get(tid).ok_or(404u16)?;
        if s.state == "paused" {
            return Err(423);
        }
        if s.state != "accepted" {
            return Err(403);
        }
        let f = s.files.get(fid).ok_or(404u16)?;
        if f.offset != requested_offset {
            return Err(409);
        }
        Ok((f.part_path.clone(), f.meta.size))
    }

    pub fn record_chunk_progress(&self, tid: &str, fid: &str, bytes_written: u64) -> bool {
        let mut map = self.incoming.write().unwrap();
        let Some(s) = map.get_mut(tid) else {
            return false;
        };
        if let Some(f) = s.files.get_mut(fid) {
            f.offset += bytes_written;
        }
        s.transferred_bytes += bytes_written;
        s.window_bytes += bytes_written;

        let elapsed = s.window_start.elapsed().as_secs_f64();
        if elapsed >= 2.0 {
            s.speed_bps = (s.window_bytes as f64 / elapsed) as u64;
            s.window_bytes = 0;
            s.window_start = Instant::now();
        }
        // The bytes are already on disk, so they are counted even when pausing.
        s.state == "accepted"
    }

    pub fn complete_incoming_file(
        &self,
        tid: &str,
        fid: &str,
        expected_sha256_hex: &str,
    ) -> Result<(), u16> {
        let (part_path, journal_path, clean_rel, mime, file_size, peer_name) = {
            let map = self.incoming.read().unwrap();
            let s = map.get(tid).ok_or(404u16)?;
            let f = s.files.get(fid).ok_or(404u16)?;
            if s.state != "accepted" && s.state != "paused" {
                return Err(403);
            }
            if f.offset != f.meta.size {
                return Err(409);
            }
            (
                f.part_path.clone(),
                f.journal_path.clone(),
                f.clean_rel_path.clone(),
                f.meta.mime.clone(),
                f.meta.size,
                s.peer_name.clone(),
            )
        };

        let hasher = hash_prefix(&part_path, file_size).map_err(|_| 422u16)?;
        let actual_hex = hex::encode(hasher.finalize());
        if !actual_hex.eq_ignore_ascii_case(expected_sha256_hex.trim()) {
            cleanup_part_file(&part_path, &journal_path);
            if let Some(s) = self.incoming.write().unwrap().get_mut(tid) {
                if let Some(f) = s.files.get_mut(fid) {
                    f.offset = 0;
                }
            }
            return Err(422);
        }

        let (base_dir, auto_sort) = {
            let cfg = self.config.read().unwrap();
            (cfg.download_dir.clone(), cfg.auto_sort)
        };
        let final_dest = resolve_destination_path(&base_dir, auto_sort, &clean_rel, &mime);
        finalize_part_file(&part_path, &journal_path, &final_dest).map_err(|_| 507u16)?;

        let file_name = final_dest
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file")
            .to_string();

        self.history.record(HistoryEntry {
            id: uuid::Uuid::new_v4().to_string(),
            direction: "received".to_string(),
            peer_name,
            file_name,
            saved_path: final_dest.to_string_lossy().to_string(),
            size: file_size,
            timestamp_ms: now_ms(),
            success: true,
        });

        let mut map = self.incoming.write().unwrap();
        if let Some(s) = map.get_mut(tid) {
            if let Some(f) = s.files.get_mut(fid) {
                f.completed = true;
            }
            // Finished transfers live on in History, not in the active list.
            if s.files.values().all(|f| f.completed) {
                map.remove(tid);
            }
        }
        Ok(())
    }

    pub fn active_snapshots(&self) -> Vec<TransferProgressSnapshot> {
        let mut list = Vec::new();
        for s in self.incoming.read().unwrap().values() {
            let current = s
                .file_order
                .iter()
                .filter_map(|id| s.files.get(id))
                .find(|f| !f.completed)
                .map(|f| f.meta.path.clone())
                .unwrap_or_default();
            let rem = s.total_bytes.saturating_sub(s.transferred_bytes);
            let eta = if s.speed_bps > 0 { rem / s.speed_bps } else { 0 };
            list.push(TransferProgressSnapshot {
                transfer_id: s.transfer_id.clone(),
                direction: "incoming".to_string(),
                peer_id: s.peer_id.clone(),
                peer_name: s.peer_name.clone(),
                state: s.state.clone(),
                current_file: current,
                total_bytes: s.total_bytes,
                transferred_bytes: s.transferred_bytes,
                speed_bps: s.speed_bps,
                eta_seconds: eta,
            });
        }
        for s in self.outgoing.read().unwrap().values() {
            let rem = s.total_bytes.saturating_sub(s.transferred_bytes);
            let eta = if s.speed_bps > 0 { rem / s.speed_bps } else { 0 };
            list.push(TransferProgressSnapshot {
                transfer_id: s.transfer_id.clone(),
                direction: "outgoing".to_string(),
                peer_id: s.peer_id.clone(),
                peer_name: s.peer_name.clone(),
                state: s.state.clone(),
                current_file: s.current_file.clone(),
                total_bytes: s.total_bytes,
                transferred_bytes: s.transferred_bytes,
                speed_bps: s.speed_bps,
                eta_seconds: eta,
            });
        }
        list
    }
}

pub fn open_part_for_offset(part_path: &PathBuf, offset: u64) -> std::io::Result<std::fs::File> {
    if let Some(parent) = part_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .read(true)
        .open(part_path)?;
    f.set_len(offset)?;
    f.seek(SeekFrom::Start(offset))?;
    Ok(f)
}

pub fn write_all_to_part(file: &mut std::fs::File, data: &[u8]) -> std::io::Result<()> {
    file.write_all(data)
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
