use crate::config::{AppConfig, TrustedPeer};
use crate::discovery::DiscoveredPeer;
use crate::history::HistoryEntry;
use crate::pairing::PendingIncomingPair;
use crate::transfer::TransferProgressSnapshot;
use crate::web::PortalStatus;
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;

pub const PIPE_NAME: &str = r"\\.\pipe\wiflyly_ipc_v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerDto {
    pub id: String,
    pub name: String,
    pub os: String,
    pub addr: String,
    pub trusted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairPromptDto {
    pub pair_id: String,
    pub peer_id: String,
    pub peer_name: String,
    pub peer_os: String,
    pub sas_code: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreStateSnapshot {
    pub own_id: String,
    pub config: AppConfig,
    pub peers: Vec<PeerDto>,
    pub pair_prompts: Vec<PairPromptDto>,
    pub transfers: Vec<TransferProgressSnapshot>,
    pub history: Vec<HistoryEntry>,
    pub portal: PortalStatus,
    pub staged_send_paths: Vec<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcRequest {
    GetSnapshot,
    StagePaths(Vec<PathBuf>),
    ClearStagedPaths,
    SendFiles {
        peer_id: String,
        paths: Vec<PathBuf>,
    },
    InitiatePair {
        peer_id: String,
    },
    ConfirmOutgoingPair {
        peer_id: String,
        pair_id: String,
        trust: bool,
    },
    ResolveIncomingPair {
        pair_id: String,
        accepted: bool,
        trust: bool,
    },
    TransferAction {
        transfer_id: String,
        action: String, // "accept" | "reject" | "pause" | "resume" | "cancel"
    },
    SendClipboard {
        peer_id: String,
    },
    UpdateConfig(AppConfig),
    RemoveTrustedPeer(String),
    TogglePortal {
        enable: bool,
        share_paths: Vec<PathBuf>,
    },
    ClearHistory,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcResponse {
    Snapshot(CoreStateSnapshot),
    PairInitiated { pair_id: String, sas_code: String },
    Ok,
    Err(String),
}

/// Like `send_ipc_request`, but treats an `Err` reply from the core as an error.
pub fn send_ipc_command(req: &IpcRequest) -> Result<IpcResponse, String> {
    match send_ipc_request(req)? {
        IpcResponse::Err(e) => Err(e),
        other => Ok(other),
    }
}

fn open_pipe() -> std::io::Result<std::fs::File> {
    const ERROR_PIPE_BUSY: i32 = 231;
    let mut attempts = 0;
    loop {
        match std::fs::OpenOptions::new().read(true).write(true).open(PIPE_NAME) {
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempts < 40 => {
                attempts += 1;
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            other => return other,
        }
    }
}

pub fn send_ipc_request(req: &IpcRequest) -> Result<IpcResponse, String> {
    let mut file = open_pipe().map_err(|e| format!("Core daemon unreachable: {e}"))?;

    let mut line = serde_json::to_string(req).map_err(|e| e.to_string())?;
    line.push('\n');
    file.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
    file.flush().map_err(|e| e.to_string())?;

    let mut reader = BufReader::new(file);
    let mut resp_line = String::new();
    reader
        .read_line(&mut resp_line)
        .map_err(|e| format!("IPC read error: {e}"))?;

    serde_json::from_str(&resp_line).map_err(|e| format!("Bad IPC response: {e}"))
}

pub fn map_peers(peers: &[DiscoveredPeer], trusted: &std::collections::HashMap<String, TrustedPeer>) -> Vec<PeerDto> {
    peers
        .iter()
        .map(|p| PeerDto {
            id: p.id.clone(),
            name: p.name.clone(),
            os: p.os.clone(),
            addr: p.addr.to_string(),
            trusted: trusted.contains_key(&p.id),
        })
        .collect()
}

pub fn map_prompts(prompts: &[PendingIncomingPair]) -> Vec<PairPromptDto> {
    prompts
        .iter()
        .filter_map(|p| {
            Some(PairPromptDto {
                pair_id: p.pair_id.clone(),
                peer_id: p.peer_id.clone(),
                peer_name: p.peer_name.clone(),
                peer_os: p.peer_os.clone(),
                sas_code: p.sas_code.clone()?,
            })
        })
        .collect()
}
