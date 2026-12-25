#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod client;
mod clipboard;
mod config;
mod discovery;
mod history;
mod identity;
mod ipc;
mod pairing;
mod platform;
mod protocol;
mod server;
mod storage;
mod transfer;
mod ui;
mod web;

use crate::client::{OutgoingItem, PeerClient};
use crate::clipboard::ClipboardGuard;
use crate::config::{AppConfig, TrustedPeer};
use crate::discovery::DiscoveryService;
use crate::history::HistoryStore;
use crate::identity::DeviceIdentity;
use crate::ipc::{
    map_peers, map_prompts, send_ipc_request, CoreStateSnapshot, IpcRequest, IpcResponse, PIPE_NAME,
};
use crate::pairing::PairingManager;
use crate::server::{run_tls_server, AppServerState};
use crate::transfer::{now_ms, TransferManager};
use crate::web::WebPortalManager;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

const WINDOW_TITLE: &str = "Wi-Flyly — File Transfer";

fn main() {
    let args: Vec<String> = std::env::args().collect();

    // Explorer context menu invocation: `wiflyly.exe --send <path>`
    if let Some(pos) = args.iter().position(|a| a == "--send") {
        let paths: Vec<PathBuf> = args[pos + 1..].iter().map(PathBuf::from).collect();
        if !paths.is_empty() {
            ensure_core_running();
            let _ = send_ipc_request(&IpcRequest::StagePaths(paths));
            platform::tray::spawn_ui_process();
        }
        return;
    }

    // On-demand UI process: `wiflyly.exe --ui`
    if args.iter().any(|a| a == "--ui") {
        if !platform::tray::acquire_single_instance("Local\\WiFlylyUi") {
            platform::tray::focus_window(WINDOW_TITLE);
            return;
        }
        ensure_core_running();
        run_ui_window();
        return;
    }

    // Default: Background Tray Core daemon
    if send_ipc_request(&IpcRequest::GetSnapshot).is_ok() {
        // Core is already running; open UI window instead of duplicating daemon
        platform::tray::spawn_ui_process();
        return;
    }

    run_core_daemon(!args.iter().any(|a| a == "--background"));
}

fn ensure_core_running() {
    if send_ipc_request(&IpcRequest::GetSnapshot).is_ok() {
        return;
    }
    if let Ok(exe) = std::env::current_exe() {
        let _ = std::process::Command::new(exe).arg("--background").spawn();
        for _ in 0..25 {
            std::thread::sleep(std::time::Duration::from_millis(100));
            if send_ipc_request(&IpcRequest::GetSnapshot).is_ok() {
                break;
            }
        }
    }
}

fn run_ui_window() {
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([680.0, 520.0])
            .with_min_inner_size([480.0, 360.0]),
        ..Default::default()
    };
    let _ = eframe::run_native(
        WINDOW_TITLE,
        options,
        Box::new(|_cc| Ok(Box::new(ui::WiFlylyUiApp::default()))),
    );
}

struct CoreRuntime {
    identity: DeviceIdentity,
    config: Arc<RwLock<AppConfig>>,
    discovery: Arc<DiscoveryService>,
    pairing: Arc<PairingManager>,
    transfers: Arc<TransferManager>,
    history: Arc<HistoryStore>,
    clipboard: Arc<ClipboardGuard>,
    portal: Arc<WebPortalManager>,
    client: Arc<PeerClient>,
    staged_paths: RwLock<Vec<PathBuf>>,
    pending_outgoing_pairs: RwLock<HashMap<String, String>>, // peer_id -> pair_id
}

fn run_core_daemon(show_ui: bool) {
    if !platform::tray::acquire_single_instance("Local\\WiFlylyCore") {
        return;
    }
    let config = Arc::new(RwLock::new(AppConfig::load()));
    let identity = DeviceIdentity::load_or_generate().expect("Identity initialization failed");
    let history = Arc::new(HistoryStore::load());
    let pairing = PairingManager::new();
    let transfers = TransferManager::new(config.clone(), history.clone());
    let clipboard = Arc::new(ClipboardGuard::new());
    let portal = WebPortalManager::new(config.clone(), clipboard.clone(), history.clone());
    let discovery = Arc::new(DiscoveryService::new(
        identity.device_id.clone(),
        config.clone(),
    ));
    let client = Arc::new(PeerClient::new(
        identity.clone(),
        transfers.clone(),
        history.clone(),
    ));

    let runtime = Arc::new(CoreRuntime {
        identity: identity.clone(),
        config: config.clone(),
        discovery: discovery.clone(),
        pairing: pairing.clone(),
        transfers: transfers.clone(),
        history,
        clipboard: clipboard.clone(),
        portal,
        client,
        staged_paths: RwLock::new(Vec::new()),
        pending_outgoing_pairs: RwLock::new(HashMap::new()),
    });

    let rt_handle = runtime.clone();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("Tokio runtime failed");

        rt.block_on(async move {
            let disc = rt_handle.discovery.clone();
            tokio::spawn(async move {
                let _ = disc.run().await;
            });

            let srv_state = AppServerState {
                identity: rt_handle.identity.clone(),
                config: rt_handle.config.clone(),
                pairing: rt_handle.pairing.clone(),
                transfers: rt_handle.transfers.clone(),
                clipboard: rt_handle.clipboard.clone(),
            };
            tokio::spawn(async move {
                let _ = run_tls_server(srv_state).await;
            });

            tokio::spawn(watch_events(rt_handle.clone()));

            run_named_pipe_server(rt_handle).await;
        });
    });

    // Spawn UI on initial launch so the user sees the app immediately
    if show_ui {
        platform::tray::spawn_ui_process();
    }

    platform::tray::run_tray_loop(move || config.read().unwrap().download_dir.clone(), || {});
}

/// Once a second: show the window when something needs an answer, and send the
/// clipboard to trusted devices if auto-sync is on.
async fn watch_events(rt: Arc<CoreRuntime>) {
    let mut announced: HashSet<String> = HashSet::new();
    let mut syncing = false;
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;

        let mut waiting: HashSet<String> = rt
            .pairing
            .active_prompts()
            .into_iter()
            .map(|p| p.pair_id)
            .collect();
        waiting.extend(
            rt.transfers
                .active_snapshots()
                .into_iter()
                .filter(|t| t.direction == "incoming" && t.state == "pending")
                .map(|t| t.transfer_id),
        );
        if waiting.difference(&announced).next().is_some() {
            platform::tray::spawn_ui_process();
        }
        announced = waiting;

        let (enabled, trusted) = {
            let cfg = rt.config.read().unwrap();
            let trusted: HashSet<String> = cfg.trusted_peers.keys().cloned().collect();
            (cfg.clipboard_auto_sync, trusted)
        };
        if !enabled {
            syncing = false;
            continue;
        }
        let read = ClipboardGuard::read_system_text();
        if !syncing {
            // Do not send whatever was already there when sync was switched on.
            rt.clipboard.changed(&read.unwrap_or_default());
            syncing = true;
            continue;
        }
        let Ok(text) = read else {
            continue;
        };
        if text.is_empty() || !rt.clipboard.changed(&text) {
            continue;
        }
        let Ok(payload) = rt.clipboard.prepare_outgoing(text) else {
            continue;
        };
        let peers: Vec<_> = rt
            .discovery
            .peers
            .read()
            .unwrap()
            .values()
            .filter(|p| trusted.contains(&p.id))
            .cloned()
            .collect();
        for peer in peers {
            let client = rt.client.clone();
            let payload = payload.clone();
            tokio::spawn(async move {
                let _ = client.send_clipboard(peer.addr, peer.id, &payload).await;
            });
        }
    }
}

async fn run_named_pipe_server(rt: Arc<CoreRuntime>) {
    #[cfg(windows)]
    {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::windows::named_pipe::ServerOptions;

        let Ok(mut server) = ServerOptions::new()
            .first_pipe_instance(true)
            .create(PIPE_NAME)
        else {
            return;
        };

        loop {
            if server.connect().await.is_err() {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
            // Create the next instance first, so there is never a moment
            // without a pipe for clients to open.
            let next = loop {
                match ServerOptions::new().create(PIPE_NAME) {
                    Ok(s) => break s,
                    Err(_) => tokio::time::sleep(std::time::Duration::from_millis(100)).await,
                }
            };
            let connected = std::mem::replace(&mut server, next);

            let rt_conn = rt.clone();
            tokio::spawn(async move {
                let (reader, mut writer) = tokio::io::split(connected);
                let mut lines = BufReader::new(reader).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let resp = match serde_json::from_str::<IpcRequest>(&line) {
                        Ok(req) => handle_ipc(rt_conn.clone(), req).await,
                        Err(e) => IpcResponse::Err(e.to_string()),
                    };
                    if let Ok(mut out) = serde_json::to_string(&resp) {
                        out.push('\n');
                        let _ = writer.write_all(out.as_bytes()).await;
                    }
                }
            });
        }
    }
    #[cfg(not(windows))]
    {
        let _ = rt;
    }
}

async fn handle_ipc(rt: Arc<CoreRuntime>, req: IpcRequest) -> IpcResponse {
    match req {
        IpcRequest::GetSnapshot => {
            let cfg = rt.config.read().unwrap().clone();
            let mut peers_vec: Vec<_> = rt.discovery.peers.read().unwrap().values().cloned().collect();
            peers_vec.sort_by(|a, b| (&a.name, &a.id).cmp(&(&b.name, &b.id)));
            let prompts_vec = rt.pairing.active_prompts();
            IpcResponse::Snapshot(CoreStateSnapshot {
                own_id: rt.identity.device_id.clone(),
                peers: map_peers(&peers_vec, &cfg.trusted_peers),
                pair_prompts: map_prompts(&prompts_vec),
                transfers: rt.transfers.active_snapshots(),
                history: rt.history.list(),
                portal: rt.portal.status(),
                staged_send_paths: rt.staged_paths.read().unwrap().clone(),
                config: cfg,
            })
        }
        IpcRequest::StagePaths(paths) => {
            let mut staged = rt.staged_paths.write().unwrap();
            for path in paths {
                if !staged.contains(&path) {
                    staged.push(path);
                }
            }
            IpcResponse::Ok
        }
        IpcRequest::ClearStagedPaths => {
            rt.staged_paths.write().unwrap().clear();
            IpcResponse::Ok
        }
        IpcRequest::SendFiles { peer_id, paths } => {
            let peer_opt = rt.discovery.peers.read().unwrap().get(&peer_id).cloned();
            let Some(peer) = peer_opt else {
                return IpcResponse::Err("Peer is offline".into());
            };
            let items = expand_paths_to_items(&paths);
            if items.is_empty() {
                return IpcResponse::Err("No files found in selection".into());
            }
            rt.staged_paths.write().unwrap().clear();
            let client = rt.client.clone();
            tokio::spawn(async move {
                let _ = client.send_batch(peer.addr, peer.id, peer.name, items).await;
            });
            IpcResponse::Ok
        }
        IpcRequest::InitiatePair { peer_id } => {
            let peer_opt = rt.discovery.peers.read().unwrap().get(&peer_id).cloned();
            let Some(peer) = peer_opt else {
                return IpcResponse::Err("Peer is offline".into());
            };
            let own_name = rt.config.read().unwrap().device_name.clone();
            match rt
                .client
                .initiate_pairing(peer.addr, peer.id.clone(), own_name)
                .await
            {
                Ok((pair_id, sas_code)) => {
                    rt.pending_outgoing_pairs
                        .write()
                        .unwrap()
                        .insert(peer.id, pair_id.clone());
                    IpcResponse::PairInitiated { pair_id, sas_code }
                }
                Err(e) => IpcResponse::Err(e),
            }
        }
        IpcRequest::ConfirmOutgoingPair {
            peer_id,
            pair_id,
            trust,
        } => {
            let resolved_pair_id = if pair_id.is_empty() {
                rt.pending_outgoing_pairs
                    .write()
                    .unwrap()
                    .remove(&peer_id)
                    .unwrap_or_default()
            } else {
                pair_id
            };
            let peer_opt = rt.discovery.peers.read().unwrap().get(&peer_id).cloned();
            let Some(peer) = peer_opt else {
                return IpcResponse::Err("Peer offline".into());
            };
            match rt
                .client
                .confirm_pairing(peer.addr, peer.id.clone(), resolved_pair_id, trust)
                .await
            {
                Ok(true) => {
                    rt.pairing.approve_session_peer(peer.id.clone());
                    if trust {
                        let mut cfg = rt.config.write().unwrap();
                        cfg.trusted_peers.insert(
                            peer.id.clone(),
                            TrustedPeer {
                                id: peer.id,
                                name: peer.name,
                                os: peer.os,
                                added_at_ms: now_ms(),
                            },
                        );
                        let _ = cfg.save();
                    }
                    IpcResponse::Ok
                }
                Ok(false) => IpcResponse::Err("Pairing declined by remote device".into()),
                Err(e) => IpcResponse::Err(e),
            }
        }
        IpcRequest::ResolveIncomingPair {
            pair_id,
            accepted,
            trust,
        } => {
            rt.pairing.resolve_user_decision(&pair_id, accepted, trust);
            IpcResponse::Ok
        }
        IpcRequest::TransferAction {
            transfer_id,
            action,
        } => {
            match action.as_str() {
                "accept" | "resume" => {
                    rt.transfers.set_incoming_state(&transfer_id, "accepted");
                }
                "reject" => {
                    rt.transfers.set_incoming_state(&transfer_id, "rejected");
                    rt.transfers.cancel_incoming(&transfer_id);
                }
                "pause" => {
                    rt.transfers.set_incoming_state(&transfer_id, "paused");
                }
                "cancel" => {
                    rt.transfers.cancel_incoming(&transfer_id);
                    rt.transfers.outgoing.write().unwrap().remove(&transfer_id);
                }
                _ => {}
            }
            IpcResponse::Ok
        }
        IpcRequest::SendClipboard { peer_id } => {
            let peer_opt = rt.discovery.peers.read().unwrap().get(&peer_id).cloned();
            let Some(peer) = peer_opt else {
                return IpcResponse::Err("Peer offline".into());
            };
            let text = match ClipboardGuard::read_system_text() {
                Ok(t) => t,
                Err(e) => return IpcResponse::Err(e),
            };
            let payload = match rt.clipboard.prepare_outgoing(text) {
                Ok(p) => p,
                Err(e) => return IpcResponse::Err(e),
            };
            match rt.client.send_clipboard(peer.addr, peer.id, &payload).await {
                Ok(()) => IpcResponse::Ok,
                Err(e) => IpcResponse::Err(e),
            }
        }
        IpcRequest::UpdateConfig(new_cfg) => {
            let mut new_cfg = new_cfg;
            let mut cfg = rt.config.write().unwrap();
            // The window's copy may be stale; pairing owns this list.
            new_cfg.trusted_peers = cfg.trusted_peers.clone();
            let _ = new_cfg.save();
            *cfg = new_cfg;
            IpcResponse::Ok
        }
        IpcRequest::RemoveTrustedPeer(id) => {
            let mut cfg = rt.config.write().unwrap();
            cfg.trusted_peers.remove(&id);
            rt.pairing.revoke_session_peer(&id);
            let _ = cfg.save();
            IpcResponse::Ok
        }
        IpcRequest::TogglePortal {
            enable,
            share_paths,
        } => {
            if enable {
                if let Err(e) = rt.portal.clone().start().await {
                    return IpcResponse::Err(e);
                }
                rt.portal.set_shared_files(share_paths);
            } else {
                rt.portal.stop();
            }
            IpcResponse::Ok
        }
        IpcRequest::ClearHistory => {
            rt.history.clear();
            IpcResponse::Ok
        }
    }
}

fn expand_paths_to_items(paths: &[PathBuf]) -> Vec<OutgoingItem> {
    let mut items = Vec::new();
    for root in paths {
        if root.is_file() {
            if let Some(name) = root.file_name().and_then(|n| n.to_str()) {
                items.push(OutgoingItem {
                    local_path: root.clone(),
                    rel_path: name.to_string(),
                });
            }
        } else if root.is_dir() {
            let parent = root.parent().unwrap_or(root);
            walk_dir(root, parent, &mut items);
        }
    }
    items
}

fn walk_dir(dir: &PathBuf, strip_base: &std::path::Path, out: &mut Vec<OutgoingItem>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            walk_dir(&p, strip_base, out);
        } else if p.is_file() {
            if let Ok(rel) = p.strip_prefix(strip_base) {
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                out.push(OutgoingItem {
                    local_path: p,
                    rel_path: rel_str,
                });
            }
        }
    }
}
