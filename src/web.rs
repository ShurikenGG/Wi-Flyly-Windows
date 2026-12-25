use crate::clipboard::ClipboardGuard;
use crate::client::ChannelBody;
use crate::config::AppConfig;
use crate::history::{HistoryEntry, HistoryStore};
use crate::storage::{
    cleanup_part_file, finalize_part_file, hash_prefix, part_paths, resolve_destination_path,
    sanitize_relative_path,
};
use crate::transfer::{now_ms, open_part_for_offset, write_all_to_part};
use bytes::Bytes;
use axum::body::Body;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use http_body_util::BodyExt;
use hyper::body::Frame;
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::convert::Infallible;
use std::io::Read;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};

const PORTAL_HTML: &str = include_str!("../web/index.html");

#[derive(Debug, Clone, Serialize)]
pub struct SharedWebFile {
    pub id: String,
    pub name: String,
    pub size: u64,
    #[serde(skip_serializing)]
    pub local_path: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortalStatus {
    pub active: bool,
    pub url: String,
    pub pin_code: String,
}

pub struct WebPortalManager {
    config: Arc<RwLock<AppConfig>>,
    clipboard: Arc<ClipboardGuard>,
    history: Arc<HistoryStore>,
    inner: RwLock<Option<ActivePortal>>,
}

#[derive(Clone)]
struct Upload {
    part_path: PathBuf,
    journal_path: PathBuf,
    rel_path: PathBuf,
    mime: String,
    size: u64,
}

struct ActivePortal {
    url: String,
    token: String,
    pin_code: String,
    cookies: HashSet<String>,
    shared_files: Vec<SharedWebFile>,
    uploads: HashMap<String, Upload>,
    last_activity: Instant,
    failed_attempts: HashMap<IpAddr, u32>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl WebPortalManager {
    pub fn new(
        config: Arc<RwLock<AppConfig>>,
        clipboard: Arc<ClipboardGuard>,
        history: Arc<HistoryStore>,
    ) -> Arc<Self> {
        Arc::new(Self {
            config,
            clipboard,
            history,
            inner: RwLock::new(None),
        })
    }

    pub fn status(&self) -> PortalStatus {
        let guard = self.inner.read().unwrap();
        match &*guard {
            Some(p) => PortalStatus {
                active: true,
                url: p.url.clone(),
                pin_code: p.pin_code.clone(),
            },
            None => PortalStatus {
                active: false,
                url: String::new(),
                pin_code: String::new(),
            },
        }
    }

    pub fn set_shared_files(&self, paths: Vec<PathBuf>) {
        let mut guard = self.inner.write().unwrap();
        if let Some(p) = guard.as_mut() {
            p.shared_files = paths
                .into_iter()
                .filter_map(|path| {
                    let meta = std::fs::metadata(&path).ok().filter(|m| m.is_file())?;
                    let name = path.file_name()?.to_string_lossy().to_string();
                    Some(SharedWebFile {
                        id: uuid::Uuid::new_v4().to_string(),
                        name,
                        size: meta.len(),
                        local_path: path,
                    })
                })
                .collect();
        }
    }

    pub async fn start(self: Arc<Self>) -> Result<PortalStatus, String> {
        if self.inner.read().unwrap().is_some() {
            return Ok(self.status());
        }

        let mut bound_listener = None;
        let mut bound_port = 8080u16;
        for port in 8080..=8089 {
            let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port));
            if let Ok(l) = TcpListener::bind(addr).await {
                bound_listener = Some(l);
                bound_port = port;
                break;
            }
        }
        let listener = bound_listener.ok_or("No free port in 8080..8089")?;
        let lan_ip = detect_lan_ipv4().unwrap_or(Ipv4Addr::new(127, 0, 0, 1));
        let token = uuid::Uuid::new_v4().simple().to_string();
        let pin = format!("{:06}", rand::thread_rng().gen_range(0..1_000_000));
        let url = format!("http://{lan_ip}:{bound_port}/#{token}");

        let (tx, rx) = oneshot::channel();
        {
            let mut guard = self.inner.write().unwrap();
            *guard = Some(ActivePortal {
                url: url.clone(),
                token,
                pin_code: pin.clone(),
                cookies: HashSet::new(),
                shared_files: Vec::new(),
                uploads: HashMap::new(),
                last_activity: Instant::now(),
                failed_attempts: HashMap::new(),
                shutdown_tx: Some(tx),
            });
        }

        let app = Router::new()
            .route("/", get(|| async { Html(PORTAL_HTML) }))
            .route("/web/session", post(web_session))
            .route("/web/files", get(web_list_files))
            .route("/web/files/{id}", get(web_download_file))
            .route("/web/uploads", post(web_offer_upload))
            .route("/web/uploads/{id}", put(web_put_upload))
            .route("/web/uploads/{id}/complete", post(web_complete_upload))
            .route("/web/clipboard", get(web_get_clipboard).post(web_post_clipboard))
            .with_state(self.clone());

        let watchdog_mgr = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(30)).await;
                let expired = {
                    let guard = watchdog_mgr.inner.read().unwrap();
                    match &*guard {
                        Some(p) => p.last_activity.elapsed() > Duration::from_secs(600),
                        None => true,
                    }
                };
                if expired {
                    watchdog_mgr.stop();
                    break;
                }
            }
        });

        tokio::spawn(async move {
            let service = app.into_make_service_with_connect_info::<SocketAddr>();
            let _ = axum::serve(listener, service)
                .with_graceful_shutdown(async {
                    let _ = rx.await;
                })
                .await;
        });

        Ok(PortalStatus {
            active: true,
            url,
            pin_code: pin,
        })
    }

    pub fn stop(&self) {
        if let Some(mut portal) = self.inner.write().unwrap().take() {
            if let Some(tx) = portal.shutdown_tx.take() {
                let _ = tx.send(());
            }
        }
    }

    fn verify_cookie(&self, headers: &HeaderMap) -> bool {
        let Some(cookie_hdr) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) else {
            return false;
        };
        let mut guard = self.inner.write().unwrap();
        let Some(p) = guard.as_mut() else {
            return false;
        };
        for part in cookie_hdr.split(';') {
            let trimmed = part.trim();
            if let Some(val) = trimmed.strip_prefix("wf_sess=") {
                if p.cookies.contains(val) {
                    p.last_activity = Instant::now();
                    return true;
                }
            }
        }
        false
    }
}

#[derive(Deserialize)]
struct SessionReq {
    token: Option<String>,
    code: Option<String>,
}

async fn web_session(
    State(mgr): State<Arc<WebPortalManager>>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    Json(req): Json<SessionReq>,
) -> Response {
    let mut guard = mgr.inner.write().unwrap();
    let Some(p) = guard.as_mut() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let ip = remote.ip();
    // 5 wrong codes per device and 25 in total for one portal session.
    if *p.failed_attempts.get(&ip).unwrap_or(&0) >= 5
        || p.failed_attempts.values().sum::<u32>() >= 25
    {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }

    let valid = req.token.as_deref() == Some(p.token.as_str())
        || req.code.as_deref() == Some(p.pin_code.as_str());

    if !valid {
        *p.failed_attempts.entry(ip).or_insert(0) += 1;
        return StatusCode::UNAUTHORIZED.into_response();
    }

    let sess_id = uuid::Uuid::new_v4().simple().to_string();
    p.cookies.insert(sess_id.clone());
    p.last_activity = Instant::now();

    let mut headers = HeaderMap::new();
    headers.insert(
        header::SET_COOKIE,
        format!("wf_sess={sess_id}; Path=/; HttpOnly; SameSite=Strict")
            .parse()
            .unwrap(),
    );
    (headers, StatusCode::NO_CONTENT).into_response()
}

async fn web_list_files(State(mgr): State<Arc<WebPortalManager>>, headers: HeaderMap) -> Response {
    if !mgr.verify_cookie(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let guard = mgr.inner.read().unwrap();
    let files = guard
        .as_ref()
        .map(|p| p.shared_files.clone())
        .unwrap_or_default();
    Json(files).into_response()
}

async fn web_download_file(
    State(mgr): State<Arc<WebPortalManager>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !mgr.verify_cookie(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let file_opt = mgr
        .inner
        .read()
        .unwrap()
        .as_ref()
        .and_then(|p| p.shared_files.iter().find(|f| f.id == id).cloned());

    let Some(file_info) = file_opt else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Ok(mut file) = std::fs::File::open(&file_info.local_path) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Ok(len) = file.metadata().map(|m| m.len()) else {
        return StatusCode::NOT_FOUND.into_response();
    };

    // Stream in chunks so that large files are not loaded into memory.
    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(4);
    tokio::task::spawn_blocking(move || {
        let mut buf = vec![0u8; 256 * 1024];
        while let Ok(n) = file.read(&mut buf) {
            if n == 0 {
                break;
            }
            let frame = Frame::data(Bytes::copy_from_slice(&buf[..n]));
            if tx.blocking_send(Ok(frame)).is_err() {
                break;
            }
        }
    });

    let response_headers = [
        (header::CONTENT_TYPE, "application/octet-stream".to_string()),
        (header::CONTENT_LENGTH, len.to_string()),
        (header::CONTENT_DISPOSITION, content_disposition(&file_info.name)),
    ];
    (response_headers, Body::new(ChannelBody { rx })).into_response()
}

/// Header values must be ASCII, so non-English names go in `filename*`.
fn content_disposition(name: &str) -> String {
    let fallback: String = name
        .chars()
        .map(|c| if (c.is_ascii_graphic() || c == ' ') && c != '"' && c != '\\' { c } else { '_' })
        .collect();
    let encoded: String = name
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    format!("attachment; filename=\"{fallback}\"; filename*=UTF-8''{encoded}")
}

#[derive(Deserialize)]
struct WebUploadOffer {
    name: String,
    size: u64,
    mime: Option<String>,
}

#[derive(Serialize)]
struct WebUploadOfferResp {
    id: String,
}

async fn web_offer_upload(
    State(mgr): State<Arc<WebPortalManager>>,
    headers: HeaderMap,
    Json(req): Json<WebUploadOffer>,
) -> Response {
    if !mgr.verify_cookie(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Ok(clean_rel) = sanitize_relative_path(&req.name) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let upload_id = uuid::Uuid::new_v4().to_string();
    let base_dir = mgr.config.read().unwrap().download_dir.clone();
    let (part_path, journal_path) = part_paths(&base_dir, "web", &upload_id);
    let upload = Upload {
        part_path,
        journal_path,
        rel_path: clean_rel,
        mime: req.mime.unwrap_or_else(|| "application/octet-stream".into()),
        size: req.size,
    };

    if let Some(p) = mgr.inner.write().unwrap().as_mut() {
        p.uploads.insert(upload_id.clone(), upload);
    }
    Json(WebUploadOfferResp { id: upload_id }).into_response()
}

#[derive(Deserialize)]
struct WebOffsetQuery {
    offset: u64,
}

async fn web_put_upload(
    State(mgr): State<Arc<WebPortalManager>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<WebOffsetQuery>,
    body: Body,
) -> Response {
    if !mgr.verify_cookie(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let upload = {
        let guard = mgr.inner.read().unwrap();
        let Some(entry) = guard.as_ref().and_then(|p| p.uploads.get(&id)) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        entry.clone()
    };
    if q.offset > upload.size {
        return StatusCode::BAD_REQUEST.into_response();
    }

    let mut file = match open_part_for_offset(&upload.part_path, q.offset) {
        Ok(f) => f,
        Err(_) => return StatusCode::INSUFFICIENT_STORAGE.into_response(),
    };
    let mut written = q.offset;
    let mut stream = body.into_data_stream();
    while let Some(next) = stream.frame().await {
        let Ok(frame) = next else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        if let Some(bytes) = frame.data_ref() {
            written += bytes.len() as u64;
            if written > upload.size {
                return StatusCode::PAYLOAD_TOO_LARGE.into_response();
            }
            if write_all_to_part(&mut file, bytes).is_err() {
                return StatusCode::INSUFFICIENT_STORAGE.into_response();
            }
            // A long upload must not trip the idle timeout.
            if let Some(p) = mgr.inner.write().unwrap().as_mut() {
                p.last_activity = Instant::now();
            }
        }
    }
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Deserialize)]
struct WebCompleteReq {
    sha256: Option<String>,
}

async fn web_complete_upload(
    State(mgr): State<Arc<WebPortalManager>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<WebCompleteReq>,
) -> Response {
    if !mgr.verify_cookie(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let entry = mgr
        .inner
        .write()
        .unwrap()
        .as_mut()
        .and_then(|p| p.uploads.remove(&id));

    let Some(upload) = entry else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let (base_dir, auto_sort) = {
        let cfg = mgr.config.read().unwrap();
        (cfg.download_dir.clone(), cfg.auto_sort)
    };

    let result = tokio::task::spawn_blocking(move || {
        let complete = std::fs::metadata(&upload.part_path)
            .map(|m| m.len() == upload.size)
            .unwrap_or(false);
        let hash_ok = match &req.sha256 {
            Some(expected) => hash_prefix(&upload.part_path, upload.size)
                .map(|h| hex::encode(h.finalize()).eq_ignore_ascii_case(expected.trim()))
                .unwrap_or(false),
            None => true,
        };
        if !complete || !hash_ok {
            cleanup_part_file(&upload.part_path, &upload.journal_path);
            return Err(StatusCode::UNPROCESSABLE_ENTITY);
        }
        // Chosen only now, so two files with the same name do not collide.
        let dest = resolve_destination_path(&base_dir, auto_sort, &upload.rel_path, &upload.mime);
        finalize_part_file(&upload.part_path, &upload.journal_path, &dest)
            .map_err(|_| StatusCode::INSUFFICIENT_STORAGE)?;
        Ok((dest, upload.size))
    })
    .await
    .unwrap_or(Err(StatusCode::INTERNAL_SERVER_ERROR));

    let (dest, size) = match result {
        Ok(v) => v,
        Err(status) => return status.into_response(),
    };
    mgr.history.record(HistoryEntry {
        id: uuid::Uuid::new_v4().to_string(),
        direction: "received".to_string(),
        peer_name: "Web browser".to_string(),
        file_name: dest
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default(),
        saved_path: dest.to_string_lossy().to_string(),
        size,
        timestamp_ms: now_ms(),
        success: true,
    });
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Serialize, Deserialize)]
struct WebClipBody {
    text: String,
}

async fn web_get_clipboard(State(mgr): State<Arc<WebPortalManager>>, headers: HeaderMap) -> Response {
    if !mgr.verify_cookie(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let text = ClipboardGuard::read_system_text().unwrap_or_default();
    Json(WebClipBody { text }).into_response()
}

async fn web_post_clipboard(
    State(mgr): State<Arc<WebPortalManager>>,
    headers: HeaderMap,
    Json(body): Json<WebClipBody>,
) -> Response {
    if !mgr.verify_cookie(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    match mgr.clipboard.set_from_web(&body.text) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(_) => StatusCode::BAD_REQUEST.into_response(),
    }
}

pub fn detect_lan_ipv4() -> Option<Ipv4Addr> {
    // Ask Windows which address it would use to reach the network. Nothing is
    // sent. This avoids picking a virtual adapter (VirtualBox, WSL, Hyper-V).
    let routed = std::net::UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| {
            s.connect("8.8.8.8:80")?;
            s.local_addr()
        })
        .ok()
        .and_then(|a| match a.ip() {
            IpAddr::V4(v4) if v4.is_private() => Some(v4),
            _ => None,
        });
    routed.or_else(|| {
        if_addrs::get_if_addrs()
            .ok()?
            .into_iter()
            .find_map(|iface| match iface.addr {
                if_addrs::IfAddr::V4(v4) if v4.ip.is_private() => Some(v4.ip),
                _ => None,
            })
    })
}
