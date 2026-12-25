use crate::clipboard::ClipboardGuard;
use crate::config::{AppConfig, TrustedPeer};
use crate::discovery::TLS_PORT;
use crate::identity::{fingerprint_from_cert_der, DeviceIdentity};
use crate::pairing::PairingManager;
use crate::protocol::{
    ClipboardPayload, DeviceInfoResponse, FileCompleteRequest, PairConfirmRequest,
    PairConfirmResponse, PairRevealRequest, PairStartRequest, PairStartResponse,
    TransferOfferRequest,
};
use crate::transfer::{open_part_for_offset, write_all_to_part, TransferManager};
use axum::body::Body;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use http_body_util::BodyExt;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as HttpBuilder;
use serde::Deserialize;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, RwLock};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::Service;

#[derive(Clone)]
pub struct PeerContext {
    pub peer_id: String,
    pub remote_addr: SocketAddr,
}

#[derive(Clone)]
pub struct AppServerState {
    pub identity: DeviceIdentity,
    pub config: Arc<RwLock<AppConfig>>,
    pub pairing: Arc<PairingManager>,
    pub transfers: Arc<TransferManager>,
    pub clipboard: Arc<ClipboardGuard>,
}

#[derive(Deserialize)]
pub struct OffsetQuery {
    pub offset: u64,
}

pub async fn run_tls_server(state: AppServerState) -> Result<(), String> {
    let tls_cfg = state.identity.build_server_config()?;
    let acceptor = TlsAcceptor::from(tls_cfg);

    let bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, TLS_PORT));
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| format!("Failed to bind TCP {TLS_PORT}: {e}"))?;

    let app = build_router(state);

    loop {
        let (tcp, remote_addr) = match listener.accept().await {
            Ok(conn) => conn,
            Err(_) => continue,
        };

        let acceptor = acceptor.clone();
        let router = app.clone();

        tokio::spawn(async move {
            let Ok(tls_stream) = acceptor.accept(tcp).await else {
                return;
            };
            let (_, server_conn) = tls_stream.get_ref();
            let Some(certs) = server_conn.peer_certificates() else {
                return;
            };
            let Some(leaf) = certs.first() else {
                return;
            };
            let Ok(peer_id) = fingerprint_from_cert_der(leaf.as_ref()) else {
                return;
            };

            let peer_ctx = PeerContext {
                peer_id,
                remote_addr,
            };

            let io = TokioIo::new(tls_stream);
            let hyper_svc = hyper::service::service_fn(move |mut req: Request<hyper::body::Incoming>| {
                req.extensions_mut().insert(peer_ctx.clone());
                let mut svc = router.clone();
                async move { svc.call(req).await }
            });

            let _ = HttpBuilder::new(TokioExecutor::new())
                .http1_only()
                .serve_connection(io, hyper_svc)
                .await;
        });
    }
}

/// A peer may only touch transfers that it created itself.
fn may_access(state: &AppServerState, peer_id: &str, tid: &str) -> bool {
    is_authorized(state, peer_id) && !state.transfers.owned_by_other(tid, peer_id)
}

fn build_router(state: AppServerState) -> Router {
    Router::new()
        .route("/v1/info", get(handle_info))
        .route("/v1/pair/start", post(handle_pair_start))
        .route("/v1/pair/reveal", post(handle_pair_reveal))
        .route("/v1/pair/confirm", post(handle_pair_confirm))
        .route("/v1/transfers", post(handle_offer))
        .route("/v1/transfers/{tid}", get(handle_get_transfer))
        .route("/v1/transfers/{tid}/files/{fid}", put(handle_put_file))
        .route(
            "/v1/transfers/{tid}/files/{fid}/complete",
            post(handle_complete_file),
        )
        .route("/v1/transfers/{tid}/pause", post(handle_pause))
        .route("/v1/transfers/{tid}/resume", post(handle_resume))
        .route("/v1/transfers/{tid}", delete(handle_delete_transfer))
        .route("/v1/clipboard", post(handle_clipboard))
        .with_state(state)
}

fn is_authorized(state: &AppServerState, peer_id: &str) -> bool {
    state.config.read().unwrap().is_trusted(peer_id)
        || state.pairing.is_session_approved(peer_id)
}

async fn handle_info(State(state): State<AppServerState>) -> Json<DeviceInfoResponse> {
    let name = state.config.read().unwrap().device_name.clone();
    Json(DeviceInfoResponse {
        id: state.identity.device_id.clone(),
        name,
        os: "windows".to_string(),
        protocol_version: 1,
    })
}

async fn handle_pair_start(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<PeerContext>,
    Json(req): Json<PairStartRequest>,
) -> Response {
    if !state.pairing.check_rate_limit(ctx.remote_addr.ip()) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let (pair_id, nonce_b) =
        state
            .pairing
            .start_incoming(ctx.peer_id, req.name, req.os, req.commit);
    Json(PairStartResponse { pair_id, nonce_b }).into_response()
}

async fn handle_pair_reveal(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<PeerContext>,
    Json(req): Json<PairRevealRequest>,
) -> Response {
    match state
        .pairing
        .reveal_incoming(&req.pair_id, &ctx.peer_id, &req.nonce_a, &state.identity.device_id)
    {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(msg) => (StatusCode::BAD_REQUEST, msg).into_response(),
    }
}

async fn handle_pair_confirm(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<PeerContext>,
    Json(req): Json<PairConfirmRequest>,
) -> Response {
    match state
        .pairing
        .wait_for_local_decision(&req.pair_id, &ctx.peer_id)
        .await
    {
        Ok((meta, accepted, local_trust)) => {
            if accepted {
                state.pairing.approve_session_peer(ctx.peer_id.clone());
                // Only the local user's choice decides whether we trust the peer.
                if local_trust {
                    let mut cfg = state.config.write().unwrap();
                    cfg.trusted_peers.insert(
                        ctx.peer_id.clone(),
                        TrustedPeer {
                            id: ctx.peer_id,
                            name: meta.peer_name,
                            os: meta.peer_os,
                            added_at_ms: crate::transfer::now_ms(),
                        },
                    );
                    let _ = cfg.save();
                }
            }
            Json(PairConfirmResponse { accepted }).into_response()
        }
        Err(_) => StatusCode::REQUEST_TIMEOUT.into_response(),
    }
}

async fn handle_offer(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<PeerContext>,
    Json(offer): Json<TransferOfferRequest>,
) -> Response {
    if !is_authorized(&state, &ctx.peer_id) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let trusted = state.config.read().unwrap().is_trusted(&ctx.peer_id);
    let peer_name = state
        .config
        .read()
        .unwrap()
        .trusted_peers
        .get(&ctx.peer_id)
        .map(|p| p.name.clone())
        .unwrap_or_else(|| "Paired Device".to_string());

    match state
        .transfers
        .register_incoming_offer(ctx.peer_id, peer_name, trusted, offer)
    {
        Ok((code, resp)) => {
            let status = StatusCode::from_u16(code).unwrap_or(StatusCode::OK);
            (status, Json(resp)).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, e).into_response(),
    }
}

async fn handle_get_transfer(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<PeerContext>,
    Path(tid): Path<String>,
) -> Response {
    if !may_access(&state, &ctx.peer_id, &tid) {
        return StatusCode::FORBIDDEN.into_response();
    }
    match state.transfers.get_incoming_state(&tid) {
        Some(resp) => Json(resp).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn handle_put_file(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<PeerContext>,
    Path((tid, fid)): Path<(String, String)>,
    Query(q): Query<OffsetQuery>,
    body: Body,
) -> Response {
    if !may_access(&state, &ctx.peer_id, &tid) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let (part_path, total_size) = match state.transfers.prepare_chunk_write(&tid, &fid, q.offset) {
        Ok(v) => v,
        Err(code) => return StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_REQUEST).into_response(),
    };

    let mut file = match open_part_for_offset(&part_path, q.offset) {
        Ok(f) => f,
        Err(_) => return StatusCode::INSUFFICIENT_STORAGE.into_response(),
    };

    let mut written = q.offset;
    let mut stream = body.into_data_stream();
    while let Some(chunk_res) = stream.frame().await {
        let Ok(frame) = chunk_res else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        if let Some(bytes) = frame.data_ref() {
            written += bytes.len() as u64;
            if written > total_size {
                return StatusCode::PAYLOAD_TOO_LARGE.into_response();
            }
            if write_all_to_part(&mut file, bytes).is_err() {
                return StatusCode::INSUFFICIENT_STORAGE.into_response();
            }
            if !state
                .transfers
                .record_chunk_progress(&tid, &fid, bytes.len() as u64)
            {
                return StatusCode::LOCKED.into_response();
            }
        }
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn handle_complete_file(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<PeerContext>,
    Path((tid, fid)): Path<(String, String)>,
    Json(req): Json<FileCompleteRequest>,
) -> Response {
    if !may_access(&state, &ctx.peer_id, &tid) {
        return StatusCode::FORBIDDEN.into_response();
    }
    // Hashing a large file takes a while, so keep it off the async workers.
    let transfers = state.transfers.clone();
    let result = tokio::task::spawn_blocking(move || {
        transfers.complete_incoming_file(&tid, &fid, &req.sha256)
    })
    .await
    .unwrap_or(Err(500));
    match result {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(code) => StatusCode::from_u16(code).unwrap_or(StatusCode::UNPROCESSABLE_ENTITY).into_response(),
    }
}

async fn handle_pause(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<PeerContext>,
    Path(tid): Path<String>,
) -> Response {
    if !may_access(&state, &ctx.peer_id, &tid) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if state.transfers.set_incoming_state(&tid, "paused") {
        StatusCode::NO_CONTENT.into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

async fn handle_resume(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<PeerContext>,
    Path(tid): Path<String>,
) -> Response {
    if !may_access(&state, &ctx.peer_id, &tid) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if state.transfers.set_incoming_state(&tid, "accepted") {
        StatusCode::NO_CONTENT.into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

async fn handle_delete_transfer(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<PeerContext>,
    Path(tid): Path<String>,
) -> Response {
    if !may_access(&state, &ctx.peer_id, &tid) {
        return StatusCode::FORBIDDEN.into_response();
    }
    state.transfers.cancel_incoming(&tid);
    StatusCode::NO_CONTENT.into_response()
}

async fn handle_clipboard(
    State(state): State<AppServerState>,
    Extension(ctx): Extension<PeerContext>,
    Json(payload): Json<ClipboardPayload>,
) -> Response {
    if !is_authorized(&state, &ctx.peer_id) {
        return StatusCode::FORBIDDEN.into_response();
    }
    match state.clipboard.accept_incoming(&payload) {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(msg) => (StatusCode::BAD_REQUEST, msg).into_response(),
    }
}
