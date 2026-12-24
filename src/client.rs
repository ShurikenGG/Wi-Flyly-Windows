use crate::history::{HistoryEntry, HistoryStore};
use crate::identity::DeviceIdentity;
use crate::pairing::{compute_commitment, compute_sas_code, generate_nonce};
use crate::protocol::{
    ClipboardPayload, FileCompleteRequest, PairConfirmRequest, PairConfirmResponse,
    PairRevealRequest, PairStartRequest, PairStartResponse, TransferFileMeta,
    TransferOfferRequest, TransferStateResponse,
};
use crate::storage::hash_prefix;
use crate::transfer::{now_ms, OutgoingTransferSession, TransferManager};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Frame;
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use sha2::Digest;
use std::convert::Infallible;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;

pub struct OutgoingItem {
    pub local_path: PathBuf,
    pub rel_path: String,
}

pub struct PeerClient {
    identity: DeviceIdentity,
    transfers: Arc<TransferManager>,
    history: Arc<HistoryStore>,
}

impl PeerClient {
    pub fn new(
        identity: DeviceIdentity,
        transfers: Arc<TransferManager>,
        history: Arc<HistoryStore>,
    ) -> Self {
        Self {
            identity,
            transfers,
            history,
        }
    }

    async fn send_json<Req: serde::Serialize, Resp: serde::de::DeserializeOwned>(
        &self,
        addr: SocketAddr,
        expected_peer_id: Option<String>,
        method: Method,
        path: &str,
        body: Option<&Req>,
    ) -> Result<(u16, Resp), String> {
        let (status, bytes) = self
            .send_raw(addr, expected_peer_id, method, path, body)
            .await?;
        let parsed: Resp = serde_json::from_slice(&bytes)
            .map_err(|e| format!("Invalid JSON from peer ({status}): {e}"))?;
        Ok((status, parsed))
    }

    async fn send_raw<Req: serde::Serialize>(
        &self,
        addr: SocketAddr,
        expected_peer_id: Option<String>,
        method: Method,
        path: &str,
        body: Option<&Req>,
    ) -> Result<(u16, Bytes), String> {
        let client_cfg = self.identity.build_client_config(expected_peer_id)?;
        let connector = TlsConnector::from(client_cfg);
        let tcp = TcpStream::connect(addr)
            .await
            .map_err(|e| format!("TCP connect failed: {e}"))?;
        let server_name = ServerName::try_from("wiflyly.local").unwrap();
        let tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| format!("TLS handshake failed: {e}"))?;

        let io = TokioIo::new(tls);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| format!("HTTP handshake failed: {e}"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let payload = match body {
            Some(b) => serde_json::to_vec(b).map_err(|e| e.to_string())?,
            None => Vec::new(),
        };

        let mut req_builder = Request::builder()
            .method(method)
            .uri(path)
            .header("Host", "wiflyly.local");
        if body.is_some() {
            req_builder = req_builder.header("Content-Type", "application/json");
        }
        let req = req_builder
            .body(Full::new(Bytes::from(payload)))
            .map_err(|e| e.to_string())?;

        let res = sender
            .send_request(req)
            .await
            .map_err(|e| format!("HTTP request failed: {e}"))?;
        let status = res.status().as_u16();
        let collected = res
            .into_body()
            .collect()
            .await
            .map_err(|e| e.to_string())?
            .to_bytes();
        Ok((status, collected))
    }

    pub async fn initiate_pairing(
        &self,
        addr: SocketAddr,
        peer_id: String,
        own_name: String,
    ) -> Result<(String, String), String> {
        let nonce_a = generate_nonce();
        let commit = compute_commitment(&self.identity.device_id, &nonce_a);

        let (_, start_resp): (u16, PairStartResponse) = self
            .send_json(
                addr,
                Some(peer_id.clone()),
                Method::POST,
                "/v1/pair/start",
                Some(&PairStartRequest {
                    name: own_name,
                    os: "windows".to_string(),
                    commit,
                }),
            )
            .await?;

        let (status, _) = self
            .send_raw(
                addr,
                Some(peer_id.clone()),
                Method::POST,
                "/v1/pair/reveal",
                Some(&PairRevealRequest {
                    pair_id: start_resp.pair_id.clone(),
                    nonce_a: nonce_a.clone(),
                }),
            )
            .await?;

        if status != 204 {
            return Err(format!("Reveal rejected with status {status}"));
        }

        let code = compute_sas_code(
            &self.identity.device_id,
            &peer_id,
            &nonce_a,
            &start_resp.nonce_b,
        );
        Ok((start_resp.pair_id, code))
    }

    pub async fn confirm_pairing(
        &self,
        addr: SocketAddr,
        peer_id: String,
        pair_id: String,
        trust: bool,
    ) -> Result<bool, String> {
        let (_, resp): (u16, PairConfirmResponse) = self
            .send_json(
                addr,
                Some(peer_id),
                Method::POST,
                "/v1/pair/confirm",
                Some(&PairConfirmRequest { pair_id, trust }),
            )
            .await?;
        Ok(resp.accepted)
    }

    pub async fn send_clipboard(
        &self,
        addr: SocketAddr,
        peer_id: String,
        payload: &ClipboardPayload,
    ) -> Result<(), String> {
        let (status, _) = self
            .send_raw(
                addr,
                Some(peer_id),
                Method::POST,
                "/v1/clipboard",
                Some(payload),
            )
            .await?;
        if status == 204 {
            Ok(())
        } else {
            Err(format!("Clipboard rejected ({status})"))
        }
    }

    pub async fn send_batch(
        &self,
        addr: SocketAddr,
        peer_id: String,
        peer_name: String,
        items: Vec<OutgoingItem>,
    ) -> Result<(), String> {
        let transfer_id = uuid::Uuid::new_v4().to_string();
        let mut metas = Vec::new();
        let mut total_bytes = 0u64;

        for (idx, item) in items.iter().enumerate() {
            let meta = std::fs::metadata(&item.local_path)
                .map_err(|e| format!("Cannot read {}: {e}", item.rel_path))?;
            let size = meta.len();
            let modified = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            let mime = mime_guess::from_path(&item.local_path)
                .first_or_octet_stream()
                .to_string();

            total_bytes += size;
            metas.push(TransferFileMeta {
                file_id: format!("f{}", idx + 1),
                path: item.rel_path.clone(),
                size,
                mime,
                modified,
            });
        }

        self.transfers.outgoing.write().unwrap().insert(
            transfer_id.clone(),
            OutgoingTransferSession {
                transfer_id: transfer_id.clone(),
                peer_id: peer_id.clone(),
                peer_name: peer_name.clone(),
                state: "pending".to_string(),
                current_file: metas.first().map(|m| m.path.clone()).unwrap_or_default(),
                total_bytes,
                transferred_bytes: 0,
                window_start: Instant::now(),
                window_bytes: 0,
                speed_bps: 0,
            },
        );

        let offer = TransferOfferRequest {
            transfer_id: transfer_id.clone(),
            files: metas.clone(),
        };

        let (mut status, mut state_resp): (u16, TransferStateResponse) = self
            .send_json(
                addr,
                Some(peer_id.clone()),
                Method::POST,
                "/v1/transfers",
                Some(&offer),
            )
            .await?;

        while status == 202 || state_resp.state == "pending" {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let res: (u16, TransferStateResponse) = self
                .send_json(
                    addr,
                    Some(peer_id.clone()),
                    Method::GET,
                    &format!("/v1/transfers/{transfer_id}"),
                    None::<&()>,
                )
                .await?;
            status = res.0;
            state_resp = res.1;
        }

        if state_resp.state != "accepted" {
            self.transfers.outgoing.write().unwrap().remove(&transfer_id);
            return Err(format!("Transfer declined ({})", state_resp.state));
        }

        if let Some(s) = self.transfers.outgoing.write().unwrap().get_mut(&transfer_id) {
            s.state = "accepted".to_string();
        }

        for (item, meta) in items.iter().zip(metas.iter()) {
            let offset = state_resp
                .files
                .iter()
                .find(|f| f.file_id == meta.file_id)
                .map(|f| f.offset)
                .unwrap_or(0);

            if let Some(s) = self.transfers.outgoing.write().unwrap().get_mut(&transfer_id) {
                s.current_file = meta.path.clone();
                s.transferred_bytes += offset;
            }

            let sha_hex = self
                .stream_single_file(addr, &peer_id, &transfer_id, &meta.file_id, &item.local_path, meta.size, offset)
                .await?;

            let (comp_status, _) = self
                .send_raw(
                    addr,
                    Some(peer_id.clone()),
                    Method::POST,
                    &format!("/v1/transfers/{transfer_id}/files/{}/complete", meta.file_id),
                    Some(&FileCompleteRequest { sha256: sha_hex }),
                )
                .await?;

            if comp_status != 204 {
                self.transfers.outgoing.write().unwrap().remove(&transfer_id);
                return Err(format!("Checksum confirmation failed ({comp_status})"));
            }

            self.history.record(HistoryEntry {
                id: uuid::Uuid::new_v4().to_string(),
                direction: "sent".to_string(),
                peer_name: peer_name.clone(),
                file_name: meta.path.clone(),
                saved_path: item.local_path.to_string_lossy().to_string(),
                size: meta.size,
                timestamp_ms: now_ms(),
                success: true,
            });
        }

        self.transfers.outgoing.write().unwrap().remove(&transfer_id);
        Ok(())
    }

    async fn stream_single_file(
        &self,
        addr: SocketAddr,
        peer_id: &str,
        transfer_id: &str,
        file_id: &str,
        local_path: &PathBuf,
        total_size: u64,
        offset: u64,
    ) -> Result<String, String> {
        let mut hasher = hash_prefix(local_path, offset).map_err(|e| e.to_string())?;
        let content_len = total_size - offset;

        let client_cfg = self.identity.build_client_config(Some(peer_id.to_string()))?;
        let connector = TlsConnector::from(client_cfg);
        let tcp = TcpStream::connect(addr)
            .await
            .map_err(|e| format!("Stream TCP failed: {e}"))?;
        let server_name = ServerName::try_from("wiflyly.local").unwrap();
        let tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| format!("Stream TLS failed: {e}"))?;

        let io = TokioIo::new(tls);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| e.to_string())?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let (tx, mut rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(4);
        let path_clone = local_path.clone();
        let transfers_clone = self.transfers.clone();
        let tid_clone = transfer_id.to_string();

        let reader_handle = tokio::task::spawn_blocking(move || -> Result<String, String> {
            let mut file = File::open(&path_clone).map_err(|e| e.to_string())?;
            file.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
            let mut buf = vec![0u8; 256 * 1024];

            loop {
                let n = file.read(&mut buf).map_err(|e| e.to_string())?;
                if n == 0 {
                    break;
                }
                let slice = &buf[..n];
                hasher.update(slice);

                if let Some(s) = transfers_clone.outgoing.write().unwrap().get_mut(&tid_clone) {
                    s.transferred_bytes += n as u64;
                    s.window_bytes += n as u64;
                    let elapsed = s.window_start.elapsed().as_secs_f64();
                    if elapsed >= 2.0 {
                        s.speed_bps = (s.window_bytes as f64 / elapsed) as u64;
                        s.window_bytes = 0;
                        s.window_start = Instant::now();
                    }
                }

                if tx
                    .blocking_send(Ok(Frame::data(Bytes::copy_from_slice(slice))))
                    .is_err()
                {
                    return Err("Receiver closed stream".into());
                }
            }
            Ok(hex::encode(hasher.finalize()))
        });

        let stream = futures_stream_from_mpsc(rx);
        let body = StreamBody::new(stream);
        let uri = format!("/v1/transfers/{transfer_id}/files/{file_id}?offset={offset}");

        let req = Request::builder()
            .method(Method::PUT)
            .uri(&uri)
            .header("Host", "wiflyly.local")
            .header("Content-Length", content_len.to_string())
            .body(body)
            .map_err(|e| e.to_string())?;

        let res = sender
            .send_request(req)
            .await
            .map_err(|e| format!("PUT failed: {e}"))?;
        let status = res.status().as_u16();
        let sha_hex = reader_handle.await.map_err(|e| e.to_string())??;

        if status != 204 {
            return Err(format!("Peer returned status {status} during upload"));
        }
        Ok(sha_hex)
    }
}

struct MpscFrameStream {
    rx: mpsc::Receiver<Result<Frame<Bytes>, Infallible>>,
}

fn futures_stream_from_mpsc(
    rx: mpsc::Receiver<Result<Frame<Bytes>, Infallible>>,
) -> MpscFrameStream {
    MpscFrameStream { rx }
}

impl hyper::body::Body for MpscFrameStream {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx)
    }
}
