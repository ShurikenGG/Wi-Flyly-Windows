use crate::history::{HistoryEntry, HistoryStore};
use crate::identity::DeviceIdentity;
use crate::pairing::{b64_decode, compute_commitment, compute_sas_code, generate_nonce};
use crate::protocol::{
    ClipboardPayload, FileCompleteRequest, PairConfirmRequest, PairConfirmResponse,
    PairRevealRequest, PairStartRequest, PairStartResponse, TransferFileMeta,
    TransferOfferRequest, TransferStateResponse,
};
use crate::storage::hash_prefix;
use crate::transfer::{now_ms, OutgoingTransferSession, TransferManager};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1::SendRequest;
use hyper::body::Frame;
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use sha2::Digest;
use std::convert::Infallible;
use std::error::Error as StdError;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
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

    async fn connect<B>(
        &self,
        addr: SocketAddr,
        expected_peer_id: Option<String>,
    ) -> Result<(SendRequest<B>, tokio::task::JoinHandle<()>), String>
    where
        B: hyper::body::Body + Send + 'static,
        B::Data: Send,
        B::Error: Into<Box<dyn StdError + Send + Sync>>,
    {
        let client_cfg = self.identity.build_client_config(expected_peer_id)?;
        let connector = TlsConnector::from(client_cfg);
        let tcp = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(addr))
            .await
            .map_err(|_| "Connection timed out".to_string())?
            .map_err(|e| format!("TCP connect failed: {e}"))?;
        let server_name = ServerName::try_from("wiflyly.local").unwrap();
        let tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| format!("TLS handshake failed: {e}"))?;
        let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|e| format!("HTTP handshake failed: {e}"))?;
        let conn = tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok((sender, conn))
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
        if !(200..300).contains(&status) {
            return Err(match status {
                403 => "Not paired with this device. Pair first.".to_string(),
                404 => "Transfer was declined or cancelled".to_string(),
                429 => "Too many pairing attempts. Wait a minute.".to_string(),
                _ => format!("Peer returned status {status}"),
            });
        }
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
        let (mut sender, _conn) = self.connect::<Full<Bytes>>(addr, expected_peer_id).await?;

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
        let fp_a = b64_decode(&self.identity.device_id)?;
        let commit = compute_commitment(&fp_a, &b64_decode(&nonce_a)?);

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
            &fp_a,
            &b64_decode(&peer_id)?,
            &b64_decode(&nonce_a)?,
            &b64_decode(&start_resp.nonce_b)?,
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
        let mut metas = Vec::new();
        let mut total_bytes = 0u64;
        // The id depends only on who sends what to whom, so sending the same
        // files again after a dropped connection resumes the partial files.
        let mut id_hash = sha2::Sha256::new();
        id_hash.update(self.identity.device_id.as_bytes());
        id_hash.update(peer_id.as_bytes());

        for (idx, item) in items.iter().enumerate() {
            let meta = match std::fs::metadata(&item.local_path) {
                Ok(m) => m,
                Err(e) => {
                    let msg = format!("Cannot read {}: {e}", item.rel_path);
                    self.record_failure(&peer_name, &item.rel_path, &msg);
                    return Err(msg);
                }
            };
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

            id_hash.update(item.rel_path.as_bytes());
            id_hash.update([0u8]);
            id_hash.update(size.to_be_bytes());
            id_hash.update(modified.to_be_bytes());

            total_bytes += size;
            metas.push(TransferFileMeta {
                file_id: format!("f{}", idx + 1),
                path: item.rel_path.clone(),
                size,
                mime,
                modified,
            });
        }

        let transfer_id = hex::encode(&id_hash.finalize()[..16]);
        let first_file = metas.first().map(|m| m.path.clone()).unwrap_or_default();

        {
            let mut outgoing = self.transfers.outgoing.write().unwrap();
            if outgoing.contains_key(&transfer_id) {
                return Err("These files are already being sent to this device".into());
            }
            outgoing.insert(
                transfer_id.clone(),
                OutgoingTransferSession {
                    transfer_id: transfer_id.clone(),
                    peer_id: peer_id.clone(),
                    peer_name: peer_name.clone(),
                    state: "pending".to_string(),
                    current_file: first_file.clone(),
                    total_bytes,
                    transferred_bytes: 0,
                    window_start: Instant::now(),
                    window_bytes: 0,
                    speed_bps: 0,
                },
            );
        }

        let result = self
            .run_batch(addr, &peer_id, &peer_name, &transfer_id, &items, &metas)
            .await;

        // A missing entry means the local user pressed Cancel.
        let cancelled = self
            .transfers
            .outgoing
            .write()
            .unwrap()
            .remove(&transfer_id)
            .is_none();
        if cancelled {
            let _ = self
                .send_raw(
                    addr,
                    Some(peer_id),
                    Method::DELETE,
                    &format!("/v1/transfers/{transfer_id}"),
                    None::<&()>,
                )
                .await;
            return Ok(());
        }
        if let Err(e) = &result {
            self.record_failure(&peer_name, &first_file, e);
        }
        result
    }

    fn record_failure(&self, peer_name: &str, file_name: &str, reason: &str) {
        self.history.record(HistoryEntry {
            id: uuid::Uuid::new_v4().to_string(),
            direction: "sent".to_string(),
            peer_name: peer_name.to_string(),
            file_name: format!("{file_name}: {reason}"),
            saved_path: String::new(),
            size: 0,
            timestamp_ms: now_ms(),
            success: false,
        });
    }

    fn is_cancelled(&self, transfer_id: &str) -> bool {
        !self.transfers.outgoing.read().unwrap().contains_key(transfer_id)
    }

    fn set_outgoing_state(&self, transfer_id: &str, state: &str) {
        if let Some(s) = self.transfers.outgoing.write().unwrap().get_mut(transfer_id) {
            s.state = state.to_string();
        }
    }

    /// Waits while the receiver is deciding or has paused. The flag in the
    /// result says whether it was paused.
    async fn wait_until_accepted(
        &self,
        addr: SocketAddr,
        peer_id: &str,
        transfer_id: &str,
    ) -> Result<(TransferStateResponse, bool), String> {
        let mut was_paused = false;
        loop {
            if self.is_cancelled(transfer_id) {
                return Err("Cancelled".into());
            }
            let (_, resp): (u16, TransferStateResponse) = self
                .send_json(
                    addr,
                    Some(peer_id.to_string()),
                    Method::GET,
                    &format!("/v1/transfers/{transfer_id}"),
                    None::<&()>,
                )
                .await?;
            match resp.state.as_str() {
                "accepted" => {
                    self.set_outgoing_state(transfer_id, "accepted");
                    return Ok((resp, was_paused));
                }
                "paused" => {
                    was_paused = true;
                    self.set_outgoing_state(transfer_id, "paused");
                }
                "pending" => {}
                other => return Err(format!("Transfer declined ({other})")),
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    async fn run_batch(
        &self,
        addr: SocketAddr,
        peer_id: &str,
        peer_name: &str,
        transfer_id: &str,
        items: &[OutgoingItem],
        metas: &[TransferFileMeta],
    ) -> Result<(), String> {
        let offer = TransferOfferRequest {
            transfer_id: transfer_id.to_string(),
            files: metas.to_vec(),
        };

        let (_, mut state_resp): (u16, TransferStateResponse) = self
            .send_json(
                addr,
                Some(peer_id.to_string()),
                Method::POST,
                "/v1/transfers",
                Some(&offer),
            )
            .await?;

        if state_resp.state == "accepted" {
            self.set_outgoing_state(transfer_id, "accepted");
        } else {
            state_resp = self.wait_until_accepted(addr, peer_id, transfer_id).await?.0;
        }

        let offset_of = |resp: &TransferStateResponse, file_id: &str| {
            resp.files
                .iter()
                .find(|f| f.file_id == file_id)
                .map(|f| f.offset)
                .unwrap_or(0)
        };
        let mut done_before = 0u64;

        for (item, meta) in items.iter().zip(metas.iter()) {
            let mut offset = offset_of(&state_resp, &meta.file_id);
            let mut failures = 0;

            let sha_hex = loop {
                if let Some(s) = self.transfers.outgoing.write().unwrap().get_mut(transfer_id) {
                    s.current_file = meta.path.clone();
                    s.transferred_bytes = done_before + offset;
                } else {
                    return Err("Cancelled".into());
                }

                match self
                    .stream_single_file(addr, peer_id, transfer_id, &meta.file_id, &item.local_path, meta.size, offset)
                    .await
                {
                    Ok(sha) => break sha,
                    Err(e) => {
                        let (resp, was_paused) =
                            self.wait_until_accepted(addr, peer_id, transfer_id).await?;
                        if !was_paused {
                            failures += 1;
                            if failures >= 3 {
                                return Err(e);
                            }
                            tokio::time::sleep(Duration::from_secs(1)).await;
                        }
                        offset = offset_of(&resp, &meta.file_id);
                        state_resp = resp;
                    }
                }
            };

            let (comp_status, _) = self
                .send_raw(
                    addr,
                    Some(peer_id.to_string()),
                    Method::POST,
                    &format!("/v1/transfers/{transfer_id}/files/{}/complete", meta.file_id),
                    Some(&FileCompleteRequest { sha256: sha_hex }),
                )
                .await?;

            if comp_status != 204 {
                return Err(format!("Checksum confirmation failed ({comp_status})"));
            }
            done_before += meta.size;

            self.history.record(HistoryEntry {
                id: uuid::Uuid::new_v4().to_string(),
                direction: "sent".to_string(),
                peer_name: peer_name.to_string(),
                file_name: meta.path.clone(),
                saved_path: item.local_path.to_string_lossy().to_string(),
                size: meta.size,
                timestamp_ms: now_ms(),
                success: true,
            });
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn stream_single_file(
        &self,
        addr: SocketAddr,
        peer_id: &str,
        transfer_id: &str,
        file_id: &str,
        local_path: &Path,
        total_size: u64,
        offset: u64,
    ) -> Result<String, String> {
        if offset > total_size {
            return Err("Receiver reported an invalid offset".into());
        }
        let content_len = total_size - offset;
        let (mut sender, conn) = self
            .connect::<ChannelBody>(addr, Some(peer_id.to_string()))
            .await?;

        let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(4);
        let path_clone = local_path.to_path_buf();
        let transfers_clone = self.transfers.clone();
        let tid_clone = transfer_id.to_string();

        let reader_handle = tokio::task::spawn_blocking(move || -> Result<String, String> {
            let mut hasher = hash_prefix(&path_clone, offset).map_err(|e| e.to_string())?;
            let mut file = File::open(&path_clone).map_err(|e| e.to_string())?;
            file.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
            let mut buf = vec![0u8; 256 * 1024];
            let mut remaining = content_len;

            while remaining > 0 {
                let want = remaining.min(buf.len() as u64) as usize;
                let n = file.read(&mut buf[..want]).map_err(|e| e.to_string())?;
                if n == 0 {
                    return Err("File changed while sending".into());
                }
                remaining -= n as u64;
                let slice = &buf[..n];
                hasher.update(slice);

                match transfers_clone.outgoing.write().unwrap().get_mut(&tid_clone) {
                    Some(s) => {
                        s.transferred_bytes += n as u64;
                        s.window_bytes += n as u64;
                        let elapsed = s.window_start.elapsed().as_secs_f64();
                        if elapsed >= 2.0 {
                            s.speed_bps = (s.window_bytes as f64 / elapsed) as u64;
                            s.window_bytes = 0;
                            s.window_start = Instant::now();
                        }
                    }
                    None => return Err("Cancelled".into()),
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

        let uri = format!("/v1/transfers/{transfer_id}/files/{file_id}?offset={offset}");
        let req = Request::builder()
            .method(Method::PUT)
            .uri(&uri)
            .header("Host", "wiflyly.local")
            .header("Content-Length", content_len.to_string())
            .body(ChannelBody { rx })
            .map_err(|e| e.to_string())?;

        let status = match sender.send_request(req).await {
            Ok(res) => res.status().as_u16(),
            Err(e) => {
                conn.abort();
                return Err(format!("PUT failed: {e}"));
            }
        };
        if status != 204 {
            // Drops the body, which also stops the reader thread.
            conn.abort();
            return Err(format!("Peer returned status {status} during upload"));
        }
        reader_handle.await.map_err(|e| e.to_string())?
    }
}

/// Streams a request or response body from a bounded channel.
pub struct ChannelBody {
    pub rx: mpsc::Receiver<Result<Frame<Bytes>, Infallible>>,
}

impl hyper::body::Body for ChannelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx)
    }
}
