use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

pub fn generate_nonce() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn compute_commitment(fp_a: &str, nonce_a: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"wf-commit");
    hasher.update(fp_a.as_bytes());
    hasher.update(nonce_a.as_bytes());
    URL_SAFE_NO_PAD.encode(hasher.finalize())
}

pub fn compute_sas_code(fp_a: &str, fp_b: &str, nonce_a: &str, nonce_b: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"wf-sas");
    hasher.update(fp_a.as_bytes());
    hasher.update(fp_b.as_bytes());
    hasher.update(nonce_a.as_bytes());
    hasher.update(nonce_b.as_bytes());
    let digest = hasher.finalize();
    let val = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 10_000;
    format!("{val:04}")
}

#[derive(Debug, Clone)]
pub struct PendingIncomingPair {
    pub pair_id: String,
    pub peer_id: String,
    pub peer_name: String,
    pub peer_os: String,
    pub commit_a: String,
    pub nonce_b: String,
    pub sas_code: Option<String>,
    pub created_at: Instant,
}

#[derive(Default)]
pub struct PairingManager {
    sessions: RwLock<HashMap<String, PendingIncomingPair>>,
    waiters: RwLock<HashMap<String, oneshot::Sender<(bool, bool)>>>,
    rate_limits: RwLock<HashMap<IpAddr, Vec<Instant>>>,
    session_approved_peers: RwLock<HashSet<String>>,
}

impl PairingManager {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn is_session_approved(&self, peer_id: &str) -> bool {
        self.session_approved_peers.read().unwrap().contains(peer_id)
    }

    pub fn approve_session_peer(&self, peer_id: String) {
        self.session_approved_peers.write().unwrap().insert(peer_id);
    }

    pub fn check_rate_limit(&self, ip: IpAddr) -> bool {
        let mut limits = self.rate_limits.write().unwrap();
        let entries = limits.entry(ip).or_default();
        entries.retain(|t| t.elapsed() < Duration::from_secs(60));
        if entries.len() >= 3 {
            return false;
        }
        entries.push(Instant::now());
        true
    }

    pub fn start_incoming(
        &self,
        peer_id: String,
        peer_name: String,
        peer_os: String,
        commit_a: String,
    ) -> (String, String) {
        let pair_id = uuid::Uuid::new_v4().to_string();
        let nonce_b = generate_nonce();
        let entry = PendingIncomingPair {
            pair_id: pair_id.clone(),
            peer_id,
            peer_name,
            peer_os,
            commit_a,
            nonce_b: nonce_b.clone(),
            sas_code: None,
            created_at: Instant::now(),
        };
        self.sessions.write().unwrap().insert(pair_id.clone(), entry);
        (pair_id, nonce_b)
    }

    pub fn reveal_incoming(
        &self,
        pair_id: &str,
        nonce_a: &str,
        own_fp: &str,
    ) -> Result<String, String> {
        let mut sessions = self.sessions.write().unwrap();
        let session = sessions.get_mut(pair_id).ok_or("Unknown pairId")?;
        if session.created_at.elapsed() > Duration::from_secs(60) {
            sessions.remove(pair_id);
            return Err("Pairing expired".into());
        }
        let expected_commit = compute_commitment(&session.peer_id, nonce_a);
        if expected_commit != session.commit_a {
            sessions.remove(pair_id);
            return Err("Commitment verification failed".into());
        }
        let code = compute_sas_code(&session.peer_id, own_fp, nonce_a, &session.nonce_b);
        session.sas_code = Some(code.clone());
        Ok(code)
    }

    pub fn active_prompts(&self) -> Vec<PendingIncomingPair> {
        let mut sessions = self.sessions.write().unwrap();
        sessions.retain(|_, s| s.created_at.elapsed() <= Duration::from_secs(60));
        sessions
            .values()
            .filter(|s| s.sas_code.is_some())
            .cloned()
            .collect()
    }

    pub fn resolve_user_decision(&self, pair_id: &str, accepted: bool, trust: bool) {
        if let Some(tx) = self.waiters.write().unwrap().remove(pair_id) {
            let _ = tx.send((accepted, trust));
        }
        if !accepted {
            self.sessions.write().unwrap().remove(pair_id);
        }
    }

    pub async fn wait_for_local_decision(&self, pair_id: &str) -> Result<(bool, bool), String> {
        let (tx, rx) = oneshot::channel();
        self.waiters
            .write()
            .unwrap()
            .insert(pair_id.to_string(), tx);

        let res = tokio::time::timeout(Duration::from_secs(60), rx)
            .await
            .map_err(|_| "Pairing timed out".to_string())?
            .map_err(|_| "Pairing cancelled".to_string())?;

        self.sessions.write().unwrap().remove(pair_id);
        Ok(res)
    }
}
