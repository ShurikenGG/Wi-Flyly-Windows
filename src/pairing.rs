use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

const PAIR_LIFETIME: Duration = Duration::from_secs(120);

/// Decode a base64url (no padding) value into the raw bytes that the protocol
/// hashes. Android hashes the raw 32-byte digests, never their base64 text.
pub fn b64_decode(text: &str) -> Result<Vec<u8>, String> {
    URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|e| format!("Invalid base64url value {text:?}: {e}"))
}

pub fn generate_nonce() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// `fp_a` and `nonce_a` are the raw 32-byte values, not their base64 text.
/// Must stay byte-identical to `Protocol::commitment` on Android.
pub fn compute_commitment(fp_a: &[u8], nonce_a: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"wf-commit");
    hasher.update(fp_a);
    hasher.update(nonce_a);
    URL_SAFE_NO_PAD.encode(hasher.finalize())
}

/// All four arguments are raw 32-byte values. Must stay byte-identical to
/// `Protocol::sasCode` on Android (big-endian first four bytes, mod 10000).
pub fn compute_sas_code(fp_a: &[u8], fp_b: &[u8], nonce_a: &[u8], nonce_b: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"wf-sas");
    hasher.update(fp_a);
    hasher.update(fp_b);
    hasher.update(nonce_a);
    hasher.update(nonce_b);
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
    /// (accepted, trust) chosen by the local user. Stored so that it is not lost
    /// when the user answers before the remote device sends its confirmation.
    pub decision: Option<(bool, bool)>,
}

#[derive(Default)]
pub struct PairingManager {
    sessions: RwLock<HashMap<String, PendingIncomingPair>>,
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

    pub fn revoke_session_peer(&self, peer_id: &str) {
        self.session_approved_peers.write().unwrap().remove(peer_id);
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
            decision: None,
        };
        self.sessions.write().unwrap().insert(pair_id.clone(), entry);
        (pair_id, nonce_b)
    }

    pub fn reveal_incoming(
        &self,
        pair_id: &str,
        peer_id: &str,
        nonce_a: &str,
        own_fp: &str,
    ) -> Result<String, String> {
        let mut sessions = self.sessions.write().unwrap();
        let session = sessions.get_mut(pair_id).ok_or("Unknown pairId")?;
        if session.peer_id != peer_id || session.sas_code.is_some() {
            return Err("Pairing request not valid for this device".into());
        }
        if session.created_at.elapsed() > PAIR_LIFETIME {
            sessions.remove(pair_id);
            return Err("Pairing expired".into());
        }
        let fp_a = b64_decode(&session.peer_id)?;
        let n_a = b64_decode(nonce_a)?;
        if compute_commitment(&fp_a, &n_a) != session.commit_a {
            sessions.remove(pair_id);
            return Err("Commitment verification failed".into());
        }
        let code = compute_sas_code(
            &fp_a,
            &b64_decode(own_fp)?,
            &n_a,
            &b64_decode(&session.nonce_b)?,
        );
        session.sas_code = Some(code.clone());
        Ok(code)
    }

    /// Prompts that still need an answer from the local user.
    pub fn active_prompts(&self) -> Vec<PendingIncomingPair> {
        let mut sessions = self.sessions.write().unwrap();
        sessions.retain(|_, s| s.created_at.elapsed() <= PAIR_LIFETIME);
        sessions
            .values()
            .filter(|s| s.sas_code.is_some() && s.decision.is_none())
            .cloned()
            .collect()
    }

    pub fn resolve_user_decision(&self, pair_id: &str, accepted: bool, trust: bool) {
        if let Some(s) = self.sessions.write().unwrap().get_mut(pair_id) {
            s.decision = Some((accepted, trust));
        }
    }

    pub async fn wait_for_local_decision(
        &self,
        pair_id: &str,
        peer_id: &str,
    ) -> Result<(PendingIncomingPair, bool, bool), String> {
        loop {
            {
                let mut sessions = self.sessions.write().unwrap();
                let s = sessions.get(pair_id).ok_or("Unknown pairId")?;
                if s.peer_id != peer_id || s.sas_code.is_none() {
                    return Err("Pairing request not valid for this device".into());
                }
                if let Some((accepted, trust)) = s.decision {
                    let s = sessions.remove(pair_id).ok_or("Unknown pairId")?;
                    return Ok((s, accepted, trust));
                }
                if s.created_at.elapsed() > PAIR_LIFETIME {
                    sessions.remove(pair_id);
                    return Err("Pairing timed out".into());
                }
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
}
