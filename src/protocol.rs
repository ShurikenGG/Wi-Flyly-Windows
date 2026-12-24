use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceInfoResponse {
    pub id: String,
    pub name: String,
    pub os: String,
    #[serde(rename = "protocolVersion")]
    pub protocol_version: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairStartRequest {
    pub name: String,
    pub os: String,
    pub commit: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairStartResponse {
    #[serde(rename = "pairId")]
    pub pair_id: String,
    #[serde(rename = "nB")]
    pub nonce_b: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairRevealRequest {
    #[serde(rename = "pairId")]
    pub pair_id: String,
    #[serde(rename = "nA")]
    pub nonce_a: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairConfirmRequest {
    #[serde(rename = "pairId")]
    pub pair_id: String,
    pub trust: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairConfirmResponse {
    pub accepted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferFileMeta {
    #[serde(rename = "fileId")]
    pub file_id: String,
    pub path: String,
    pub size: u64,
    pub mime: String,
    pub modified: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferOfferRequest {
    #[serde(rename = "transferId")]
    pub transfer_id: String,
    pub files: Vec<TransferFileMeta>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileOffsetState {
    #[serde(rename = "fileId")]
    pub file_id: String,
    pub offset: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferStateResponse {
    pub state: String, // "pending" | "accepted" | "paused" | "completed" | "rejected"
    pub files: Vec<FileOffsetState>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileCompleteRequest {
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClipboardPayload {
    pub id: String,
    pub kind: String, // "text" | "url"
    pub text: String,
    #[serde(rename = "createdAt")]
    pub created_at: u64,
}
