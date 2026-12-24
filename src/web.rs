use crate::clipboard::ClipboardGuard;
use crate::config::AppConfig;
use crate::storage::{
    cleanup_part_file, finalize_part_file, hash_prefix, part_paths, resolve_destination_path,
    sanitize_relative_path,
};
use crate::transfer::{open_part_for_offset, write_all_to_part};
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use http_body_util::BodyExt;
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const PORTAL_HTML: &str = include_str!("../web/index.html");

#[derive(Debug, Clone, Serialize)]
pub struct SharedWebFile {
    pub id: String,
    pub name: String,
    pub size: u64,
    #[serde(skip_serializing)]
    pub local_path: PathBuf,
}

#[derive(Debug, Clone)]
pub struct PortalStatus {
    pub active: bool,
    pub url: String,
    pub pin_code: String,
}

pub struct WebPortalManager {
    config: Arc<RwLock<AppConfig>>,
    clipboard: Arc<ClipboardGuard>,
    inner: RwLock<Option<ActivePortal>>,
}

struct ActivePortal {
    url: String,
    token: String,
    pin_code: String,
    cookies: HashSet<String>,
    shared_files: Vec<SharedWebFile>,
    uploads: HashMap<String, (PathBuf, PathBuf, PathBuf, u64)>,
    last_activity: Instant,
    failed_attempts: HashMap<IpAddr, u32>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl WebPortalManager {
    pub fn new(config: Arc<RwLock<AppConfig>>, clipboard: Arc<ClipboardGuard>) -> Arc<Self> {
        Arc::new(Self {
            config,
            clipboard,
            inner: RwLock::new(None),
        })
    }

    pub fn status(&self) -> PortalStatus {
        
