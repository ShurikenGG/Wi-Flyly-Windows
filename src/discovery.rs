use crate::config::AppConfig;
use if_addrs::{get_if_addrs, IfAddr};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::time::sleep;

pub const DISCOVERY_PORT: u16 = 47819;
pub const TLS_PORT: u16 = 47820;
pub const MULTICAST_ADDR: Ipv4Addr = Ipv4Addr::new(239, 255, 77, 77);
pub const MAGIC: &[u8; 4] = b"WFLY";
pub const PROTOCOL_VERSION: u8 = 0x01;
pub const MAX_DATAGRAM_SIZE: usize = 1200;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketType {
    Query = 1,
    Announce = 2,
    Reply = 3,
    Bye = 4,
}

impl PacketType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Query),
            2 => Some(Self::Announce),
            3 => Some(Self::Reply),
            4 => Some(Self::Bye),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryPayload {
    pub id: String,
    pub name: String,
    pub os: String,
    pub port: u16,
}

#[derive(Debug, Clone)]
pub struct DiscoveredPeer {
    pub id: String,
    pub name: String,
    pub os: String,
    pub addr: SocketAddr,
    pub last_seen: Instant,
}

pub fn encode_packet(pkt_type: PacketType, payload: &DiscoveryPayload) -> Result<Vec<u8>, String> {
    let json = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    let total = 8 + json.len();
    if total > MAX_DATAGRAM_SIZE {
        return Err("Discovery packet exceeds 1200 bytes".into());
    }
    let mut buf = Vec::with_capacity(total);
    buf.extend_from_slice(MAGIC);
    buf.push(PROTOCOL_VERSION);
    buf.push(pkt_type as u8);
    buf.extend_from_slice(&(json.len() as u16).to_be_bytes());
    buf.extend_from_slice(&json);
    Ok(buf)
}

pub fn decode_packet(buf: &[u8]) -> Result<(PacketType, DiscoveryPayload), String> {
    if buf.len() < 8 || buf.len() > MAX_DATAGRAM_SIZE {
        return Err("Invalid datagram length".into());
    }
    if &buf[0..4] != MAGIC {
        return Err("Invalid magic".into());
    }
    if buf[4] != PROTOCOL_VERSION {
        return Err("Unsupported version".into());
    }
    let pkt_type = PacketType::from_u8(buf[5]).ok_or("Invalid packet type")?;
    let len = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    if buf.len() < 8 + len {
        return Err("Truncated JSON payload".into());
    }
    let payload: DiscoveryPayload =
        serde_json::from_slice(&buf[8..8 + len]).map_err(|e| e.to_string())?;
    Ok((pkt_type, payload))
}

pub struct DiscoveryService {
    pub own_id: String,
    pub config: Arc<RwLock<AppConfig>>,
    pub peers: Arc<RwLock<HashMap<String, DiscoveredPeer>>>,
}

impl DiscoveryService {
    pub fn new(own_id: String, config: Arc<RwLock<AppConfig>>) -> Self {
        Self {
            own_id,
            config,
            peers: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub async fn run(self: Arc<Self>) -> Result<(), String> {
        let sock = bind_discovery_socket()?;
        let socket = Arc::new(sock);

        // Receiver loop
        let rx_self = self.clone();
        let rx_sock = socket.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; MAX_DATAGRAM_SIZE];
            loop {
                if let Ok((n, src)) = rx_sock.recv_from(&mut buf).await {
                    if let Ok((pkt_type, payload)) = decode_packet(&buf[..n]) {
                        if payload.id == rx_self.own_id {
                            continue;
                        }
                        match pkt_type {
                            PacketType::Bye => {
                                rx_self.peers.write().unwrap().remove(&payload.id);
                            }
                            PacketType::Query | PacketType::Announce | PacketType::Reply => {
                                let peer_addr = SocketAddr::new(src.ip(), payload.port);
                                rx_self.peers.write().unwrap().insert(
                                    payload.id.clone(),
                                    DiscoveredPeer {
                                        id: payload.id,
                                        name: payload.name,
                                        os: payload.os,
                                        addr: peer_addr,
                                        last_seen: Instant::now(),
                                    },
                                );
                                if pkt_type == PacketType::Query {
                                    let is_disc = rx_self.config.read().unwrap().discoverable;
                                    if is_disc {
                                        if let Ok(reply) = rx_self.build_packet(PacketType::Reply) {
                                            let _ = rx_sock.send_to(&reply, src).await;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });

        // Initial burst QUERY at 0ms, 200ms, 600ms
        for delay in [0u64, 200, 400] {
            if delay > 0 {
                sleep(Duration::from_millis(delay)).await;
            }
            self.broadcast(&socket, PacketType::Query).await;
        }

        // Periodic ANNOUNCE every 5s + peer expiry (> 15s)
        loop {
            sleep(Duration::from_secs(5)).await;
            self.peers
                .write()
                .unwrap()
                .retain(|_, p| p.last_seen.elapsed() <= Duration::from_secs(15));

            if self.config.read().unwrap().discoverable {
                self.broadcast(&socket, PacketType::Announce).await;
            }
        }
    }

    pub fn build_packet(&self, pkt_type: PacketType) -> Result<Vec<u8>, String> {
        let name = self.config.read().unwrap().device_name.clone();
        let payload = DiscoveryPayload {
            id: self.own_id.clone(),
            name,
            os: "windows".to_string(),
            port: TLS_PORT,
        };
        encode_packet(pkt_type, &payload)
    }

    async fn broadcast(&self, socket: &UdpSocket, pkt_type: PacketType) {
        let Ok(pkt) = self.build_packet(pkt_type) else {
            return;
        };
        let mut targets = vec![SocketAddr::V4(SocketAddrV4::new(
            MULTICAST_ADDR,
            DISCOVERY_PORT,
        ))];

        if let Ok(ifaces) = get_if_addrs() {
            for iface in ifaces {
                if iface.is_loopback() {
                    continue;
                }
                if let IfAddr::V4(v4) = iface.addr {
                    if let Some(bcast) = v4.broadcast {
                        targets.push(SocketAddr::V4(SocketAddrV4::new(bcast, DISCOVERY_PORT)));
                    }
                }
            }
        }

        for target in targets {
            let _ = socket.send_to(&pkt, target).await;
        }
    }
}

fn bind_discovery_socket() -> Result<UdpSocket, String> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| format!("UDP socket error: {e}"))?;
    socket.set_reuse_address(true).map_err(|e| e.to_string())?;
    socket.set_broadcast(true).map_err(|e| e.to_string())?;
    socket
        .set_nonblocking(true)
        .map_err(|e| e.to_string())?;

    let addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, DISCOVERY_PORT);
    socket
        .bind(&addr.into())
        .map_err(|e| format!("UDP bind 47819 failed: {e}"))?;

    let _ = socket.join_multicast_v4(&MULTICAST_ADDR, &Ipv4Addr::UNSPECIFIED);
    if let Ok(ifaces) = get_if_addrs() {
        for iface in ifaces {
            if let IfAddr::V4(ref v4) = iface.addr {
                if !iface.is_loopback() {
                    let _ = socket.join_multicast_v4(&MULTICAST_ADDR, &v4.ip);
                }
            }
        }
    }

    UdpSocket::from_std(socket.into()).map_err(|e| e.to_string())
}
