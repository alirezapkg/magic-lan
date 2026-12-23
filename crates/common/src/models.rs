use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandshakeRequest {
    pub username: String,
    pub password: String,
    pub requested_ip: Option<Ipv4Addr>,
    pub client_name: String,
    pub transports: Vec<TransportKind>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandshakeResponse {
    pub assigned_ip: Ipv4Addr,
    pub subnet_prefix: u8,
    pub mtu: u16,
    pub heartbeat_interval_ms: u32,
    pub selected_transport: TransportKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportKind {
    Udp,
    Tcp,
    Tls,
}
