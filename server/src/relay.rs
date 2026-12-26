use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use bytes::Bytes;
use magic_lan_common::{MessageType, Packet, ProtocolError, TransportKind, MAX_FRAME_LEN};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::mpsc,
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, rustls::{pki_types::CertificateDer, ServerConfig as RustlsServerConfig}};

const STREAM_QUEUE: usize = 64;
const UDP_BUFFER: usize = 2048;
const MAX_UDP_PACKET: usize = 1500;
const CLIENT_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Handshake {
    username: String,
    password: String,
    requested_ip: Option<Ipv4Addr>,
    client_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct HandshakeReply {
    assigned_ip: Ipv4Addr,
    subnet_prefix: u8,
    mtu: u16,
    heartbeat_interval_ms: u32,
    selected_transport: TransportKind,
}

struct ClientSession {
    ip: Ipv4Addr,
    id: u64,
    user_id: i64,
    db_session_id: i64,
    _transport: TransportKind,
    stream_tx: Option<mpsc::Sender<Bytes>>,
    udp_addr: Option<SocketAddr>,
    last_seen: Instant,
}

type Sessions = Arc<Mutex<HashMap<String, ClientSession>>>;

#[derive(Debug, Error)]
enum RelayError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("protocol error: {0}")]
    Protocol(#[from] magic_lan_common::ProtocolError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid handshake or unknown message")]
    InvalidHandshake,
    #[error("authentication failed")]
    Authentication,
    #[error("client limit reached")]
    ClientLimit,
    #[error("virtual address pool exhausted")]
    AddressPoolExhausted,
    #[error("frame length is invalid")]
    InvalidFrame,
    #[error("session lock poisoned")]
    LockPoisoned,
}

static NEXT_SESSION_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn next_session_id() -> u64 { NEXT_SESSION_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed) }

fn session_key(peer: SocketAddr) -> String { peer.to_string() }

fn assigned_ip(source: IpAddr, requested: Option<Ipv4Addr>, sessions: &Sessions, max_clients: usize) -> Result<Ipv4Addr, RelayError> {
    let mut table = sessions.lock().map_err(|_| RelayError::LockPoisoned)?;
    table.retain(|_, client| client.last_seen.elapsed() < CLIENT_TIMEOUT);
    if table.len() >= max_clients { return Err(RelayError::ClientLimit); }
    if let Some(ip) = requested {
        if ip.octets()[..3] != [192, 168, 77] { return Err(RelayError::InvalidHandshake); }
        if table.values().any(|client| client.ip == ip) { return Err(RelayError::InvalidHandshake); }
        return Ok(ip);
    }
    let seed = match source { IpAddr::V4(v4) => u16::from(v4.octets()[2]) * 257 + u16::from(v4.octets()[3]), IpAddr::V6(_) => 0 };
    for offset in 0..254u16 {
        let host = 2 + (seed + offset) % 253;
        let candidate = Ipv4Addr::new(192, 168, 77, host as u8);
        if !table.values().any(|client| client.ip == candidate) { return Ok(candidate); }
    }
    Err(RelayError::AddressPoolExhausted)
}

async fn run_udp(bind: String, db: std::sync::Arc<crate::db::Database>, subnet: Ipv4Addr, prefix: u8, mtu: u16, max_clients: usize, sessions: Sessions) -> Result<(), RelayError> {
    let socket = Arc::new(UdpSocket::bind(&bind).await?);
    eprintln!("UDP relay listening on {bind}");
    let mut buffer = vec![0u8; UDP_BUFFER];
    loop {
        let (length, peer) = socket.recv_from(&mut buffer).await?;
        if length < 4 || length > MAX_UDP_PACKET { continue; }
        let raw = Bytes::copy_from_slice(&buffer[..length]);
        let packet = match Packet::decode(raw.clone()) {
            Ok(p) => p,
            Err(ProtocolError::UnsupportedVersion(v)) => {
                if let Ok(encoded) = Packet::new(MessageType::VersionMismatch, vec![v]).encode() {
                    let _ = socket.send_to(&encoded, peer).await;
                }
                continue;
            }
            Err(_) => continue,
        };
        match packet.message_type {
            MessageType::HandshakeRequest => {
                let Ok(handshake) = serde_json::from_slice::<Handshake>(&packet.body) else { continue };
                let auth = db.authenticate(&handshake.username, &handshake.password).unwrap_or(None);
                let (user_id, db_ip, allowed) = match auth { Some((uid, ip, true)) => (uid, ip, true), _ => { eprintln!("UDP auth failed for {}", handshake.username); continue; } };
                let _ = allowed;
                let requested = handshake.requested_ip.or_else(|| db_ip.and_then(|v| v.parse().ok()));
                if let Ok(mut t) = sessions.lock() { t.retain(|_, c| c.user_id != user_id); }
                let ip = match assigned_ip(peer.ip(), requested, &sessions, max_clients) {
                    Ok(ip) => ip,
                    Err(e) => { eprintln!("UDP assigned_ip failed for {}: {}", handshake.username, e); continue; }
                };
                let reply = HandshakeReply { assigned_ip: ip, subnet_prefix: prefix, mtu, heartbeat_interval_ms: 10_000, selected_transport: TransportKind::Udp };
                let Ok(body) = serde_json::to_vec(&reply) else { continue };
                let Ok(encoded) = Packet::new(MessageType::HandshakeResponse, body).encode() else { continue };
                if socket.send_to(&encoded, peer).await.is_err() { continue; }
                let db_session_id = db.record_session(user_id, &ip.to_string(), "udp").unwrap_or(0);
                let _ = db_session_id;
                if let Ok(mut table) = sessions.lock() {
                    table.insert(session_key(peer), ClientSession { ip, id: next_session_id(), user_id, db_session_id, _transport: TransportKind::Udp, stream_tx: None, udp_addr: Some(peer), last_seen: Instant::now() });
                    eprintln!("UDP session inserted for {} ip {} (table size {})", handshake.username, ip, table.len());
                } else {
                    eprintln!("UDP sessions lock poisoned");
                }
            }
            MessageType::Ping => {
                let rtt = if packet.body.len() >= 8 {
                    f64::from_le_bytes(packet.body[..8].try_into().unwrap_or([0u8;8]))
                } else { 0.0 };
                let sid = if let Ok(mut table) = sessions.lock() {
                    if let Some(client) = table.get_mut(&session_key(peer)) {
                        client.last_seen = Instant::now();
                        Some(client.db_session_id)
                    } else { None }
                } else { None };
                if let Ok(encoded) = Packet::new(MessageType::Pong, packet.body).encode() { let _ = socket.send_to(&encoded, peer).await; }
                if let Some(sid) = sid { let _ = db.record_metric(sid, rtt, 0.0); }
            }
            MessageType::Data => {
                if packet.body.len() < 20 || packet.body.len() > usize::from(mtu) { continue; }
                let src = Ipv4Addr::new(packet.body[12], packet.body[13], packet.body[14], packet.body[15]);
                let dst = Ipv4Addr::new(packet.body[16], packet.body[17], packet.body[18], packet.body[19]);
                let mut targets = Vec::new();
                if let Ok(mut table) = sessions.lock() {
                    let Some(sender) = table.get_mut(&session_key(peer)) else { continue };
                    if sender.ip != src { continue; }
                    sender.last_seen = Instant::now();
                    if is_broadcast(dst, subnet, prefix) {
                        targets.extend(table.values().filter(|c| c.ip != src).filter_map(|c| c.udp_addr));
                    } else if let Some(target) = table.values().find(|c| c.ip == dst).and_then(|c| c.udp_addr) {
                        targets.push(target);
                    }
                }
                for target in targets { let _ = socket.send_to(&raw, target).await; }
            }
            _ => {}
        }
    }
}

fn extract_form_field(request: &str, field: &str) -> Option<String> {
    // Find the body (after blank line)
    let body = request.split("\r\n\r\n").nth(1)?;
    for pair in body.split('&') {
        let mut kv = pair.splitn(2, '=');
        if let (Some(k), Some(v)) = (kv.next(), kv.next()) {
            if k == field {
                return Some(url_decode(v));
            }
        }
    }
    None
}

fn url_decode(s: &str) -> String {
    let mut result = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '%' {
            let hex: String = chars.by_ref().take(2).collect();
            if let Ok(byte) = u8::from_str_radix(&hex, 16) {
                result.push(byte as char);
            } else {
                result.push(c);
                result.push_str(&hex);
            }
        } else if c == '+' {
            result.push(' ');
        } else {
            result.push(c);
        }
    }
    result
}

async fn run_tcp(bind: String, db: std::sync::Arc<crate::db::Database>, subnet: Ipv4Addr, prefix: u8, mtu: u16, max_clients: usize, sessions: Sessions, tls_acceptor: Option<TlsAcceptor>) -> Result<(), RelayError> {
    let listener = TcpListener::bind(&bind).await?;
    eprintln!("TCP relay listening on {bind}");
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, peer) = accepted?;
                let db = db.clone();
                let sessions = sessions.clone();
                let tls_acceptor = tls_acceptor.clone();
                tokio::spawn(async move {
                    let mut peek = [0u8; 1];
                    let n = match tokio::time::timeout(std::time::Duration::from_secs(5), stream.peek(&mut peek)).await {
                        Ok(Ok(n)) => n,
                        _ => 0,
                    };
                    if n >= 1 && peek[0] == 0x16 {
                        if let Some(acc) = tls_acceptor {
                            match acc.accept(stream).await {
                                Ok(tls) => { let _ = handle_tls(tls, peer, db, subnet, prefix, mtu, max_clients, sessions).await; }
                                Err(_) => {}
                            }
                        } else {
                            let _ = handle_http(stream, peer, db, sessions).await;
                        }
                    } else if n == 0 || (n >= 1 && peek[0].is_ascii_alphabetic()) {
                        let _ = handle_http(stream, peer, db, sessions).await;
                    } else {
                        let _ = handle_tcp(stream, peer, db, subnet, prefix, mtu, max_clients, sessions).await;
                    }
                });
            }
        }
    }
}

async fn handle_tcp(mut stream: TcpStream, peer: SocketAddr, db: std::sync::Arc<crate::db::Database>, subnet: Ipv4Addr, prefix: u8, mtu: u16, max_clients: usize, sessions: Sessions) -> Result<(), RelayError> {
    stream.set_nodelay(true)?;
    let first = match read_stream_packet(&mut stream).await {
        Ok(p) => p,
        Err(RelayError::Protocol(ProtocolError::UnsupportedVersion(v))) => {
            let _ = write_stream_packet(&mut stream, &Packet::new(MessageType::VersionMismatch, vec![v])).await;
            return Err(RelayError::InvalidHandshake);
        }
        Err(e) => return Err(e),
    };
    if first.message_type != MessageType::HandshakeRequest { return Err(RelayError::InvalidHandshake); }
    let hello: Handshake = serde_json::from_slice(&first.body)?;
    let auth = db.authenticate(&hello.username, &hello.password).map_err(|_| RelayError::Authentication)?;
    let (user_id, db_ip, _allowed) = match auth { Some((uid, ip, true)) => (uid, ip, true), _ => { eprintln!("TCP auth failed for {}", hello.username); return Err(RelayError::Authentication); } };
    let requested = hello.requested_ip.or_else(|| db_ip.and_then(|v| v.parse().ok()));
    if let Ok(mut t) = sessions.lock() { t.retain(|_, c| c.user_id != user_id); }
    let ip = assigned_ip(peer.ip(), requested, &sessions, max_clients)?;
    let reply = HandshakeReply { assigned_ip: ip, subnet_prefix: prefix, mtu, heartbeat_interval_ms: 10_000, selected_transport: TransportKind::Tcp };
    write_stream_packet(&mut stream, &Packet::new(MessageType::HandshakeResponse, serde_json::to_vec(&reply)?)).await?;

    let (tx, mut rx) = mpsc::channel::<Bytes>(STREAM_QUEUE);
    let key = session_key(peer);
    let db_session_id = db.record_session(user_id, &ip.to_string(), "tcp").ok();
    if let Ok(mut table) = sessions.lock() {
        table.insert(key.clone(), ClientSession { ip, id: next_session_id(), user_id, db_session_id: db_session_id.unwrap_or(0), _transport: TransportKind::Tcp, stream_tx: Some(tx.clone()), udp_addr: None, last_seen: Instant::now() });
    }
    let (mut reader, mut writer) = stream.into_split();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        while let Some(data) = rx.recv().await {
            if write_raw_frame(&mut writer, &data).await.is_err() { break; }
        }
    });
    loop {
        let packet = match read_stream_packet_from(&mut reader).await { Ok(p) => p, Err(_) => break };
        match packet.message_type {
            MessageType::Ping => {
                let rtt = if packet.body.len() >= 8 {
                    f64::from_le_bytes(packet.body[..8].try_into().unwrap_or([0u8;8]))
                } else { 0.0 };
                let sid = if let Ok(mut table) = sessions.lock() {
                    if let Some(c) = table.get_mut(&key) { c.last_seen = Instant::now(); Some(c.db_session_id) } else { None }
                } else { None };
                if let Ok(encoded) = Packet::new(MessageType::Pong, packet.body).encode() { let _ = tx.send(encoded).await; }
                if let Some(sid) = sid { let _ = db.record_metric(sid, rtt, 0.0); }
            }
            MessageType::Data => {
                if packet.body.len() < 20 || packet.body.len() > usize::from(mtu) { continue; }
                let src = Ipv4Addr::new(packet.body[12], packet.body[13], packet.body[14], packet.body[15]);
                let dst = Ipv4Addr::new(packet.body[16], packet.body[17], packet.body[18], packet.body[19]);
                let targets = {
                    let mut table = sessions.lock().map_err(|_| RelayError::LockPoisoned)?;
                    let Some(sender) = table.get_mut(&key) else { break };
                    if sender.ip != src { continue; }
                    sender.last_seen = Instant::now();
                    let sender_id = sender.id;
                    table.values().filter(|c| c.id != sender_id && (is_broadcast(dst, subnet, prefix) || c.ip == dst)).filter_map(|c| c.stream_tx.clone()).collect::<Vec<_>>()
                };
                for target in targets { let _ = target.try_send(Packet::new(MessageType::Data, packet.body.clone()).encode()?); }
            }
            _ => {}
        }
    }
    if let Ok(mut table) = sessions.lock() { table.remove(&key); }
    if let Some(sid) = db_session_id { let _ = db.close_session(sid); }
    tasks.abort_all();
    Ok(())
}

async fn read_stream_packet(stream: &mut TcpStream) -> Result<Packet, RelayError> { read_stream_packet_from(stream).await }

async fn read_stream_packet_from<R: tokio::io::AsyncRead + Unpin>(reader: &mut R) -> Result<Packet, RelayError> {
    let mut length = [0u8; 2];
    timeout(Duration::from_secs(30), reader.read_exact(&mut length)).await.map_err(|_| RelayError::InvalidFrame)??;
    let length = usize::from(u16::from_be_bytes(length));
    if !(4..=MAX_FRAME_LEN).contains(&length) { return Err(RelayError::InvalidFrame); }
    let mut bytes = vec![0u8; length];
    timeout(Duration::from_secs(30), reader.read_exact(&mut bytes)).await.map_err(|_| RelayError::InvalidFrame)??;
    Ok(Packet::decode(Bytes::from(bytes))?)
}

async fn write_stream_packet(stream: &mut TcpStream, packet: &Packet) -> Result<(), RelayError> {
    let frame = packet.encode_stream_frame()?;
    stream.write_all(&frame).await?;
    Ok(())
}

async fn write_raw_frame<W: tokio::io::AsyncWrite + Unpin>(writer: &mut W, raw_packet: &Bytes) -> Result<(), RelayError> {
    if raw_packet.len() > MAX_FRAME_LEN { return Err(RelayError::InvalidFrame); }
    writer.write_all(&(raw_packet.len() as u16).to_be_bytes()).await?;
    writer.write_all(raw_packet).await?;
    Ok(())
}

fn is_broadcast(dst: Ipv4Addr, subnet: Ipv4Addr, prefix: u8) -> bool {
    if dst == Ipv4Addr::BROADCAST { return true; }
    if prefix > 30 { return false; }
    let mask = u32::MAX << (32 - prefix);
    u32::from(dst) == (u32::from(subnet) | !mask)
}

fn parse_subnet(value: &str) -> Result<(Ipv4Addr, u8), String> {
    let (ip, prefix) = value.split_once('/').ok_or("subnet must include CIDR prefix")?;
    Ok((ip.parse().map_err(|_| "invalid IPv4 subnet")?, prefix.parse().map_err(|_| "invalid subnet prefix")?))
}


async fn run_tls(bind: String, cert_path: std::path::PathBuf, key_path: std::path::PathBuf, db: std::sync::Arc<crate::db::Database>, subnet: Ipv4Addr, prefix: u8, mtu: u16, max_clients: usize, sessions: Sessions) -> Result<(), RelayError> {
    let cert_data = std::fs::read(&cert_path).map_err(|e| RelayError::Io(e))?;
    let key_data = std::fs::read(&key_path).map_err(|e| RelayError::Io(e))?;
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_data.as_slice()).collect::<Result<_, _>>().map_err(|e| RelayError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, e)))?;
    let key = rustls_pemfile::private_key(&mut key_data.as_slice()).map_err(|e| RelayError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, e)))?.ok_or(RelayError::InvalidHandshake)?;
    let config = RustlsServerConfig::builder().with_no_client_auth().with_single_cert(certs, key).map_err(|_| RelayError::InvalidHandshake)?;
    let acceptor = TlsAcceptor::from(std::sync::Arc::new(config));
    let listener = TcpListener::bind(&bind).await?;
    eprintln!("TLS relay listening on {bind}");
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, peer) = accepted?;
                let acceptor = acceptor.clone();
                let db = db.clone();
                let sessions = sessions.clone();
                tasks.spawn(async move {
                    let tls_stream = match acceptor.accept(stream).await { Ok(s) => s, Err(_) => return };
                    let _ = handle_tls(tls_stream, peer, db, subnet, prefix, mtu, max_clients, sessions).await;
                });
            }
        }
    }
}

async fn handle_tls<S>(mut stream: S, peer: SocketAddr, db: std::sync::Arc<crate::db::Database>, subnet: Ipv4Addr, prefix: u8, mtu: u16, max_clients: usize, sessions: Sessions) -> Result<(), RelayError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let first = match read_stream_packet_generic(&mut stream).await {
        Ok(p) => p,
        Err(RelayError::Protocol(ProtocolError::UnsupportedVersion(v))) => {
            let _ = write_stream_packet_generic(&mut stream, &Packet::new(MessageType::VersionMismatch, vec![v])).await;
            return Err(RelayError::InvalidHandshake);
        }
        Err(e) => return Err(e),
    };
    if first.message_type != MessageType::HandshakeRequest { return Err(RelayError::InvalidHandshake); }
    let hello: Handshake = serde_json::from_slice(&first.body)?;
    let auth = db.authenticate(&hello.username, &hello.password).map_err(|_| RelayError::Authentication)?;
    let (user_id, db_ip, _allowed) = match auth { Some((uid, ip, true)) => (uid, ip, true), _ => { eprintln!("TLS auth failed for {}", hello.username); return Err(RelayError::Authentication); } };
    let requested = hello.requested_ip.or_else(|| db_ip.and_then(|v| v.parse().ok()));
    if let Ok(mut t) = sessions.lock() { t.retain(|_, c| c.user_id != user_id); }
    let ip = assigned_ip(peer.ip(), requested, &sessions, max_clients)?;
    let reply = HandshakeReply { assigned_ip: ip, subnet_prefix: prefix, mtu, heartbeat_interval_ms: 10_000, selected_transport: TransportKind::Tls };
    write_stream_packet_generic(&mut stream, &Packet::new(MessageType::HandshakeResponse, serde_json::to_vec(&reply)?)).await?;

    let (tx, mut rx) = mpsc::channel::<Bytes>(STREAM_QUEUE);
    let key = session_key(peer);
    let db_session_id = db.record_session(user_id, &ip.to_string(), "tls").ok();
    if let Ok(mut table) = sessions.lock() {
        table.insert(key.clone(), ClientSession { ip, id: next_session_id(), user_id, db_session_id: db_session_id.unwrap_or(0), _transport: TransportKind::Tls, stream_tx: Some(tx.clone()), udp_addr: None, last_seen: Instant::now() });
    }
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        while let Some(data) = rx.recv().await {
            if write_raw_frame(&mut writer, &data).await.is_err() { break; }
        }
    });
    loop {
        let packet = match read_stream_packet_generic(&mut reader).await { Ok(p) => p, Err(_) => break };
        match packet.message_type {
            MessageType::Ping => {
                let rtt = if packet.body.len() >= 8 {
                    f64::from_le_bytes(packet.body[..8].try_into().unwrap_or([0u8;8]))
                } else { 0.0 };
                let sid = if let Ok(mut table) = sessions.lock() {
                    if let Some(c) = table.get_mut(&key) { c.last_seen = Instant::now(); Some(c.db_session_id) } else { None }
                } else { None };
                if let Ok(encoded) = Packet::new(MessageType::Pong, packet.body).encode() { let _ = tx.send(encoded).await; }
                if let Some(sid) = sid { let _ = db.record_metric(sid, rtt, 0.0); }
            }
            MessageType::Data => {
                if packet.body.len() < 20 || packet.body.len() > usize::from(mtu) { continue; }
                let src = Ipv4Addr::new(packet.body[12], packet.body[13], packet.body[14], packet.body[15]);
                let dst = Ipv4Addr::new(packet.body[16], packet.body[17], packet.body[18], packet.body[19]);
                let targets = {
                    let mut table = sessions.lock().map_err(|_| RelayError::LockPoisoned)?;
                    let Some(sender) = table.get_mut(&key) else { break };
                    if sender.ip != src { continue; }
                    sender.last_seen = Instant::now();
                    let sender_id = sender.id;
                    table.values().filter(|c| c.id != sender_id && (is_broadcast(dst, subnet, prefix) || c.ip == dst)).filter_map(|c| c.stream_tx.clone()).collect::<Vec<_>>()
                };
                for target in targets { let _ = target.try_send(Packet::new(MessageType::Data, packet.body.clone()).encode()?); }
            }
            _ => {}
        }
    }
    if let Ok(mut table) = sessions.lock() { table.remove(&key); }
    if let Some(sid) = db_session_id { let _ = db.close_session(sid); }
    tasks.abort_all();
    Ok(())
}

async fn read_stream_packet_generic<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> Result<Packet, RelayError> {
    let mut length = [0u8; 2];
    timeout(Duration::from_secs(30), stream.read_exact(&mut length)).await.map_err(|_| RelayError::InvalidFrame)??;
    let length = usize::from(u16::from_be_bytes(length));
    if !(4..=MAX_FRAME_LEN).contains(&length) { return Err(RelayError::InvalidFrame); }
    let mut bytes = vec![0u8; length];
    timeout(Duration::from_secs(30), stream.read_exact(&mut bytes)).await.map_err(|_| RelayError::InvalidFrame)??;
    Ok(Packet::decode(Bytes::from(bytes))?)
}

async fn write_stream_packet_generic<S: tokio::io::AsyncWrite + Unpin>(stream: &mut S, packet: &Packet) -> Result<(), RelayError> {
    let frame = packet.encode_stream_frame()?;
    stream.write_all(&frame).await?;
    Ok(())
}

pub async fn run(config: magic_lan_common::AppConfig, db: std::sync::Arc<crate::db::Database>) -> Result<(), String> {
    let (subnet, prefix) = parse_subnet(&config.network.subnet)?;
    let sessions = Arc::new(Mutex::new(HashMap::new()));
    let mut tasks = JoinSet::new();

    if config.server.single_port {
        let bind = config.server.listen_addr.clone();
        // UDP on the same port (UDP and TCP ports are independent).
        {
            let bind = bind.clone();
            let sessions = sessions.clone();
            let db = db.clone();
            let mtu = config.network.mtu;
            let max = config.server.max_clients;
            tasks.spawn(async move { run_udp(bind, db, subnet, prefix, mtu, max, sessions).await });
        }
        // TLS acceptor for unified TCP port (if configured).
        let tls_acceptor = if config.security.tls_termination == magic_lan_common::TlsTermination::Application {
            if let (Some(cert), Some(key)) = (config.server.tls_cert_path.clone(), config.server.tls_key_path.clone()) {
                let cert_data = std::fs::read(&cert).map_err(|e| e.to_string())?;
                let key_data = std::fs::read(&key).map_err(|e| e.to_string())?;
                let certs: Vec<tokio_rustls::rustls::pki_types::CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_data.as_slice()).collect::<Result<_, _>>().map_err(|e| e.to_string())?;
                let key = rustls_pemfile::private_key(&mut key_data.as_slice()).map_err(|e| e.to_string())?.ok_or("missing key".to_string())?;
                let cfg = RustlsServerConfig::builder().with_no_client_auth().with_single_cert(certs, key).map_err(|e| e.to_string())?;
                Some(TlsAcceptor::from(std::sync::Arc::new(cfg)))
            } else { None }
        } else { None };
        {
            let bind = bind.clone();
            let sessions = sessions.clone();
            let db = db.clone();
            let mtu = config.network.mtu;
            let max = config.server.max_clients;
            let acc = tls_acceptor;
            tasks.spawn(async move { run_tcp(bind, db, subnet, prefix, mtu, max, sessions, acc).await });
        }
    } else {
        if !config.server.udp_bind.is_empty() {
            let bind = config.server.udp_bind.clone();
            let sessions = sessions.clone();
            let db = db.clone();
            let mtu = config.network.mtu;
            let max = config.server.max_clients;
            tasks.spawn(async move { run_udp(bind, db, subnet, prefix, mtu, max, sessions).await });
        }
        if !config.server.tcp_bind.is_empty() {
            let bind = config.server.tcp_bind.clone();
            let sessions = sessions.clone();
            let db = db.clone();
            let mtu = config.network.mtu;
            let max = config.server.max_clients;
            tasks.spawn(async move { run_tcp(bind, db, subnet, prefix, mtu, max, sessions, None).await });
        }
        if config.security.tls_termination == magic_lan_common::TlsTermination::Application && !config.server.tls_bind.is_empty() {
            if let (Some(cert), Some(key)) = (config.server.tls_cert_path.clone(), config.server.tls_key_path.clone()) {
                let bind = config.server.tls_bind.clone();
                let sessions = sessions.clone();
                let db = db.clone();
                let mtu = config.network.mtu;
                let max = config.server.max_clients;
                tasks.spawn(async move { run_tls(bind, cert, key, db, subnet, prefix, mtu, max, sessions).await });
            }
        }
    }
    if tasks.is_empty() { return Err("no UDP or TCP listeners are enabled".into()); }
    while let Some(result) = tasks.join_next().await {
        match result {
            Ok(Ok(())) => {},
            Ok(Err(error)) => return Err(error.to_string()),
            Err(error) => return Err(error.to_string()),
        }
    }
    Ok(())
}

async fn handle_http(mut stream: tokio::net::TcpStream, _peer: SocketAddr, db: std::sync::Arc<crate::db::Database>, sessions: Sessions) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut buf = vec![0u8; 8192];
    let n = match tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut buf)).await {
        Ok(Ok(n)) => n,
        _ => 0,
    };
    let request = String::from_utf8_lossy(&buf[..n]).to_string();
    let request_line = request.lines().next().unwrap_or("").to_string();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let raw_path = parts.next().unwrap_or("/").to_string();
    let (path, query) = match raw_path.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (raw_path, String::new()),
    };
    let cookie_token = get_cookie(&request, "session");
    let authed = cookie_token.as_ref().map(|t| db.validate_admin_session(t).unwrap_or(false)).unwrap_or(false);

    let (status, content_type, body, set_cookie) = route_http(&method, &path, &query, &request, authed, &db, &sessions).await;

    let mut response = format!("HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n", status, content_type, body.len());
    if let Some(c) = set_cookie {
        response.push_str(&format!("Set-Cookie: {}\r\n", c));
    }
    response.push_str("\r\n");
    response.push_str(&body);
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

fn get_cookie(request: &str, name: &str) -> Option<String> {
    for line in request.lines() {
        if line.to_lowercase().starts_with("cookie:") {
            let value = line.splitn(2, ':').nth(1)?.trim();
            for part in value.split(';') {
                let part = part.trim();
                if let Some(rest) = part.strip_prefix(&format!("{}=", name)) {
                    return Some(rest.to_string());
                }
            }
        }
    }
    None
}

async fn route_http(method: &str, path: &str, query: &str, request: &str, authed: bool, db: &std::sync::Arc<crate::db::Database>, sessions: &Sessions) -> (String, &'static str, String, Option<String>) {
    let admin_count = db.admin_count().unwrap_or(0);

    if method == "GET" && path == "/" {
        if admin_count == 0 { return redirect("/setup"); }
        if authed { return redirect("/dashboard"); }
        return redirect("/login");
    }
    if method == "GET" && path == "/setup" {
        if admin_count > 0 { return redirect("/login"); }
        return (ok(), "text/html; charset=utf-8", setup_page_html(), None);
    }
    if method == "POST" && path == "/setup" {
        if admin_count > 0 { return redirect("/login"); }
        let username = extract_form_field(request, "username").unwrap_or_default();
        let password = extract_form_field(request, "password").unwrap_or_default();
        if username.trim().is_empty() || password.is_empty() {
            return (bad(), "text/html; charset=utf-8", simple_page("Setup", "Username and password are required."), None);
        }
        use argon2::{Argon2, PasswordHasher};
        use argon2::password_hash::SaltString;
        let salt = SaltString::generate(&mut argon2::password_hash::rand_core::OsRng);
        let hash = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, argon2::Params::new(256, 1, 1, None).unwrap()).hash_password(password.as_bytes(), &salt).unwrap().to_string();
        if db.create_admin(&username, &hash).is_err() {
            return (bad(), "text/html; charset=utf-8", simple_page("Setup", "Failed to create admin (maybe already exists)."), None);
        }
        let token = db.authenticate_admin(&username, &password).ok().flatten().and_then(|id| db.create_admin_session(id).ok());
        let cookie = token.map(|t| format!("session={}; Path=/; HttpOnly; Max-Age=604800", t));
        return (redirect_status(), "text/html; charset=utf-8", redirect_body("/dashboard"), cookie);
    }
    if method == "GET" && path == "/login" {
        if admin_count == 0 { return redirect("/setup"); }
        if authed { return redirect("/dashboard"); }
        return (ok(), "text/html; charset=utf-8", login_page_html(), None);
    }
    if method == "POST" && path == "/login" {
        let username = extract_form_field(request, "username").unwrap_or_default();
        let password = extract_form_field(request, "password").unwrap_or_default();
        match db.authenticate_admin(&username, &password) {
            Ok(Some(id)) => {
                if let Ok(token) = db.create_admin_session(id) {
                    let cookie = format!("session={}; Path=/; HttpOnly; Max-Age=604800", token);
                    return (redirect_status(), "text/html; charset=utf-8", redirect_body("/dashboard"), Some(cookie));
                }
                return (bad(), "text/html; charset=utf-8", simple_page("Login", "Session creation failed."), None);
            }
            _ => return (bad(), "text/html; charset=utf-8", simple_page("Login", "Invalid credentials."), None),
        }
    }
    if method == "GET" && path == "/logout" {
        return (redirect_status(), "text/html; charset=utf-8", redirect_body("/login"), Some("session=; Path=/; HttpOnly; Max-Age=0".to_string()));
    }

    if !authed {
        return redirect("/login");
    }

    if method == "GET" && path == "/dashboard" {
        return (ok(), "text/html; charset=utf-8", dashboard_html(db, sessions), None);
    }
    if method == "GET" && path == "/users" {
        return (ok(), "text/html; charset=utf-8", users_html(db, sessions), None);
    }
    if method == "POST" && path == "/users" {
        let username = extract_form_field(request, "username").unwrap_or_default();
        let password = extract_form_field(request, "password").unwrap_or_default();
        let assigned_ip = extract_form_field(request, "assigned_ip").unwrap_or_default();
        let assigned_ip = if assigned_ip.trim().is_empty() { None } else { Some(assigned_ip) };
        if username.trim().is_empty() || password.is_empty() {
            return (bad(), "text/html; charset=utf-8", simple_page("Users", "Username and password are required."), None);
        }
        use argon2::{Argon2, PasswordHasher};
        use argon2::password_hash::SaltString;
        let salt = SaltString::generate(&mut argon2::password_hash::rand_core::OsRng);
        let hash = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, argon2::Params::new(256, 1, 1, None).unwrap()).hash_password(password.as_bytes(), &salt).unwrap().to_string();
        let _ = db.create_user(&username, &hash, assigned_ip.as_deref());
        return redirect("/users");
    }
    if method == "POST" && path == "/users/update" {
        let id: i64 = extract_form_field(request, "id").unwrap_or_default().parse().unwrap_or(0);
        let assigned_ip = extract_form_field(request, "assigned_ip").unwrap_or_default();
        let assigned_ip = if assigned_ip.trim().is_empty() { None } else { Some(assigned_ip) };
        let allowed_raw = extract_form_field(request, "allowed").unwrap_or_default();
        let allowed = allowed_raw == "1" || allowed_raw == "on" || allowed_raw == "true";
        let _ = db.update_user(id, assigned_ip.as_deref(), allowed);
        let new_pw = extract_form_field(request, "password").unwrap_or_default();
        if !new_pw.is_empty() {
            use argon2::{Argon2, PasswordHasher};
            use argon2::password_hash::SaltString;
            let salt = SaltString::generate(&mut argon2::password_hash::rand_core::OsRng);
            let hash = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, argon2::Params::new(256, 1, 1, None).unwrap()).hash_password(new_pw.as_bytes(), &salt).unwrap().to_string();
            let _ = db.set_user_password(id, &hash);
        }
        return redirect("/users");
    }
    if method == "POST" && path == "/users/delete" {
        let id: i64 = extract_form_field(request, "id").unwrap_or_default().parse().unwrap_or(0);
        let _ = db.delete_user(id);
        return redirect("/users");
    }
    if method == "GET" && path == "/metrics" {
        let user_id = query_param(query, "user_id").and_then(|v| v.parse::<i64>().ok());
        return (ok(), "text/html; charset=utf-8", metrics_html(db, user_id), None);
    }

    if method == "GET" && path == "/api/users" {
        let users = db.list_users().unwrap_or_default();
        let arr: Vec<serde_json::Value> = users.into_iter().map(|(id, username, ip, allowed)| {
            serde_json::json!({"id": id, "username": username, "assigned_ip": ip, "allowed": allowed})
        }).collect();
        let body = serde_json::to_string(&serde_json::json!({"users": arr})).unwrap_or_default();
        return (ok(), "application/json", body, None);
    }
    if method == "GET" && path == "/api/online" {
        let mut online: std::collections::BTreeMap<i64, String> = std::collections::BTreeMap::new();
        if let Ok(table) = sessions.lock() {
            for c in table.values() {
                if c.last_seen.elapsed() < CLIENT_TIMEOUT {
                    online.entry(c.user_id).or_insert(c.ip.to_string());
                }
            }
        }
        let arr: Vec<serde_json::Value> = online.into_iter().map(|(uid, ip)| {
            serde_json::json!({"user_id": uid, "virtual_ip": ip})
        }).collect();
        let body = serde_json::to_string(&serde_json::json!({"online": arr})).unwrap_or_default();
        return (ok(), "application/json", body, None);
    }
    if method == "GET" && path == "/api/sessions" {
        let sessions_list = db.list_sessions(50).unwrap_or_default();
        let arr: Vec<serde_json::Value> = sessions_list.into_iter().map(|(id, username, ip, transport, connected_at, disconnected_at)| {
            serde_json::json!({"id": id, "username": username, "ip": ip, "transport": transport, "connected_at": connected_at, "disconnected_at": disconnected_at})
        }).collect();
        let body = serde_json::to_string(&serde_json::json!({"sessions": arr})).unwrap_or_default();
        return (ok(), "application/json", body, None);
    }
    if method == "GET" && path == "/api/metrics" {
        let uid = query_param(query, "user_id").and_then(|v| v.parse::<i64>().ok());
        let m = db.list_metrics(uid, 100).unwrap_or_default();
        let arr: Vec<serde_json::Value> = m.into_iter().map(|(id, user_id, username, rtt, loss, recorded_at)| {
            serde_json::json!({"id": id, "user_id": user_id, "username": username, "rtt_ms": rtt, "loss_ratio": loss, "recorded_at": recorded_at})
        }).collect();
        let body = serde_json::to_string(&serde_json::json!({"metrics": arr})).unwrap_or_default();
        return (ok(), "application/json", body, None);
    }

    (not_found_status(), "text/html; charset=utf-8", simple_page("404", "Page not found."), None)
}

fn query_param(query: &str, name: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == name { return Some(url_decode(v)); }
        }
    }
    None
}

const CSS: &str = r#"
:root{--bg:#0b1020;--bg2:#121a30;--card:#16203a;--card2:#1b2746;--border:#26345a;--fg:#e9f0fc;--muted:#9aa9c7;--accent:#4f8cff;--accent2:#6ea0ff;--danger:#e5536b;--ok:#3dd294;--warn:#f0b429}
*{box-sizing:border-box}
body{margin:0;font-family:Inter,system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:radial-gradient(1200px 600px at 10% -10%,#1b2a52 0%,var(--bg) 60%);color:var(--fg);min-height:100vh}
a{color:var(--accent2);text-decoration:none}
a:hover{text-decoration:underline}
.app{display:grid;grid-template-columns:240px 1fr;min-height:100vh}
.sidebar{background:linear-gradient(180deg,#10172b,#0b1020);border-right:1px solid var(--border);padding:24px 16px;position:sticky;top:0;height:100vh}
.brand{font-size:18px;font-weight:800;letter-spacing:.5px;margin-bottom:4px}
.brand span{color:var(--accent)}
.sub{font-size:12px;color:var(--muted);margin-bottom:24px}
.nav a{display:flex;align-items:center;gap:10px;padding:10px 12px;border-radius:10px;color:var(--muted);margin-bottom:4px;font-size:14px}
.nav a.active,.nav a:hover{background:var(--card2);color:var(--fg)}
.nav a .dot{width:8px;height:8px;border-radius:50%;background:var(--border)}
.nav a.active .dot{background:var(--accent)}
.main{padding:28px 32px}
.topbar{display:flex;justify-content:space-between;align-items:center;margin-bottom:24px}
.topbar h1{margin:0;font-size:24px}
.topbar p{margin:4px 0 0;color:var(--muted);font-size:13px}
.card{background:var(--card);border:1px solid var(--border);border-radius:16px;padding:20px;margin-bottom:20px;box-shadow:0 10px 30px rgba(0,0,0,.25)}
.card h2{margin:0 0 12px;font-size:16px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:16px;margin-bottom:20px}
.stat{background:var(--card2);border:1px solid var(--border);border-radius:14px;padding:16px}
.stat .label{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.6px}
.stat .value{font-size:26px;font-weight:700;margin-top:6px}
.stat .hint{font-size:12px;color:var(--muted);margin-top:4px}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{padding:10px 12px;text-align:left;border-bottom:1px solid var(--border)}
th{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.5px;font-weight:600}
tr:hover td{background:rgba(255,255,255,.02)}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:600}
.badge.ok{background:rgba(61,210,148,.15);color:var(--ok)}
.badge.off{background:rgba(229,83,107,.15);color:var(--danger)}
.form-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;align-items:end}
label{display:block;font-size:12px;color:var(--muted);margin-bottom:6px}
input,select{width:100%;padding:9px 11px;border-radius:9px;border:1px solid var(--border);background:#0f1629;color:var(--fg);font-size:14px}
button,.btn{background:var(--accent);color:#fff;border:none;padding:9px 16px;border-radius:9px;cursor:pointer;font-size:14px;font-weight:600}
button:hover{filter:brightness(1.1)}
button.danger{background:var(--danger)}
button.ghost{background:var(--card2);color:var(--fg)}
.inline{display:inline}
.actions{display:flex;gap:8px}
.empty{color:var(--muted);padding:24px;text-align:center}
.auth-wrap{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px}
.auth-card{width:100%;max-width:400px;background:var(--card);border:1px solid var(--border);border-radius:20px;padding:32px;box-shadow:0 20px 60px rgba(0,0,0,.35)}
.auth-card h1{margin:0 0 6px;font-size:22px}
.auth-card p{color:var(--muted);margin:0 0 20px;font-size:13px}
.auth-card .field{margin-bottom:14px}
@media(max-width:760px){.app{grid-template-columns:1fr}.sidebar{position:relative;height:auto}}
"#;

fn shell(active: &str, title: &str, body: &str) -> String {
    let nav = |href: &str, label: &str, key: &str| {
        let cls = if active == key { "active" } else { "" };
        format!(r#"<a class="{}" href="{}"><span class="dot"></span>{}</a>"#, cls, href, label)
    };
    format!(r#"<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{title} · MagicLAN</title><style>{css}</style></head><body><div class="app"><aside class="sidebar"><div class="brand">Magic<span>LAN</span></div><div class="sub">Admin console</div><nav class="nav">{n1}{n2}{n3}{n4}</nav></aside><main class="main">{body}</main></div></body></html>"#,
        title=title, css=CSS,
        n1=nav("/dashboard","Dashboard","dashboard"),
        n2=nav("/users","Users","users"),
        n3=nav("/metrics","Metrics","metrics"),
        n4=r#"<a href="/logout"><span class="dot"></span>Logout</a>"#)
}

fn auth_shell(title: &str, body: &str) -> String {
    format!(r#"<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{title} · MagicLAN</title><style>{css}</style></head><body><div class="auth-wrap"><div class="auth-card">{body}</div></div></body></html>"#, title=title, css=CSS, body=body)
}

fn simple_page(title: &str, msg: &str) -> String {
    auth_shell(title, &format!(r#"<h1>{}</h1><p>{}</p><p><a href="/">Back</a></p>"#, title, msg))
}

fn setup_page_html() -> String {
    auth_shell("Setup", r#"<h1>First-time setup</h1><p>Create the administrator account.</p>
    <form method="POST" action="/setup">
      <div class="field"><label>Username</label><input name="username" required autofocus></div>
      <div class="field"><label>Password</label><input name="password" type="password" required></div>
      <button type="submit" style="width:100%">Create admin</button>
    </form>"#)
}

fn login_page_html() -> String {
    auth_shell("Login", r#"<h1>Admin login</h1><p>Sign in to manage MagicLAN.</p>
    <form method="POST" action="/login">
      <div class="field"><label>Username</label><input name="username" required autofocus></div>
      <div class="field"><label>Password</label><input name="password" type="password" required></div>
      <button type="submit" style="width:100%">Sign in</button>
    </form>"#)
}

fn dashboard_html(db: &std::sync::Arc<crate::db::Database>, sessions: &Sessions) -> String {
    let users = db.list_users().unwrap_or_default();
    let total_users = users.len();
    let allowed = users.iter().filter(|u| u.3).count();
    let mut online_ids = std::collections::HashSet::new();
    let mut online_list: Vec<(i64, String)> = Vec::new();
    if let Ok(table) = sessions.lock() {
        for c in table.values() {
            if c.last_seen.elapsed() < CLIENT_TIMEOUT {
                if online_ids.insert(c.user_id) {
                    online_list.push((c.user_id, c.ip.to_string()));
                }
            }
        }
    }
    let online_count = online_ids.len();
    let sess = db.list_sessions(8).unwrap_or_default();
    let recent_rows: String = sess.into_iter().map(|(id, username, ip, transport, connected_at, disconnected_at)| {
        let status = if disconnected_at.is_none() { r#"<span class="badge ok">open</span>"# } else { r#"<span class="badge off">closed</span>"# };
        format!("<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>", id, username, ip, transport, connected_at, status)
    }).collect();
    let online_rows: String = if online_list.is_empty() {
        r#"<tr><td colspan="2" class="empty">No clients connected</td></tr>"#.to_string()
    } else {
        online_list.into_iter().map(|(uid, ip)| {
            let name = users.iter().find(|u| u.0 == uid).map(|u| u.1.clone()).unwrap_or_else(|| format!("user {}", uid));
            format!("<tr><td>{}</td><td>{}</td></tr>", name, ip)
        }).collect()
    };
    let body = format!(r#"
      <div class="topbar"><div><h1>Dashboard</h1><p>Relay overview and live sessions</p></div></div>
      <div class="grid">
        <div class="stat"><div class="label">Total users</div><div class="value">{total_users}</div><div class="hint">{allowed} allowed</div></div>
        <div class="stat"><div class="label">Online clients</div><div class="value">{online_count}</div><div class="hint">active sessions</div></div>
        <div class="stat"><div class="label">Database</div><div class="value">SQLite</div><div class="hint">magic-lan.db</div></div>
        <div class="stat"><div class="label">Transport</div><div class="value">UDP/TCP/TLS</div><div class="hint">multi-path</div></div>
      </div>
      <div class="card"><h2>Online clients</h2><table><thead><tr><th>User</th><th>Virtual IP</th></tr></thead><tbody>{online_rows}</tbody></table></div>
      <div class="card"><h2>Recent sessions</h2><table><thead><tr><th>ID</th><th>User</th><th>IP</th><th>Transport</th><th>Connected</th><th>Status</th></tr></thead><tbody>{recent_rows}</tbody></table></div>
    "#, total_users=total_users, allowed=allowed, online_count=online_count, online_rows=online_rows, recent_rows=recent_rows);
    shell("dashboard", "Dashboard", &body)
}

fn users_html(db: &std::sync::Arc<crate::db::Database>, sessions: &Sessions) -> String {
    let users = db.list_users().unwrap_or_default();
    // online user ids
    let mut online: std::collections::HashSet<i64> = std::collections::HashSet::new();
    if let Ok(table) = sessions.lock() {
        for c in table.values() {
            if c.last_seen.elapsed() < CLIENT_TIMEOUT {
                online.insert(c.user_id);
            }
        }
    }
    let mut last_seen_map: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for (_sid, uname, _ip, _transport, connected_at, disconnected_at) in db.list_sessions(200).unwrap_or_default() {
        let ts = disconnected_at.unwrap_or(connected_at);
        last_seen_map.entry(uname).or_insert(ts);
    }
    let rows: String = users.into_iter().map(|(id, username, ip, allowed)| {
        let badge = if allowed { r#"<span class="badge ok">allowed</span>"# } else { r#"<span class="badge off">blocked</span>"# };
        let online_badge = if online.contains(&id) { r#"<span class="badge ok">online</span>"# } else { r#"<span class="badge off">offline</span>"# };
        let last = last_seen_map.get(&username).cloned().unwrap_or_else(|| "—".into());
        let ipval = ip.clone().unwrap_or_default();
        format!(r#"<tr>
          <td>{id}</td><td>{username}</td><td>{ip}</td><td>{badge} {online}</td><td>{last}</td>
          <td>
            <form method="POST" action="/users/update" class="inline">
              <input type="hidden" name="id" value="{id}">
              <input name="assigned_ip" value="{ipval}" placeholder="192.168.77.x" style="width:130px">
              <label style="display:inline;margin-left:6px"><input type="checkbox" name="allowed" {chk} style="width:auto"> allowed</label>
              <input name="password" type="password" placeholder="new password" style="width:120px">
              <button type="submit" class="ghost">Save</button>
            </form>
            <form method="POST" action="/users/delete" class="inline" onsubmit="return confirm('Delete user?')">
              <input type="hidden" name="id" value="{id}">
              <button type="submit" class="danger">Delete</button>
            </form>
          </td>
        </tr>"#, id=id, username=username, ip=ip.unwrap_or_else(|| "—".into()), badge=badge, online=online_badge, last=last, ipval=ipval, chk=if allowed {"checked"} else {""})
    }).collect();
    let body = format!(r#"
      <div class="topbar"><div><h1>Users</h1><p>Manage accounts, IPs and access</p></div></div>
      <div class="card">
        <h2>Add user</h2>
        <form method="POST" action="/users">
          <div class="form-grid">
            <div><label>Username</label><input name="username" required></div>
            <div><label>Password</label><input name="password" type="password" required></div>
            <div><label>Assigned IP (optional)</label><input name="assigned_ip" placeholder="192.168.77.10"></div>
            <div><button type="submit">Create user</button></div>
          </div>
        </form>
      </div>
      <div class="card">
        <h2>All users</h2>
        <table><thead><tr><th>ID</th><th>Username</th><th>Assigned IP</th><th>Status</th><th>Last seen</th><th>Actions</th></tr></thead><tbody>
        {rows}
        </tbody></table>
        {empty}
      </div>
    "#, rows=rows, empty=if rows.is_empty() { r#"<p class="empty">No users yet</p>"# } else { "" });
    shell("users", "Users", &body)
}

fn metrics_html(db: &std::sync::Arc<crate::db::Database>, user_id: Option<i64>) -> String {
    let users = db.list_users().unwrap_or_default();
    let metrics = db.list_metrics(user_id, 1000).unwrap_or_default();
    let options: String = users.iter().map(|(id, username, _, _)| {
        let sel = if Some(*id) == user_id { "selected" } else { "" };
        format!(r#"<option value="{}" {}>{}</option>"#, id, sel, username)
    }).collect();
    // Aggregate per user: count, latest RTT, avg RTT, last recorded
    use std::collections::BTreeMap;
    let mut agg: BTreeMap<String, (usize, f64, f64, String)> = BTreeMap::new();
    for (_id, _uid, username, rtt, _loss, recorded_at) in metrics.into_iter() {
        let e = agg.entry(username).or_insert((0, 0.0, 0.0, String::new()));
        e.0 += 1;
        e.1 = rtt; // latest (list is newest first)
        e.2 += rtt;
        if e.3.is_empty() { e.3 = recorded_at; }
    }
    let rows: String = agg.into_iter().map(|(username, (count, latest, sum, last))| {
        let avg = if count > 0 { sum / count as f64 } else { 0.0 };
        format!("<tr><td>{}</td><td>{}</td><td>{:.1}</td><td>{:.1}</td><td>{:.1}%</td><td>{}</td></tr>", username, count, latest, avg, 0.0, last)
    }).collect();
    let body = format!(r#"
      <div class="topbar"><div><h1>Metrics</h1><p>RTT and packet loss per user</p></div></div>
      <div class="card">
        <form method="GET" action="/metrics" style="display:flex;gap:12px;align-items:end">
          <div style="flex:1"><label>Filter by user</label><select name="user_id"><option value="">All users</option>{options}</select></div>
          <button type="submit">Apply</button>
        </form>
      </div>
      <div class="card">
        <h2>Recent measurements</h2>
        <table><thead><tr><th>User</th><th>Samples</th><th>Latest RTT (ms)</th><th>Avg RTT (ms)</th><th>Loss</th><th>Last recorded</th></tr></thead><tbody>{rows}</tbody></table>
        {empty}
      </div>
      <div class="card">
        <h2>Notes</h2>
        <p style="color:var(--muted);font-size:13px;margin:0">Metrics are recorded from relay sessions. Live RTT/loss collection depends on client heartbeats; charts will populate as data arrives.</p>
      </div>
    "#, options=options, rows=rows, empty=if rows.is_empty() { r#"<p class="empty">No metrics recorded yet</p>"# } else { "" });
    shell("metrics", "Metrics", &body)
}

fn ok() -> String { "200 OK".into() }
fn bad() -> String { "400 Bad Request".into() }
fn redirect_status() -> String { "303 See Other".into() }
fn not_found_status() -> String { "404 Not Found".into() }

fn redirect(loc: &str) -> (String, &'static str, String, Option<String>) {
    (redirect_status(), "text/html; charset=utf-8", redirect_body(loc), None)
}
fn redirect_body(loc: &str) -> String {
    format!(r#"<meta http-equiv="refresh" content="0; url={}">"#, loc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use magic_lan_common::{HandshakeRequest, HandshakeResponse, MessageType, Packet};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use tokio::net::UdpSocket;

    fn hash(pw: &str) -> String {
        use argon2::{Argon2, PasswordHasher};
        use argon2::password_hash::SaltString;
        let salt = SaltString::generate(&mut argon2::password_hash::rand_core::OsRng);
        Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, argon2::Params::new(256, 1, 1, None).unwrap()).hash_password(pw.as_bytes(), &salt).unwrap().to_string()
    }

    #[test]
    fn is_broadcast_detects_subnet_broadcast() {
        let subnet: Ipv4Addr = "192.168.77.0".parse().unwrap();
        assert!(is_broadcast(Ipv4Addr::new(192,168,77,255), subnet, 24));
        assert!(is_broadcast(Ipv4Addr::BROADCAST, subnet, 24));
        assert!(!is_broadcast(Ipv4Addr::new(192,168,77,5), subnet, 24));
    }

    #[tokio::test]
    async fn udp_routes_unicast_between_clients() {
        let db_path = std::env::temp_dir().join(format!("ml-test-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&db_path);
        let db = Arc::new(crate::db::Database::open(db_path.to_str().unwrap()).unwrap());
        db.create_user("u1", &hash("p"), None).unwrap();
        db.create_user("u2", &hash("p"), None).unwrap();

        let (subnet, prefix) = parse_subnet("192.168.77.0/24").unwrap();
        let sessions = Arc::new(Mutex::new(HashMap::new()));
        let sessions_clone = sessions.clone();
        let db_clone = db.clone();
        tokio::spawn(async move {
            let _ = run_udp("127.0.0.1:19191".into(), db_clone, subnet, prefix, 1400, 128, sessions_clone).await;
        });
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;

        let sock1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let req1 = HandshakeRequest { username: "u1".into(), password: "p".into(), requested_ip: None, client_name: "c1".into(), transports: vec![TransportKind::Udp] };
        let body = serde_json::to_vec(&req1).unwrap();
        let pkt = Packet::new(MessageType::HandshakeRequest, body).encode().unwrap();
        sock1.send_to(&pkt, "127.0.0.1:19191").await.unwrap();
        let mut buf = [0u8; 2048];
        let (n, _) = tokio::time::timeout(std::time::Duration::from_secs(3), sock1.recv_from(&mut buf)).await.unwrap().unwrap();
        let resp_pkt = Packet::decode(bytes::Bytes::copy_from_slice(&buf[..n])).unwrap();
        let hr1: HandshakeResponse = serde_json::from_slice(&resp_pkt.body).unwrap();
        let ip1 = hr1.assigned_ip;

        let sock2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let req2 = HandshakeRequest { username: "u2".into(), password: "p".into(), requested_ip: None, client_name: "c2".into(), transports: vec![TransportKind::Udp] };
        let body = serde_json::to_vec(&req2).unwrap();
        let pkt = Packet::new(MessageType::HandshakeRequest, body).encode().unwrap();
        sock2.send_to(&pkt, "127.0.0.1:19191").await.unwrap();
        let mut buf = [0u8; 2048];
        let (n, _) = tokio::time::timeout(std::time::Duration::from_secs(3), sock2.recv_from(&mut buf)).await.unwrap().unwrap();
        let resp_pkt = Packet::decode(bytes::Bytes::copy_from_slice(&buf[..n])).unwrap();
        let hr2: HandshakeResponse = serde_json::from_slice(&resp_pkt.body).unwrap();
        let ip2 = hr2.assigned_ip;

        assert_ne!(ip1, ip2);

        let mut ip_packet = vec![0u8; 20];
        ip_packet[12..16].copy_from_slice(&ip1.octets());
        ip_packet[16..20].copy_from_slice(&ip2.octets());
        let data_pkt = Packet::new(MessageType::Data, bytes::Bytes::from(ip_packet)).encode().unwrap();
        sock1.send_to(&data_pkt, "127.0.0.1:19191").await.unwrap();

        let mut buf = [0u8; 2048];
        let (n, _) = tokio::time::timeout(std::time::Duration::from_secs(3), sock2.recv_from(&mut buf)).await.unwrap().unwrap();
        let got = Packet::decode(bytes::Bytes::copy_from_slice(&buf[..n])).unwrap();
        assert_eq!(got.message_type, MessageType::Data);
        assert_eq!(&got.body[16..20], &ip2.octets());

        let _ = std::fs::remove_file(&db_path);
    }
}
