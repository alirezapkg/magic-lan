use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use bytes::Bytes;
use rustlan_common::{MessageType, Packet, TransportKind, MAX_FRAME_LEN};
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
const CLIENT_TIMEOUT: Duration = Duration::from_secs(45);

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
    Protocol(#[from] rustlan_common::ProtocolError),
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

fn session_key(ip: IpAddr) -> String { ip.to_string() }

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
        let Ok(packet) = Packet::decode(raw) else { continue };
        match packet.message_type {
            MessageType::HandshakeRequest => {
                let Ok(handshake) = serde_json::from_slice::<Handshake>(&packet.body) else { continue };
                let auth = db.authenticate(&handshake.username, &handshake.password).unwrap_or(None);
                let (_user_id, allowed) = match auth { Some((uid, _, true)) => (uid, true), _ => { continue; } };
                let _ = allowed;
                let Ok(ip) = assigned_ip(peer.ip(), handshake.requested_ip, &sessions, max_clients) else { continue };
                let reply = HandshakeReply { assigned_ip: ip, subnet_prefix: prefix, mtu, heartbeat_interval_ms: 10_000, selected_transport: TransportKind::Udp };
                let Ok(body) = serde_json::to_vec(&reply) else { continue };
                let Ok(encoded) = Packet::new(MessageType::HandshakeResponse, body).encode() else { continue };
                if socket.send_to(&encoded, peer).await.is_err() { continue; }
                if let Ok(mut table) = sessions.lock() {
                    table.insert(session_key(peer.ip()), ClientSession { ip, id: next_session_id(), _transport: TransportKind::Udp, stream_tx: None, udp_addr: Some(peer), last_seen: Instant::now() });
                }
            }
            MessageType::Ping => {
                if let Ok(mut table) = sessions.lock() {
                    if let Some(client) = table.get_mut(&session_key(peer.ip())) { client.last_seen = Instant::now(); }
                }
                if let Ok(encoded) = Packet::new(MessageType::Pong, packet.body).encode() { let _ = socket.send_to(&encoded, peer).await; }
            }
            MessageType::Data => {
                if packet.body.len() < 20 || packet.body.len() > usize::from(mtu) { continue; }
                let src = Ipv4Addr::new(packet.body[12], packet.body[13], packet.body[14], packet.body[15]);
                let dst = Ipv4Addr::new(packet.body[16], packet.body[17], packet.body[18], packet.body[19]);
                let mut targets = Vec::new();
                if let Ok(mut table) = sessions.lock() {
                    let Some(sender) = table.get_mut(&session_key(peer.ip())) else { continue };
                    if sender.ip != src { continue; }
                    sender.last_seen = Instant::now();
                    if is_broadcast(dst, subnet, prefix) {
                        targets.extend(table.values().filter(|c| c.ip != src).filter_map(|c| c.udp_addr));
                    } else if let Some(target) = table.values().find(|c| c.ip == dst).and_then(|c| c.udp_addr) {
                        targets.push(target);
                    }
                }
                for target in targets { let _ = socket.send_to(&packet.body, target).await; }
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

async fn run_tcp(bind: String, db: std::sync::Arc<crate::db::Database>, subnet: Ipv4Addr, prefix: u8, mtu: u16, max_clients: usize, sessions: Sessions) -> Result<(), RelayError> {
    let listener = TcpListener::bind(&bind).await?;
    eprintln!("TCP relay listening on {bind}");
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (mut stream, peer) = accepted?;
                let db = db.clone();
                let sessions = sessions.clone();
                tokio::spawn(async move {
                    // Read first bytes
                    let mut peek = [0u8; 4];
                    let n = match tokio::time::timeout(std::time::Duration::from_secs(5), stream.peek(&mut peek)).await {
                        Ok(Ok(n)) => n,
                        _ => 0,
                    };
                    if n >= 1 && peek[0] == 0x52 {
                        let _ = handle_tcp(stream, peer, db, subnet, prefix, mtu, max_clients, sessions).await;
                    } else {
                        use tokio::io::{AsyncReadExt, AsyncWriteExt};
                        let mut buf = vec![0u8; 4096];
                        let n = match stream.read(&mut buf).await { Ok(n) => n, Err(_) => 0 };
                        let request = String::from_utf8_lossy(&buf[..n]);
                        let path = request.lines().next().unwrap_or("").split_whitespace().nth(1).unwrap_or("/");
                        let method = request.lines().next().unwrap_or("").split_whitespace().next().unwrap_or("GET");
                        // For now, serve static pages; POST handling requires axum
                        let body = match (method, path) {
                            ("GET", "/" | "/dashboard") => "<!DOCTYPE html><html><head><title>RustLAN</title><style>body{font-family:sans-serif;margin:2rem;background:#0d121e;color:#e9f0fc}h1{color:#6ea0ff}a{color:#6ea0ff}</style></head><body><h1>RustLAN Admin</h1><p><a href=/setup>Setup</a> | <a href=/login>Login</a></p></body></html>",
                            ("GET", "/setup") => "<!DOCTYPE html><html><head><title>Setup</title><style>body{font-family:sans-serif;margin:2rem;background:#0d121e;color:#e9f0fc}h1{color:#6ea0ff}input{padding:8px;margin:4px;background:#131a2a;color:#e9f0fc;border:1px solid #29364e;border-radius:4px}button{background:#3770e1;color:#fff;border:none;padding:8px 16px;border-radius:4px;cursor:pointer}</style></head><body><h1>First-time Setup</h1><form method=POST action=/setup><input name=username placeholder=Username required><br><input name=password type=password placeholder=Password required><br><button type=submit>Create Admin</button></form></body></html>",
                            ("GET", "/login") => "<!DOCTYPE html><html><head><title>Login</title><style>body{font-family:sans-serif;margin:2rem;background:#0d121e;color:#e9f0fc}h1{color:#6ea0ff}input{padding:8px;margin:4px;background:#131a2a;color:#e9f0fc;border:1px solid #29364e;border-radius:4px}button{background:#3770e1;color:#fff;border:none;padding:8px 16px;border-radius:4px;cursor:pointer}</style></head><body><h1>Admin Login</h1><form method=POST action=/login><input name=username placeholder=Username required><br><input name=password type=password placeholder=Password required><br><button type=submit>Login</button></form></body></html>",
                            ("POST", "/setup") => {
                                // Extract form data (simple parse)
                                let username = extract_form_field(&request, "username").unwrap_or_default();
                                let password = extract_form_field(&request, "password").unwrap_or_default();
                                use argon2::{Argon2, PasswordHasher};
                                use argon2::password_hash::SaltString;
                                let salt = SaltString::generate(&mut argon2::password_hash::rand_core::OsRng);
                                let hash = Argon2::default().hash_password(password.as_bytes(), &salt).unwrap().to_string();
                                if db.create_admin(&username, &hash).is_ok() {
                                    "<html><body><h1>Admin created!</h1><p><a href=/login>Login</a></p></body></html>"
                                } else {
                                    "<html><body><h1>Error</h1><p>Failed to create admin (maybe already exists)</p></body></html>"
                                }
                            }
                            ("POST", "/login") => {
                                let username = extract_form_field(&request, "username").unwrap_or_default();
                                let password = extract_form_field(&request, "password").unwrap_or_default();
                                match db.authenticate_admin(&username, &password) {
                                    Ok(Some(_id)) => {
                                        if let Ok(token) = db.create_admin_session(_id) {
                                            // Can't set cookie in this simple handler, but show success
                                            &format!("<html><body><h1>Login successful!</h1><p>Session: {}</p><p><a href=/dashboard>Dashboard</a></p></body></html>", token)
                                        } else {
                                            "<html><body><h1>Login failed</h1></body></html>"
                                        }
                                    }
                                    _ => "<html><body><h1>Login failed</h1><p>Invalid credentials</p></body></html>",
                                }
                            }
                            _ => "<html><body><h1>404</h1></body></html>",
                        };
                        let response = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
                        let _ = stream.write_all(response.as_bytes()).await;
                        let _ = stream.shutdown().await;
                    }
                });
            }
        }
    }
}

async fn handle_tcp(mut stream: TcpStream, peer: SocketAddr, db: std::sync::Arc<crate::db::Database>, subnet: Ipv4Addr, prefix: u8, mtu: u16, max_clients: usize, sessions: Sessions) -> Result<(), RelayError> {
    stream.set_nodelay(true)?;
    let first = read_stream_packet(&mut stream).await?;
    if first.message_type != MessageType::HandshakeRequest { return Err(RelayError::InvalidHandshake); }
    let hello: Handshake = serde_json::from_slice(&first.body)?;
    let auth = db.authenticate(&hello.username, &hello.password).map_err(|_| RelayError::Authentication)?;
    let (user_id, _allowed) = match auth { Some((uid, _, true)) => (uid, true), _ => return Err(RelayError::Authentication) };
    let _ = user_id;
    let ip = assigned_ip(peer.ip(), hello.requested_ip, &sessions, max_clients)?;
    let reply = HandshakeReply { assigned_ip: ip, subnet_prefix: prefix, mtu, heartbeat_interval_ms: 10_000, selected_transport: TransportKind::Tcp };
    write_stream_packet(&mut stream, &Packet::new(MessageType::HandshakeResponse, serde_json::to_vec(&reply)?)).await?;

    let (tx, mut rx) = mpsc::channel::<Bytes>(STREAM_QUEUE);
    let key = session_key(peer.ip());
    if let Ok(mut table) = sessions.lock() {
        table.insert(key.clone(), ClientSession { ip, id: next_session_id(), _transport: TransportKind::Tcp, stream_tx: Some(tx.clone()), udp_addr: None, last_seen: Instant::now() });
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
                if let Ok(mut table) = sessions.lock() { if let Some(c) = table.get_mut(&key) { c.last_seen = Instant::now(); } }
                if let Ok(encoded) = Packet::new(MessageType::Pong, packet.body).encode() { let _ = tx.send(encoded).await; }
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
    // Reuse TCP framing over the TLS stream by adapting via manual read/write.
    // For simplicity, delegate to a generic handler using the same packet framing.
    let first = read_stream_packet_generic(&mut stream).await?;
    if first.message_type != MessageType::HandshakeRequest { return Err(RelayError::InvalidHandshake); }
    let hello: Handshake = serde_json::from_slice(&first.body)?;
    let auth = db.authenticate(&hello.username, &hello.password).map_err(|_| RelayError::Authentication)?;
    let (user_id, _allowed) = match auth { Some((uid, _, true)) => (uid, true), _ => return Err(RelayError::Authentication) };
    let _ = user_id;
    let ip = assigned_ip(peer.ip(), hello.requested_ip, &sessions, max_clients)?;
    let reply = HandshakeReply { assigned_ip: ip, subnet_prefix: prefix, mtu, heartbeat_interval_ms: 10_000, selected_transport: TransportKind::Tls };
    write_stream_packet_generic(&mut stream, &Packet::new(MessageType::HandshakeResponse, serde_json::to_vec(&reply)?)).await?;

    let (tx, _rx) = mpsc::channel::<Bytes>(STREAM_QUEUE);
    let key = session_key(peer.ip());
    if let Ok(mut table) = sessions.lock() {
        table.insert(key.clone(), ClientSession { ip, id: next_session_id(), _transport: TransportKind::Tls, stream_tx: Some(tx.clone()), udp_addr: None, last_seen: Instant::now() });
    }
    // Split not available generically; do sequential loop.
    loop {
        let packet = match read_stream_packet_generic(&mut stream).await { Ok(p) => p, Err(_) => break };
        match packet.message_type {
            MessageType::Ping => {
                if let Ok(mut table) = sessions.lock() { if let Some(c) = table.get_mut(&key) { c.last_seen = Instant::now(); } }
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

pub async fn run(config: rustlan_common::AppConfig, db: std::sync::Arc<crate::db::Database>) -> Result<(), String> {
    let (subnet, prefix) = parse_subnet(&config.network.subnet)?;
    let sessions = Arc::new(Mutex::new(HashMap::new()));
    let mut tasks = JoinSet::new();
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
        tasks.spawn(async move { run_tcp(bind, db, subnet, prefix, mtu, max, sessions).await });
    }
    if config.security.tls_termination == rustlan_common::TlsTermination::Application && !config.server.tls_bind.is_empty() {
        if let (Some(cert), Some(key)) = (config.server.tls_cert_path.clone(), config.server.tls_key_path.clone()) {
            let bind = config.server.tls_bind.clone();
            let sessions = sessions.clone();
            let db = db.clone();
            let mtu = config.network.mtu;
            let max = config.server.max_clients;
            tasks.spawn(async move { run_tls(bind, cert, key, db, subnet, prefix, mtu, max, sessions).await });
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
