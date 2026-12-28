use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use bytes::Bytes;
use magic_lan_common::{MessageType, Packet, ProtocolError, TransportKind};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::{
    net::{TcpListener, UdpSocket},
    task::JoinSet,
};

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
    user_id: i64,
    db_session_id: i64,
    _transport: TransportKind,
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
    #[error("client limit reached")]
    ClientLimit,
    #[error("virtual address pool exhausted")]
    AddressPoolExhausted,
    #[error("session lock poisoned")]
    LockPoisoned,
}

fn session_key(peer: SocketAddr) -> String {
    peer.to_string()
}

fn assigned_ip(
    source: IpAddr,
    requested: Option<Ipv4Addr>,
    sessions: &Sessions,
    max_clients: usize,
) -> Result<Ipv4Addr, RelayError> {
    let mut table = sessions.lock().map_err(|_| RelayError::LockPoisoned)?;
    table.retain(|_, client| client.last_seen.elapsed() < CLIENT_TIMEOUT);
    if table.len() >= max_clients {
        return Err(RelayError::ClientLimit);
    }
    if let Some(ip) = requested {
        if ip.octets()[..3] != [192, 168, 77] {
            return Err(RelayError::InvalidHandshake);
        }
        if table.values().any(|client| client.ip == ip) {
            return Err(RelayError::InvalidHandshake);
        }
        return Ok(ip);
    }
    let seed = match source {
        IpAddr::V4(v4) => u16::from(v4.octets()[2]) * 257 + u16::from(v4.octets()[3]),
        IpAddr::V6(_) => 0,
    };
    for offset in 0..254u16 {
        let host = 2 + (seed + offset) % 253;
        let candidate = Ipv4Addr::new(192, 168, 77, host as u8);
        if !table.values().any(|client| client.ip == candidate) {
            return Ok(candidate);
        }
    }
    Err(RelayError::AddressPoolExhausted)
}

async fn run_udp(
    bind: String,
    db: std::sync::Arc<crate::db::Database>,
    subnet: Ipv4Addr,
    prefix: u8,
    mtu: u16,
    max_clients: usize,
    sessions: Sessions,
) -> Result<(), RelayError> {
    let socket = Arc::new(UdpSocket::bind(&bind).await?);
    eprintln!("UDP relay listening on {bind}");
    let mut buffer = vec![0u8; UDP_BUFFER];
    loop {
        let (length, peer) = socket.recv_from(&mut buffer).await?;
        if length < 4 || length > MAX_UDP_PACKET {
            continue;
        }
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
                let Ok(handshake) = serde_json::from_slice::<Handshake>(&packet.body) else {
                    continue;
                };
                let auth = db
                    .authenticate(&handshake.username, &handshake.password)
                    .unwrap_or(None);
                let (user_id, db_ip, allowed) = match auth {
                    Some((uid, ip, true)) => (uid, ip, true),
                    _ => {
                        eprintln!("UDP auth failed for {}", handshake.username);
                        continue;
                    }
                };
                let _ = allowed;
                let requested = handshake
                    .requested_ip
                    .or_else(|| db_ip.and_then(|v| v.parse().ok()));
                if let Ok(mut t) = sessions.lock() {
                    t.retain(|_, c| c.user_id != user_id);
                }
                let ip = match assigned_ip(peer.ip(), requested, &sessions, max_clients) {
                    Ok(ip) => ip,
                    Err(e) => {
                        eprintln!("UDP assigned_ip failed for {}: {}", handshake.username, e);
                        continue;
                    }
                };
                let reply = HandshakeReply {
                    assigned_ip: ip,
                    subnet_prefix: prefix,
                    mtu,
                    heartbeat_interval_ms: 10_000,
                    selected_transport: TransportKind::Udp,
                };
                let Ok(body) = serde_json::to_vec(&reply) else {
                    continue;
                };
                let Ok(encoded) = Packet::new(MessageType::HandshakeResponse, body).encode() else {
                    continue;
                };
                if socket.send_to(&encoded, peer).await.is_err() {
                    continue;
                }
                let db_session_id = db.record_session(user_id, &ip.to_string(), "udp").unwrap_or(0);
                if let Ok(mut table) = sessions.lock() {
                    table.insert(
                        session_key(peer),
                        ClientSession {
                            ip,
                            user_id,
                            db_session_id,
                            _transport: TransportKind::Udp,
                            udp_addr: Some(peer),
                            last_seen: Instant::now(),
                        },
                    );
                    eprintln!(
                        "UDP session inserted for {} ip {} (table size {})",
                        handshake.username,
                        ip,
                        table.len()
                    );
                } else {
                    eprintln!("UDP sessions lock poisoned");
                }
            }
            MessageType::Ping => {
                let rtt = if packet.body.len() >= 8 {
                    f64::from_le_bytes(packet.body[..8].try_into().unwrap_or([0u8; 8]))
                } else {
                    0.0
                };
                let sid = if let Ok(mut table) = sessions.lock() {
                    if let Some(client) = table.get_mut(&session_key(peer)) {
                        client.last_seen = Instant::now();
                        Some(client.db_session_id)
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Ok(encoded) = Packet::new(MessageType::Pong, packet.body).encode() {
                    let _ = socket.send_to(&encoded, peer).await;
                }
                if let Some(sid) = sid {
                    let _ = db.record_metric(sid, rtt, 0.0);
                }
            }
            MessageType::Data => {
                if packet.body.len() < 20 || packet.body.len() > usize::from(mtu) {
                    continue;
                }
                let src = Ipv4Addr::new(
                    packet.body[12],
                    packet.body[13],
                    packet.body[14],
                    packet.body[15],
                );
                let dst = Ipv4Addr::new(
                    packet.body[16],
                    packet.body[17],
                    packet.body[18],
                    packet.body[19],
                );
                let mut targets = Vec::new();
                if let Ok(mut table) = sessions.lock() {
                    let Some(sender) = table.get_mut(&session_key(peer)) else {
                        continue;
                    };
                    if sender.ip != src {
                        continue;
                    }
                    sender.last_seen = Instant::now();
                    if is_broadcast(dst, subnet, prefix) {
                        targets.extend(
                            table
                                .values()
                                .filter(|c| c.ip != src)
                                .filter_map(|c| c.udp_addr),
                        );
                    } else if let Some(target) = table
                        .values()
                        .find(|c| c.ip == dst)
                        .and_then(|c| c.udp_addr)
                    {
                        targets.push(target);
                    }
                }
                for target in targets {
                    let _ = socket.send_to(&raw, target).await;
                }
            }
            _ => {}
        }
    }
}

fn extract_form_field(request: &str, field: &str) -> Option<String> {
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

async fn run_http(
    bind: String,
    db: std::sync::Arc<crate::db::Database>,
    sessions: Sessions,
) -> Result<(), RelayError> {
    let listener = TcpListener::bind(&bind).await?;
    eprintln!("HTTP web panel listening on {bind}");
    loop {
        let (stream, peer) = listener.accept().await?;
        let db = db.clone();
        let sessions = sessions.clone();
        tokio::spawn(async move {
            handle_http(stream, peer, db, sessions).await;
        });
    }
}

pub async fn run(
    config: magic_lan_common::AppConfig,
    db: std::sync::Arc<crate::db::Database>,
) -> Result<(), String> {
    let (subnet, prefix) = parse_subnet(&config.network.subnet)?;
    let sessions = Arc::new(Mutex::new(HashMap::new()));
    let mut tasks = JoinSet::new();
    let bind = config.server.listen_addr.clone();
    let mtu = config.network.mtu;
    let max = config.server.max_clients;
    {
        let bind = bind.clone();
        let sessions = sessions.clone();
        let db = db.clone();
        tasks.spawn(async move { run_udp(bind, db, subnet, prefix, mtu, max, sessions).await });
    }
    {
        let bind = bind.clone();
        let sessions = sessions.clone();
        let db = db.clone();
        tasks.spawn(async move { run_http(bind, db, sessions).await });
    }
    if tasks.is_empty() {
        return Err("no listeners are enabled".into());
    }
    while let Some(result) = tasks.join_next().await {
        match result {
            Ok(Ok(())) => {}
            Ok(Err(error)) => return Err(error.to_string()),
            Err(error) => return Err(error.to_string()),
        }
    }
    Ok(())
}

fn is_broadcast(dst: Ipv4Addr, subnet: Ipv4Addr, prefix: u8) -> bool {
    if dst == Ipv4Addr::BROADCAST {
        return true;
    }
    if prefix > 30 {
        return false;
    }
    let mask = u32::MAX << (32 - prefix);
    u32::from(dst) == (u32::from(subnet) | !mask)
}

fn parse_subnet(value: &str) -> Result<(Ipv4Addr, u8), String> {
    let (ip, prefix) = value
        .split_once('/')
        .ok_or("subnet must include CIDR prefix")?;
    Ok((
        ip.parse().map_err(|_| "invalid IPv4 subnet")?,
        prefix.parse().map_err(|_| "invalid subnet prefix")?,
    ))
}

async fn handle_http(
    mut stream: tokio::net::TcpStream,
    _peer: SocketAddr,
    db: std::sync::Arc<crate::db::Database>,
    sessions: Sessions,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut buf = vec![0u8; 8192];
    let n = match tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut buf)).await
    {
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
    let authed = cookie_token
        .as_ref()
        .map(|t| db.validate_admin_session(t).unwrap_or(false))
        .unwrap_or(false);
    let (status, content_type, body, set_cookie) =
        route_http(&method, &path, &query, &request, authed, &db, &sessions).await;
    let mut response = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        status,
        content_type,
        body.len()
    );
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

async fn route_http(
    method: &str,
    path: &str,
    query: &str,
    request: &str,
    authed: bool,
    db: &std::sync::Arc<crate::db::Database>,
    sessions: &Sessions,
) -> (String, &'static str, String, Option<String>) {
    let admin_count = db.admin_count().unwrap_or(0);
    if method == "GET" && path == "/" {
        if admin_count == 0 {
            return redirect("/setup");
        }
        if authed {
            return redirect("/dashboard");
        }
        return redirect("/login");
    }
    if method == "GET" && path == "/setup" {
        if admin_count > 0 {
            return redirect("/login");
        }
        return (ok(), "text/html; charset=utf-8", setup_page_html(), None);
    }
    if method == "POST" && path == "/setup" {
        if admin_count > 0 {
            return redirect("/login");
        }
        let username = extract_form_field(request, "username").unwrap_or_default();
        let password = extract_form_field(request, "password").unwrap_or_default();
        if username.trim().is_empty() || password.is_empty() {
            return (
                bad(),
                "text/html; charset=utf-8",
                simple_page("Setup", "Username and password are required."),
                None,
            );
        }
        use argon2::{Argon2, PasswordHasher};
        use argon2::password_hash::SaltString;
        let salt = SaltString::generate(&mut argon2::password_hash::rand_core::OsRng);
        let hash = Argon2::new(
            argon2::Algorithm::Argon2id,
            argon2::Version::V0x13,
            argon2::Params::new(256, 1, 1, None).unwrap(),
        )
        .hash_password(password.as_bytes(), &salt)
        .unwrap()
        .to_string();
        if db.create_admin(&username, &hash).is_err() {
            return (
                bad(),
                "text/html; charset=utf-8",
                simple_page("Setup", "Failed to create admin (maybe already exists)."),
                None,
            );
        }
        let token = db
            .authenticate_admin(&username, &password)
            .ok()
            .flatten()
            .and_then(|id| db.create_admin_session(id).ok());
        let cookie = token.map(|t| format!("session={}; Path=/; HttpOnly; Max-Age=604800", t));
        return (
            redirect_status(),
            "text/html; charset=utf-8",
            redirect_body("/dashboard"),
            cookie,
        );
    }
    if method == "GET" && path == "/login" {
        if admin_count == 0 {
            return redirect("/setup");
        }
        if authed {
            return redirect("/dashboard");
        }
        return (ok(), "text/html; charset=utf-8", login_page_html(), None);
    }
    if method == "POST" && path == "/login" {
        let username = extract_form_field(request, "username").unwrap_or_default();
        let password = extract_form_field(request, "password").unwrap_or_default();
        match db.authenticate_admin(&username, &password) {
            Ok(Some(id)) => {
                if let Ok(token) = db.create_admin_session(id) {
                    let cookie = format!("session={}; Path=/; HttpOnly; Max-Age=604800", token);
                    return (
                        redirect_status(),
                        "text/html; charset=utf-8",
                        redirect_body("/dashboard"),
                        Some(cookie),
                    );
                }
                return (
                    bad(),
                    "text/html; charset=utf-8",
                    simple_page("Login", "Session creation failed."),
                    None,
                );
            }
            _ => {
                return (
                    bad(),
                    "text/html; charset=utf-8",
                    simple_page("Login", "Invalid credentials."),
                    None,
                )
            }
        }
    }
    if method == "GET" && path == "/logout" {
        return (
            redirect_status(),
            "text/html; charset=utf-8",
            redirect_body("/login"),
            Some("session=; Path=/; HttpOnly; Max-Age=0".to_string()),
        );
    }
    if !authed {
        return redirect("/login");
    }
    if method == "GET" && path == "/dashboard" {
        return (
            ok(),
            "text/html; charset=utf-8",
            dashboard_html(db, sessions),
            None,
        );
    }
    if method == "GET" && path == "/users" {
        return (
            ok(),
            "text/html; charset=utf-8",
            users_html(db, sessions),
            None,
        );
    }
    if method == "POST" && path == "/users" {
        let username = extract_form_field(request, "username").unwrap_or_default();
        let password = extract_form_field(request, "password").unwrap_or_default();
        let assigned_ip = extract_form_field(request, "assigned_ip").unwrap_or_default();
        let assigned_ip = if assigned_ip.trim().is_empty() {
            None
        } else {
            Some(assigned_ip)
        };
        if username.trim().is_empty() || password.is_empty() {
            return (
                bad(),
                "text/html; charset=utf-8",
                simple_page("Users", "Username and password are required."),
                None,
            );
        }
        use argon2::{Argon2, PasswordHasher};
        use argon2::password_hash::SaltString;
        let salt = SaltString::generate(&mut argon2::password_hash::rand_core::OsRng);
        let hash = Argon2::new(
            argon2::Algorithm::Argon2id,
            argon2::Version::V0x13,
            argon2::Params::new(256, 1, 1, None).unwrap(),
        )
        .hash_password(password.as_bytes(), &salt)
        .unwrap()
        .to_string();
        let _ = db.create_user(&username, &hash, assigned_ip.as_deref());
        return redirect("/users");
    }
    if method == "POST" && path == "/users/update" {
        let id: i64 = extract_form_field(request, "id")
            .unwrap_or_default()
            .parse()
            .unwrap_or(0);
        let assigned_ip = extract_form_field(request, "assigned_ip").unwrap_or_default();
        let assigned_ip = if assigned_ip.trim().is_empty() {
            None
        } else {
            Some(assigned_ip)
        };
        let allowed_raw = extract_form_field(request, "allowed").unwrap_or_default();
        let allowed = allowed_raw == "1" || allowed_raw == "on" || allowed_raw == "true";
        let _ = db.update_user(id, assigned_ip.as_deref(), allowed);
        let new_pw = extract_form_field(request, "password").unwrap_or_default();
        if !new_pw.is_empty() {
            use argon2::{Argon2, PasswordHasher};
            use argon2::password_hash::SaltString;
            let salt = SaltString::generate(&mut argon2::password_hash::rand_core::OsRng);
            let hash = Argon2::new(
                argon2::Algorithm::Argon2id,
                argon2::Version::V0x13,
                argon2::Params::new(256, 1, 1, None).unwrap(),
            )
            .hash_password(new_pw.as_bytes(), &salt)
            .unwrap()
            .to_string();
            let _ = db.set_user_password(id, &hash);
        }
        return redirect("/users");
    }
    if method == "POST" && path == "/users/delete" {
        let id: i64 = extract_form_field(request, "id")
            .unwrap_or_default()
            .parse()
            .unwrap_or(0);
        let _ = db.delete_user(id);
        return redirect("/users");
    }
    if method == "GET" && path == "/metrics" {
        let user_id = query_param(query, "user_id").and_then(|v| v.parse::<i64>().ok());
        return (
            ok(),
            "text/html; charset=utf-8",
            metrics_html(db, user_id),
            None,
        );
    }
    if method == "GET" && path == "/api/users" {
        let users = db.list_users().unwrap_or_default();
        let arr: Vec<serde_json::Value> = users
            .into_iter()
            .map(|(id, username, ip, allowed)| {
                serde_json::json!({"id": id, "username": username, "assigned_ip": ip, "allowed": allowed})
            })
            .collect();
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
        let arr: Vec<serde_json::Value> = online
            .into_iter()
            .map(|(uid, ip)| serde_json::json!({"user_id": uid, "virtual_ip": ip}))
            .collect();
        let body = serde_json::to_string(&serde_json::json!({"online": arr})).unwrap_or_default();
        return (ok(), "application/json", body, None);
    }
    if method == "GET" && path == "/api/sessions" {
        let sessions_list = db.list_sessions(50).unwrap_or_default();
        let arr: Vec<serde_json::Value> = sessions_list
            .into_iter()
            .map(
                |(id, username, ip, transport, connected_at, disconnected_at)| {
                    serde_json::json!({"id": id, "username": username, "ip": ip, "transport": transport, "connected_at": connected_at, "disconnected_at": disconnected_at})
                },
            )
            .collect();
        let body = serde_json::to_string(&serde_json::json!({"sessions": arr})).unwrap_or_default();
        return (ok(), "application/json", body, None);
    }
    if method == "GET" && path == "/api/metrics" {
        let uid = query_param(query, "user_id").and_then(|v| v.parse::<i64>().ok());
        let m = db.list_metrics(uid, 100).unwrap_or_default();
        let arr: Vec<serde_json::Value> = m
            .into_iter()
            .map(|(id, user_id, username, rtt, loss, recorded_at)| {
                serde_json::json!({"id": id, "user_id": user_id, "username": username, "rtt_ms": rtt, "loss_ratio": loss, "recorded_at": recorded_at})
            })
            .collect();
        let body = serde_json::to_string(&serde_json::json!({"metrics": arr})).unwrap_or_default();
        return (ok(), "application/json", body, None);
    }
    (
        not_found_status(),
        "text/html; charset=utf-8",
        simple_page("404", "Page not found."),
        None,
    )
}

fn query_param(query: &str, name: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == name {
                return Some(url_decode(v));
            }
        }
    }
    None
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn rtt_class(rtt: f64) -> &'static str {
    if rtt < 60.0 {
        "rtt-good"
    } else if rtt < 130.0 {
        "rtt-warn"
    } else {
        "rtt-bad"
    }
}

const CRYSTAL_SVG: &str = r##"<svg width="34" height="34" viewBox="0 0 40 40" fill="none" aria-hidden="true"><circle cx="20" cy="20" r="18" stroke="#d9ad5b" stroke-opacity="0.48" stroke-width="1"/><polygon points="20,5 30,13 27,29 20,35 13,29 10,13" fill="#5c40ba" fill-opacity="0.45" stroke="#9b7bff" stroke-width="1.3"/><polygon points="20,5 30,13 20,18 10,13" fill="#9b7bff" fill-opacity="0.42"/><polygon points="20,18 30,13 27,29 20,35" fill="#7cd4fd" fill-opacity="0.18"/><line x1="20" y1="5" x2="20" y2="35" stroke="#f1ece4" stroke-opacity="0.35" stroke-width="0.9"/></svg>"##;

const CSS: &str = r##"
:root{
  --bg-void:#0b0a10;--bg-tome:#13111c;--bg-recess:#0e0d16;--bg-input:#0c0b13;
  --border-tome:#2c2840;--border-soft:#211d32;--brass:#d9ad5b;--brass-dim:rgba(217,173,91,.38);
  --text-parchment:#f1ece4;--text-muted:#9892ac;--text-dim:#5e5974;
  --violet:#9b7bff;--violet-deep:#5c40ba;--ice:#7cd4fd;--emerald:#34d399;--amber:#f5a642;--crimson:#e05263;
  --radius-lg:14px;--radius-md:10px;--radius-sm:8px;
}
*{box-sizing:border-box}
html,body{margin:0;padding:0;min-height:100%;background-color:var(--bg-void);background-image:radial-gradient(900px 480px at 15% -5%,rgba(92,64,186,.14) 0%,transparent 65%),radial-gradient(700px 420px at 90% 10%,rgba(217,173,91,.05) 0%,transparent 60%);color:var(--text-parchment);font-family:Inter,"Segoe UI",system-ui,-apple-system,sans-serif;font-size:14px;line-height:1.5;-webkit-font-smoothing:antialiased}
.mono{font-family:"JetBrains Mono","Fira Code","Cascadia Code",ui-monospace,SFMono-Regular,Menlo,monospace}
.nowrap{white-space:nowrap}
a{color:var(--ice);text-decoration:none}
a:hover{text-decoration:underline}

.app{display:grid;grid-template-columns:264px 1fr;min-height:100vh}
.sidebar{background:linear-gradient(180deg,#110f1a 0%,#0b0a10 100%);border-right:1px solid var(--border-tome);padding:22px 16px;display:flex;flex-direction:column;position:sticky;top:0;height:100vh}
.brand-row{display:flex;align-items:center;gap:12px;padding:4px 4px 18px;border-bottom:1px solid var(--border-soft);margin-bottom:18px}
.brand-title-wrap{display:flex;flex-direction:column;gap:3px;min-width:0}
.brand-title{display:flex;align-items:center;gap:8px;font-weight:800;font-size:15.5px;letter-spacing:.07em;color:var(--text-parchment);white-space:nowrap}
.tag-udp{font-size:9.5px;font-weight:700;letter-spacing:.08em;padding:2px 6px;border-radius:5px;background:rgba(155,123,255,.14);border:1px solid rgba(155,123,255,.35);color:var(--violet);white-space:nowrap;flex-shrink:0}
.brand-sub{font-size:11px;color:var(--text-dim);letter-spacing:.06em;text-transform:uppercase}

.nav-section-label{font-size:10px;font-weight:700;letter-spacing:.12em;text-transform:uppercase;color:var(--text-dim);padding:0 10px 8px}
.nav{display:flex;flex-direction:column;gap:4px;flex:1}
.nav a{display:flex;align-items:center;gap:10px;padding:10px 12px;border-radius:var(--radius-md);color:var(--text-muted);font-size:13.5px;font-weight:500;border:1px solid transparent;transition:background .15s ease,color .15s ease,border-color .15s ease}
.nav a:hover{background:rgba(255,255,255,.03);color:var(--text-parchment);text-decoration:none}
.nav a.active{background:linear-gradient(90deg,rgba(155,123,255,.14),rgba(155,123,255,.03));border-color:rgba(155,123,255,.32);color:var(--text-parchment);font-weight:600}
.nav-icon{width:16px;height:16px;opacity:.78;flex-shrink:0}
.nav a.active .nav-icon{color:var(--violet);opacity:1}
.nav-divider{height:1px;background:var(--border-soft);margin:14px 4px}
.sidebar-footer{margin-top:auto;padding:11px 12px;border-radius:var(--radius-md);background:var(--bg-recess);border:1px solid var(--border-soft);display:flex;align-items:center;justify-content:space-between;font-size:12px;color:var(--text-muted);gap:8px}
.status-dot{width:8px;height:8px;border-radius:50%;display:inline-block;background:var(--emerald);box-shadow:0 0 8px rgba(52,211,153,.55);margin-right:6px;flex-shrink:0}

.main{padding:26px 32px 40px;max-width:1280px;width:100%}
.topbar{display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap;margin-bottom:22px}
.topbar h1{margin:0;font-size:22px;font-weight:700;letter-spacing:.01em;color:var(--text-parchment)}
.topbar p{margin:3px 0 0;font-size:13px;color:var(--text-muted)}
.status-pill{display:inline-flex;align-items:center;gap:8px;padding:6px 12px;border-radius:999px;background:var(--bg-tome);border:1px solid var(--border-tome);font-size:12px;font-weight:600;color:var(--text-muted);white-space:nowrap}
.status-pill.online{border-color:rgba(52,211,153,.35);background:rgba(52,211,153,.08);color:var(--emerald)}

.tome-card{position:relative;background:var(--bg-tome);border:1px solid var(--border-tome);border-radius:var(--radius-lg);padding:20px;margin-bottom:20px;box-shadow:0 14px 36px rgba(0,0,0,.38)}
.tome-card::before,.tome-card::after{content:"";position:absolute;width:12px;height:12px;pointer-events:none}
.tome-card::before{top:6px;left:6px;border-top:1.5px solid var(--brass-dim);border-left:1.5px solid var(--brass-dim);border-top-left-radius:4px}
.tome-card::after{bottom:6px;right:6px;border-bottom:1.5px solid var(--brass-dim);border-right:1.5px solid var(--brass-dim);border-bottom-right-radius:4px}
.card-header{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:14px;padding-bottom:10px;border-bottom:1px solid var(--border-soft)}
.card-title{margin:0;font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.1em;color:var(--brass)}
.card-meta{font-size:12px;color:var(--text-dim);white-space:nowrap}

.stat-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:14px;margin-bottom:20px}
.crystal-stat{background:var(--bg-recess);border:1px solid var(--border-tome);border-radius:var(--radius-md);padding:15px 16px;position:relative;overflow:hidden}
.crystal-stat::after{content:"";position:absolute;top:0;left:0;right:0;height:2px;background:linear-gradient(90deg,transparent,var(--violet-deep),transparent);opacity:.75}
.crystal-stat.emerald::after{background:linear-gradient(90deg,transparent,var(--emerald),transparent)}
.crystal-stat.brass::after{background:linear-gradient(90deg,transparent,var(--brass),transparent)}
.crystal-stat .label{font-size:10.5px;font-weight:700;text-transform:uppercase;letter-spacing:.1em;color:var(--text-dim)}
.crystal-stat .value{font-size:24px;font-weight:700;margin-top:6px;color:var(--text-parchment);letter-spacing:-.01em}
.crystal-stat .hint{font-size:12px;color:var(--text-muted);margin-top:3px}

.two-col{display:grid;grid-template-columns:1fr 1.45fr;gap:18px;align-items:start}
.table-wrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:13.5px}
th{text-align:left;padding:9px 12px;font-size:10.5px;font-weight:700;text-transform:uppercase;letter-spacing:.08em;color:var(--text-dim);border-bottom:1px solid var(--border-tome);white-space:nowrap}
td{padding:11px 12px;border-bottom:1px solid var(--border-soft);color:var(--text-parchment);vertical-align:middle}
tr:last-child td{border-bottom:none}
tr:hover td{background:rgba(155,123,255,.035)}

.badge{display:inline-flex;align-items:center;gap:5px;padding:3px 9px;border-radius:999px;font-size:11px;font-weight:600;letter-spacing:.03em;white-space:nowrap}
.badge.ok{background:rgba(52,211,153,.12);border:1px solid rgba(52,211,153,.3);color:var(--emerald)}
.badge.off{background:rgba(224,82,99,.12);border:1px solid rgba(224,82,99,.3);color:var(--crimson)}
.badge.muted{background:rgba(152,146,172,.1);border:1px solid var(--border-tome);color:var(--text-muted)}
.badge.violet{background:rgba(155,123,255,.12);border:1px solid rgba(155,123,255,.32);color:var(--violet)}
.rtt-good{color:var(--emerald);font-weight:600}
.rtt-warn{color:var(--amber);font-weight:600}
.rtt-bad{color:var(--crimson);font-weight:600}

.form-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;align-items:end}
.field-label{display:block;font-size:10.5px;font-weight:700;text-transform:uppercase;letter-spacing:.08em;color:var(--text-muted);margin-bottom:6px}
input[type="text"],input[type="password"],input:not([type]),select{width:100%;padding:9px 11px;border-radius:var(--radius-sm);border:1px solid var(--border-tome);background:var(--bg-input);color:var(--text-parchment);font-size:13.5px;outline:none;transition:border-color .15s ease,box-shadow .15s ease}
input::placeholder{color:var(--text-dim)}
input:focus,select:focus{border-color:var(--violet);box-shadow:0 0 0 2px rgba(155,123,255,.16)}
.chk-wrap{display:inline-flex;align-items:center;gap:6px;font-size:12.5px;color:var(--text-muted);cursor:pointer;user-select:none;white-space:nowrap}
input[type="checkbox"]{accent-color:var(--violet);width:15px;height:15px;cursor:pointer;margin:0}

button,.btn{display:inline-flex;align-items:center;justify-content:center;gap:6px;padding:9px 16px;border-radius:var(--radius-sm);border:1px solid rgba(155,123,255,.45);background:linear-gradient(180deg,#7455dc 0%,var(--violet-deep) 100%);color:var(--text-parchment);font-size:13px;font-weight:600;cursor:pointer;transition:filter .15s ease,transform .08s ease;white-space:nowrap}
button:hover,.btn:hover{filter:brightness(1.1);text-decoration:none}
button:active{transform:translateY(1px)}
button.ghost{background:var(--bg-recess);border-color:var(--border-tome);color:var(--text-parchment);padding:6px 12px;font-size:12.5px;height:32px}
button.ghost:hover{border-color:var(--brass-dim);color:var(--brass)}
button.danger{background:rgba(224,82,99,.14);border-color:rgba(224,82,99,.4);color:var(--crimson);padding:6px 12px;font-size:12.5px;height:32px}
button.danger:hover{background:rgba(224,82,99,.24)}

.user-actions{display:flex;align-items:center;gap:8px;flex-wrap:nowrap}
.inline-form{display:inline-flex;align-items:center;gap:8px;flex-wrap:nowrap;margin:0}
.w-ip{width:128px!important;height:32px;padding:5px 9px!important;font-size:12.5px!important}
.w-pw{width:118px!important;height:32px;padding:5px 9px!important;font-size:12.5px!important}
.empty{color:var(--text-muted);padding:24px;text-align:center}

.pulse-box{background:var(--bg-recess);border:1px solid var(--border-tome);border-radius:var(--radius-md);padding:12px 14px;margin-bottom:18px}
.pulse-head{display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;font-size:11px;color:var(--text-muted);text-transform:uppercase;letter-spacing:.08em}

.auth-wrap{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px}
.auth-card{width:100%;max-width:410px;padding:28px}
.auth-brand{display:flex;align-items:center;gap:12px;margin-bottom:20px}
.auth-card h1{margin:0 0 4px;font-size:20px;font-weight:700}
.auth-card .subtitle{color:var(--text-muted);font-size:13px;margin:0 0 22px}
.auth-field{margin-bottom:15px}

@media(max-width:980px){.two-col{grid-template-columns:1fr}}
@media(max-width:760px){.app{grid-template-columns:1fr}.sidebar{position:relative;height:auto;border-right:none;border-bottom:1px solid var(--border-tome)}.main{padding:20px 16px}}
"##;

fn shell(active: &str, title: &str, body: &str) -> String {
    let nav_icon = |key: &str| match key {
        "dashboard" => r##"<svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/></svg>"##,
        "users" => r##"<svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>"##,
        "metrics" => r##"<svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>"##,
        _ => r##"<svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>"##,
    };
    let nav = |href: &str, label: &str, key: &str| {
        let cls = if active == key { "active" } else { "" };
        format!(
            r##"<a class="{cls}" href="{href}">{icon}{label}</a>"##,
            cls = cls,
            href = href,
            icon = nav_icon(key),
            label = label
        )
    };
    format!(
        r##"<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{title} · MagicLAN</title><style>{css}</style></head><body><div class="app"><aside class="sidebar"><div class="brand-row">{logo}<div class="brand-title-wrap"><div class="brand-title">MAGICLAN <span class="tag-udp">RAW UDP</span></div><div class="brand-sub">Admin Console</div></div></div><div class="nav-section-label">Navigation</div><nav class="nav">{n1}{n2}{n3}<div class="nav-divider"></div>{n4}</nav><div class="sidebar-footer"><span><span class="status-dot"></span>Relay Active</span><span class="mono" style="color:var(--text-dim)">UDP</span></div></aside><main class="main">{body}</main></div></body></html>"##,
        title = html_escape(title),
        css = CSS,
        logo = CRYSTAL_SVG,
        n1 = nav("/dashboard", "Dashboard", "dashboard"),
        n2 = nav("/users", "Users", "users"),
        n3 = nav("/metrics", "Metrics", "metrics"),
        n4 = nav("/logout", "Logout", "logout"),
        body = body
    )
}

fn auth_shell(title: &str, body: &str) -> String {
    format!(
        r##"<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{title} · MagicLAN</title><style>{css}</style></head><body><div class="auth-wrap"><div class="tome-card auth-card">{body}</div></div></body></html>"##,
        title = html_escape(title),
        css = CSS,
        body = body
    )
}

fn simple_page(title: &str, msg: &str) -> String {
    auth_shell(
        title,
        &format!(
            r##"<div class="auth-brand">{logo}<div><div class="brand-title">MAGICLAN <span class="tag-udp">RAW UDP</span></div><div class="brand-sub">Admin Console</div></div></div><h1>{title}</h1><p class="subtitle">{msg}</p><a class="btn" href="/" style="width:100%">Back</a>"##,
            logo = CRYSTAL_SVG,
            title = html_escape(title),
            msg = html_escape(msg)
        ),
    )
}

fn setup_page_html() -> String {
    auth_shell(
        "Setup",
        &format!(
            r##"<div class="auth-brand">{logo}<div><div class="brand-title">MAGICLAN <span class="tag-udp">INITIALIZE</span></div><div class="brand-sub">First-Time Setup</div></div></div><h1>Create Admin Account</h1><p class="subtitle">No administrator exists yet. Set up the primary console account.</p><form method="POST" action="/setup"><div class="auth-field"><label class="field-label">Administrator Username</label><input name="username" placeholder="admin" required autofocus></div><div class="auth-field"><label class="field-label">Password</label><input name="password" type="password" placeholder="Choose a strong password" required></div><button type="submit" style="width:100%;margin-top:6px">Create Admin</button></form>"##,
            logo = CRYSTAL_SVG
        ),
    )
}

fn login_page_html() -> String {
    auth_shell(
        "Login",
        &format!(
            r##"<div class="auth-brand">{logo}<div><div class="brand-title">MAGICLAN <span class="tag-udp">RAW UDP</span></div><div class="brand-sub">Admin Console</div></div></div><h1>Admin Sign In</h1><p class="subtitle">Enter your administrator credentials to manage the relay.</p><form method="POST" action="/login"><div class="auth-field"><label class="field-label">Username</label><input name="username" placeholder="admin" required autofocus></div><div class="auth-field"><label class="field-label">Password</label><input name="password" type="password" placeholder="••••••••" required></div><button type="submit" style="width:100%;margin-top:6px">Sign In</button></form>"##,
            logo = CRYSTAL_SVG
        ),
    )
}

fn dashboard_html(db: &std::sync::Arc<crate::db::Database>, sessions: &Sessions) -> String {
    let users = db.list_users().unwrap_or_default();
    let total_users = users.len();
    let allowed = users.iter().filter(|u| u.3).count();

    let mut online_ids = std::collections::HashSet::new();
    let mut online_list: Vec<(i64, String)> = Vec::new();
    if let Ok(table) = sessions.lock() {
        for c in table.values() {
            if c.last_seen.elapsed() < CLIENT_TIMEOUT && online_ids.insert(c.user_id) {
                online_list.push((c.user_id, c.ip.to_string()));
            }
        }
    }
    let online_count = online_ids.len();

    let sess = db.list_sessions(8).unwrap_or_default();
    let recent_rows: String = if sess.is_empty() {
        r##"<tr><td colspan="6" class="empty">No sessions recorded yet</td></tr>"##.to_string()
    } else {
        sess.into_iter()
            .map(|(id, username, ip, transport, connected_at, disconnected_at)| {
                let status = if disconnected_at.is_none() {
                    r##"<span class="badge ok">open</span>"##
                } else {
                    r##"<span class="badge off">closed</span>"##
                };
                format!(
                    r##"<tr><td class="mono nowrap" style="color:var(--text-dim)">#{id}</td><td><strong>{user}</strong></td><td class="mono nowrap">{ip}</td><td class="nowrap"><span class="badge violet">{tr}</span></td><td class="mono nowrap" style="font-size:12px;color:var(--text-muted)">{conn}</td><td class="nowrap">{status}</td></tr>"##,
                    id = id,
                    user = html_escape(&username),
                    ip = html_escape(&ip),
                    tr = html_escape(&transport),
                    conn = html_escape(&connected_at),
                    status = status
                )
            })
            .collect()
    };

    let online_rows: String = if online_list.is_empty() {
        r##"<tr><td colspan="3" class="empty">No clients connected</td></tr>"##.to_string()
    } else {
        online_list
            .into_iter()
            .map(|(uid, ip)| {
                let name = users
                    .iter()
                    .find(|u| u.0 == uid)
                    .map(|u| u.1.clone())
                    .unwrap_or_else(|| format!("user {}", uid));
                let ping_cell = match db
                    .list_metrics(Some(uid), 1)
                    .ok()
                    .and_then(|m| m.into_iter().next())
                {
                    Some((_, _, _, rtt, _, _)) => format!(
                        r##"<td class="mono nowrap {cls}">{rtt:.1} ms</td>"##,
                        cls = rtt_class(rtt),
                        rtt = rtt
                    ),
                    None => r##"<td class="mono nowrap" style="color:var(--text-dim)">—</td>"##
                        .to_string(),
                };
                format!(
                    r##"<tr><td><strong>{name}</strong></td><td class="mono nowrap" style="color:var(--ice)">{ip}</td>{ping_cell}</tr>"##,
                    name = html_escape(&name),
                    ip = html_escape(&ip),
                    ping_cell = ping_cell
                )
            })
            .collect()
    };

    let pill = if online_count > 0 {
        format!(
            r##"<div class="status-pill online"><span class="status-dot" style="margin:0"></span>{online_count} PEERS ONLINE</div>"##
        )
    } else {
        r##"<div class="status-pill">0 PEERS ONLINE</div>"##.to_string()
    };

    let body = format!(
        r##"
      <div class="topbar">
        <div><h1>Relay Overview</h1><p>Live virtual switch telemetry and active tunnel sessions</p></div>
        {pill}
      </div>
      <div class="stat-grid">
        <div class="crystal-stat"><div class="label">Total Users</div><div class="value">{total_users}</div><div class="hint">{allowed} allowed accounts</div></div>
        <div class="crystal-stat emerald"><div class="label">Online Clients</div><div class="value" style="color:var(--emerald)">{online_count}</div><div class="hint">active UDP tunnels</div></div>
        <div class="crystal-stat brass"><div class="label">Database</div><div class="value">SQLite</div><div class="hint mono">magic-lan.db</div></div>
        <div class="crystal-stat"><div class="label">Transport</div><div class="value">UDP</div><div class="hint">single-port relay</div></div>
      </div>
      <div class="two-col">
        <div class="tome-card">
          <div class="card-header"><h2 class="card-title">Online Peers</h2><span class="card-meta">Timeout 15s</span></div>
          <div class="table-wrap"><table><thead><tr><th>User</th><th>Virtual IP</th><th>Ping</th></tr></thead><tbody>{online_rows}</tbody></table></div>
        </div>
        <div class="tome-card">
          <div class="card-header"><h2 class="card-title">Recent Sessions</h2><span class="card-meta">Last 8 entries</span></div>
          <div class="table-wrap"><table><thead><tr><th>ID</th><th>User</th><th>IP</th><th>Transport</th><th>Connected</th><th>Status</th></tr></thead><tbody>{recent_rows}</tbody></table></div>
        </div>
      </div>
    "##,
        pill = pill,
        total_users = total_users,
        allowed = allowed,
        online_count = online_count,
        online_rows = online_rows,
        recent_rows = recent_rows
    );
    shell("dashboard", "Dashboard", &body)
}

fn users_html(db: &std::sync::Arc<crate::db::Database>, sessions: &Sessions) -> String {
    let users = db.list_users().unwrap_or_default();
    let total_users = users.len();

    let mut online: std::collections::HashSet<i64> = std::collections::HashSet::new();
    if let Ok(table) = sessions.lock() {
        for c in table.values() {
            if c.last_seen.elapsed() < CLIENT_TIMEOUT {
                online.insert(c.user_id);
            }
        }
    }

    let mut last_seen_map: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    for (_sid, uname, _ip, _transport, connected_at, disconnected_at) in
        db.list_sessions(200).unwrap_or_default()
    {
        let ts = disconnected_at.unwrap_or(connected_at);
        last_seen_map.entry(uname).or_insert(ts);
    }

    let rows: String = users
        .into_iter()
        .map(|(id, username, ip, allowed)| {
            let badge = if allowed {
                r##"<span class="badge ok">allowed</span>"##
            } else {
                r##"<span class="badge off">blocked</span>"##
            };
            let online_badge = if online.contains(&id) {
                r##"<span class="badge ok">online</span>"##
            } else {
                r##"<span class="badge muted">offline</span>"##
            };
            let last = last_seen_map
                .get(&username)
                .cloned()
                .unwrap_or_else(|| "—".into());
            let ipval = ip.clone().unwrap_or_default();
            let ip_display = ip.unwrap_or_else(|| "—".into());
            let chk = if allowed { "checked" } else { "" };
            format!(
                r##"<tr>
          <td class="mono nowrap" style="color:var(--text-dim)">{id}</td>
          <td><strong>{username}</strong></td>
          <td class="mono nowrap" style="color:var(--ice)">{ip_display}</td>
          <td class="nowrap">{badge} {online_badge}</td>
          <td class="mono nowrap" style="font-size:12px;color:var(--text-muted)">{last}</td>
          <td>
            <div class="user-actions">
              <form method="POST" action="/users/update" class="inline-form">
                <input type="hidden" name="id" value="{id}">
                <input name="assigned_ip" class="mono w-ip" value="{ipval}" placeholder="192.168.77.x">
                <label class="chk-wrap"><input type="checkbox" name="allowed" {chk}> allowed</label>
                <input name="password" class="w-pw" type="password" placeholder="new password">
                <button type="submit" class="ghost">Save</button>
              </form>
              <form method="POST" action="/users/delete" class="inline-form" onsubmit="return confirm('Delete user?')">
                <input type="hidden" name="id" value="{id}">
                <button type="submit" class="danger">Delete</button>
              </form>
            </div>
          </td>
        </tr>"##,
                id = id,
                username = html_escape(&username),
                ip_display = html_escape(&ip_display),
                badge = badge,
                online_badge = online_badge,
                last = html_escape(&last),
                ipval = html_escape(&ipval),
                chk = chk
            )
        })
        .collect();

    let empty = if rows.is_empty() {
        r##"<p class="empty">No users yet</p>"##
    } else {
        ""
    };

    let body = format!(
        r##"
      <div class="topbar"><div><h1>Users &amp; Access</h1><p>Manage player accounts, static virtual IPs and relay permissions</p></div></div>
      <div class="tome-card">
        <div class="card-header"><h2 class="card-title">Add User</h2><span class="card-meta">Argon2id hashed</span></div>
        <form method="POST" action="/users">
          <div class="form-grid">
            <div><label class="field-label">Username</label><input name="username" placeholder="player_one" required></div>
            <div><label class="field-label">Password</label><input name="password" type="password" placeholder="••••••••" required></div>
            <div><label class="field-label">Assigned IP (optional)</label><input name="assigned_ip" class="mono" placeholder="192.168.77.10"></div>
            <div><button type="submit" style="width:100%">Create User</button></div>
          </div>
        </form>
      </div>
      <div class="tome-card">
        <div class="card-header"><h2 class="card-title">All Users</h2><span class="card-meta">{total_users} registered</span></div>
        <div class="table-wrap">
          <table><thead><tr><th>ID</th><th>Username</th><th>Assigned IP</th><th>Status</th><th>Last Seen</th><th>Actions</th></tr></thead><tbody>
          {rows}
          </tbody></table>
        </div>
        {empty}
      </div>
    "##,
        total_users = total_users,
        rows = rows,
        empty = empty
    );
    shell("users", "Users", &body)
}

fn build_sparkline_svg(samples: &[f64]) -> String {
    if samples.len() < 2 {
        return r##"<div style="height:72px;display:flex;align-items:center;justify-content:center;color:var(--text-dim);font-size:12px">Waiting for more RTT heartbeat samples…</div>"##.to_string();
    }

    let w = 600.0_f64;
    let h = 72.0_f64;
    let pad_y = 8.0_f64;
    let min_v = samples
        .iter()
        .copied()
        .fold(f64::INFINITY, f64::min)
        .min(0.0);
    let max_v = samples
        .iter()
        .copied()
        .fold(0.0_f64, f64::max)
        .max(min_v + 10.0);
    let span = (max_v - min_v).max(1.0);
    let count = samples.len();

    let mut pts = Vec::with_capacity(count);
    for (idx, val) in samples.iter().enumerate() {
        let x = if count == 1 {
            w / 2.0
        } else {
            (idx as f64 / (count - 1) as f64) * w
        };
        let norm = ((*val - min_v) / span).clamp(0.0, 1.0);
        let y = (h - pad_y) - norm * (h - pad_y * 2.0);
        pts.push(format!("{:.1},{:.1}", x, y));
    }
    let line_pts = pts.join(" ");
    let area_path = format!("M0,{:.1} L{} L{:.1},{:.1} Z", h, line_pts.replace(' ', " L"), w, h);

    format!(
        r##"<svg viewBox="0 0 600 72" width="100%" height="72" preserveAspectRatio="none" aria-hidden="true">
          <defs>
            <linearGradient id="pulseFill" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stop-color="#9b7bff" stop-opacity="0.32"/>
              <stop offset="100%" stop-color="#9b7bff" stop-opacity="0.0"/>
            </linearGradient>
          </defs>
          <line x1="0" y1="24" x2="600" y2="24" stroke="#2c2840" stroke-dasharray="4 4" stroke-width="1"/>
          <line x1="0" y1="48" x2="600" y2="48" stroke="#2c2840" stroke-dasharray="4 4" stroke-width="1"/>
          <path d="{area}" fill="url(#pulseFill)"/>
          <polyline points="{pts}" fill="none" stroke="#9b7bff" stroke-width="4" stroke-opacity="0.22" stroke-linecap="round" stroke-linejoin="round"/>
          <polyline points="{pts}" fill="none" stroke="#7cd4fd" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
        </svg>"##,
        area = area_path,
        pts = line_pts
    )
}

fn metrics_html(db: &std::sync::Arc<crate::db::Database>, user_id: Option<i64>) -> String {
    let users = db.list_users().unwrap_or_default();
    let metrics = db.list_metrics(user_id, 1000).unwrap_or_default();

    let options: String = users
        .iter()
        .map(|(id, username, _, _)| {
            let sel = if Some(*id) == user_id { "selected" } else { "" };
            format!(
                r##"<option value="{}" {}>{}</option>"##,
                id,
                sel,
                html_escape(username)
            )
        })
        .collect();

    let mut recent_samples: Vec<f64> = metrics
        .iter()
        .take(48)
        .map(|(_, _, _, rtt, _, _)| *rtt)
        .collect();
    recent_samples.reverse();

    let overall_avg = if recent_samples.is_empty() {
        0.0
    } else {
        recent_samples.iter().sum::<f64>() / recent_samples.len() as f64
    };
    let sparkline = build_sparkline_svg(&recent_samples);
    let avg_label = if recent_samples.is_empty() {
        r##"<span class="mono" style="color:var(--text-dim)">—</span>"##.to_string()
    } else {
        format!(
            r##"<span class="mono {cls}">avg {avg:.1} ms</span>"##,
            cls = rtt_class(overall_avg),
            avg = overall_avg
        )
    };

    use std::collections::BTreeMap;
    // (count, latest_rtt, rtt_sum, loss_sum, last_recorded)
    let mut agg: BTreeMap<String, (usize, f64, f64, f64, String)> = BTreeMap::new();
    for (_id, _uid, username, rtt, loss, recorded_at) in metrics.into_iter() {
        let e = agg
            .entry(username)
            .or_insert((0, rtt, 0.0, 0.0, String::new()));
        e.0 += 1;
        e.2 += rtt;
        e.3 += loss;
        if e.4.is_empty() {
            e.4 = recorded_at;
        }
    }

    let rows: String = agg
        .into_iter()
        .map(|(username, (count, latest, sum, loss_sum, last))| {
            let avg = if count > 0 { sum / count as f64 } else { 0.0 };
            let avg_loss = if count > 0 {
                (loss_sum / count as f64) * 100.0
            } else {
                0.0
            };
            format!(
                r##"<tr><td><strong>{user}</strong></td><td class="mono nowrap">{count}</td><td class="mono nowrap {c1}">{latest:.1}</td><td class="mono nowrap {c2}">{avg:.1}</td><td class="mono nowrap" style="color:var(--text-muted)">{loss:.1}%</td><td class="mono nowrap" style="font-size:12px;color:var(--text-muted)">{last}</td></tr>"##,
                user = html_escape(&username),
                count = count,
                c1 = rtt_class(latest),
                latest = latest,
                c2 = rtt_class(avg),
                avg = avg,
                loss = avg_loss,
                last = html_escape(&last)
            )
        })
        .collect();

    let empty = if rows.is_empty() {
        r##"<p class="empty">No metrics recorded yet</p>"##
    } else {
        ""
    };

    let body = format!(
        r##"
      <div class="topbar"><div><h1>Network Telemetry</h1><p>Round-trip latency and packet loss sampled from client heartbeats</p></div></div>
      <div class="tome-card">
        <div class="card-header"><h2 class="card-title">Filter Telemetry</h2></div>
        <form method="GET" action="/metrics" style="display:flex;gap:12px;align-items:end;flex-wrap:wrap">
          <div style="flex:1;min-width:220px"><label class="field-label">Filter by User</label><select name="user_id"><option value="">All users</option>{options}</select></div>
          <button type="submit">Apply Filter</button>
        </form>
      </div>
      <div class="tome-card">
        <div class="card-header"><h2 class="card-title">Recent Measurements</h2><span class="card-meta">Thresholds: &lt;60ms optimal · &lt;130ms moderate</span></div>
        <div class="pulse-box">
          <div class="pulse-head"><span>Latency Pulse (Recent RTT)</span>{avg_label}</div>
          {sparkline}
        </div>
        <div class="table-wrap">
          <table><thead><tr><th>User</th><th>Samples</th><th>Latest RTT (ms)</th><th>Avg RTT (ms)</th><th>Loss</th><th>Last Recorded</th></tr></thead><tbody>{rows}</tbody></table>
        </div>
        {empty}
      </div>
      <div class="tome-card">
        <div class="card-header"><h2 class="card-title">Telemetry Notes</h2></div>
        <p style="color:var(--text-muted);font-size:13px;margin:0">Metrics are recorded automatically from relay heartbeat packets. Latency indicators reflect live UDP round-trip time across active client tunnels.</p>
      </div>
    "##,
        options = options,
        avg_label = avg_label,
        sparkline = sparkline,
        rows = rows,
        empty = empty
    );
    shell("metrics", "Metrics", &body)
}

fn ok() -> String {
    "200 OK".into()
}
fn bad() -> String {
    "400 Bad Request".into()
}
fn redirect_status() -> String {
    "303 See Other".into()
}
fn not_found_status() -> String {
    "404 Not Found".into()
}
fn redirect(loc: &str) -> (String, &'static str, String, Option<String>) {
    (
        redirect_status(),
        "text/html; charset=utf-8",
        redirect_body(loc),
        None,
    )
}
fn redirect_body(loc: &str) -> String {
    format!(r#"<meta http-equiv="refresh" content="0; url={}">"#, loc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use magic_lan_common::{HandshakeRequest, HandshakeResponse, MessageType, Packet};
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use tokio::net::UdpSocket;

    fn hash(pw: &str) -> String {
        use argon2::{Argon2, PasswordHasher};
        use argon2::password_hash::SaltString;
        let salt = SaltString::generate(&mut argon2::password_hash::rand_core::OsRng);
        Argon2::new(
            argon2::Algorithm::Argon2id,
            argon2::Version::V0x13,
            argon2::Params::new(256, 1, 1, None).unwrap(),
        )
        .hash_password(pw.as_bytes(), &salt)
        .unwrap()
        .to_string()
    }

    #[test]
    fn is_broadcast_detects_subnet_broadcast() {
        let subnet: Ipv4Addr = "192.168.77.0".parse().unwrap();
        assert!(is_broadcast(Ipv4Addr::new(192, 168, 77, 255), subnet, 24));
        assert!(is_broadcast(Ipv4Addr::BROADCAST, subnet, 24));
        assert!(!is_broadcast(Ipv4Addr::new(192, 168, 77, 5), subnet, 24));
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
            let _ = run_udp(
                "127.0.0.1:19191".into(),
                db_clone,
                subnet,
                prefix,
                1400,
                128,
                sessions_clone,
            )
            .await;
        });
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let sock1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let req1 = HandshakeRequest {
            username: "u1".into(),
            password: "p".into(),
            requested_ip: None,
            client_name: "c1".into(),
            transports: vec![TransportKind::Udp],
        };
        let body = serde_json::to_vec(&req1).unwrap();
        let pkt = Packet::new(MessageType::HandshakeRequest, body)
            .encode()
            .unwrap();
        sock1.send_to(&pkt, "127.0.0.1:19191").await.unwrap();
        let mut buf = [0u8; 2048];
        let (n, _) = tokio::time::timeout(std::time::Duration::from_secs(3), sock1.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let resp_pkt = Packet::decode(bytes::Bytes::copy_from_slice(&buf[..n])).unwrap();
        let hr1: HandshakeResponse = serde_json::from_slice(&resp_pkt.body).unwrap();
        let ip1 = hr1.assigned_ip;

        let sock2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let req2 = HandshakeRequest {
            username: "u2".into(),
            password: "p".into(),
            requested_ip: None,
            client_name: "c2".into(),
            transports: vec![TransportKind::Udp],
        };
        let body = serde_json::to_vec(&req2).unwrap();
        let pkt = Packet::new(MessageType::HandshakeRequest, body)
            .encode()
            .unwrap();
        sock2.send_to(&pkt, "127.0.0.1:19191").await.unwrap();
        let mut buf = [0u8; 2048];
        let (n, _) = tokio::time::timeout(std::time::Duration::from_secs(3), sock2.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let resp_pkt = Packet::decode(bytes::Bytes::copy_from_slice(&buf[..n])).unwrap();
        let hr2: HandshakeResponse = serde_json::from_slice(&resp_pkt.body).unwrap();
        let ip2 = hr2.assigned_ip;
        assert_ne!(ip1, ip2);

        let mut ip_packet = vec![0u8; 20];
        ip_packet[12..16].copy_from_slice(&ip1.octets());
        ip_packet[16..20].copy_from_slice(&ip2.octets());
        let data_pkt = Packet::new(MessageType::Data, bytes::Bytes::from(ip_packet))
            .encode()
            .unwrap();
        sock1.send_to(&data_pkt, "127.0.0.1:19191").await.unwrap();
        let mut buf = [0u8; 2048];
        let (n, _) = tokio::time::timeout(std::time::Duration::from_secs(3), sock2.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let got = Packet::decode(bytes::Bytes::copy_from_slice(&buf[..n])).unwrap();
        assert_eq!(got.message_type, MessageType::Data);
        assert_eq!(&got.body[16..20], &ip2.octets());
        let _ = std::fs::remove_file(&db_path);
    }
}