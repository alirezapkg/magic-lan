#[cfg(target_os = "linux")]
mod tun;
#[cfg(target_os = "linux")]
mod routes;
use bytes::Bytes;
use magic_lan_common::{
    choose_transport, AppConfig, HandshakeRequest, MessageType, Packet, PathQuality,
    TransportCandidate, TransportKind, TransportMode,
};
use std::{
    net::{Ipv4Addr, SocketAddr, ToSocketAddrs},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::mpsc,
    task::JoinSet,
    time::timeout,
};

static NONCE: AtomicU64 = AtomicU64::new(1);
const MAX_FRAME: usize = u16::MAX as usize;

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct ClientStatus {
    pub connected: bool,
    pub assigned_ip: Option<Ipv4Addr>,
    pub transport: Option<TransportKind>,
    pub candidate_id: Option<String>,
    pub rtt_ms: Option<f64>,
    pub message: String,
}

impl Default for ClientStatus {
    fn default() -> Self {
        Self { connected: false, assigned_ip: None, transport: None, candidate_id: None, rtt_ms: None, message: "Ready".into() }
    }
}

#[derive(Debug)]
#[allow(dead_code)]
pub enum EngineCommand {
    Connect { username: String, password: String, mode: TransportMode },
    Disconnect,
}

#[derive(Debug)]
pub enum EngineEvent {
    Status(ClientStatus),
    Log(String),
}

#[derive(Debug, serde::Deserialize)]
#[allow(dead_code)]
struct HandshakeResponse {
    assigned_ip: Ipv4Addr,
    subnet_prefix: u8,
    mtu: u16,
    heartbeat_interval_ms: u32,
    selected_transport: TransportKind,
}

struct ProbeResult {
    candidate_id: String,
    kind: TransportKind,
    quality: PathQuality,
    response: HandshakeResponse,
}

pub fn start_engine(config: AppConfig) -> (mpsc::Sender<EngineCommand>, mpsc::Receiver<EngineEvent>) {
    let (cmd_tx, cmd_rx) = mpsc::channel(8);
    let (event_tx, event_rx) = mpsc::channel(64);
    tokio::spawn(run_engine(config, cmd_rx, event_tx));
    (cmd_tx, event_rx)
}

async fn run_engine(config: AppConfig, mut commands: mpsc::Receiver<EngineCommand>, events: mpsc::Sender<EngineEvent>) {
    while let Some(command) = commands.recv().await {
        match command {
            EngineCommand::Connect { username, password, mode } => {
                send_status(&events, ClientStatus { message: "Testing relay paths…".into(), ..Default::default() }).await;
                match probe_all(&config, &username, &password, mode, &events).await {
                    Ok(result) => {
                        let status = ClientStatus {
                            connected: true,
                            assigned_ip: Some(result.response.assigned_ip),
                            transport: Some(result.kind),
                            candidate_id: Some(result.candidate_id.clone()),
                            rtt_ms: Some(result.quality.rtt_ms),
                            message: format!("Selected {} ({:.1} ms); starting tunnel", result.candidate_id, result.quality.rtt_ms),
                        };
                        send_status(&events, status).await;
                        #[cfg(target_os = "linux")]
                        {
                            let cfg = config.clone();
                            let ev = events.clone();
                            let tk = password.clone();
                            let un = username.clone();
                            let res = result;
                            tokio::spawn(async move { run_tunnel(cfg, un, tk, res, ev).await });
                        }
                        #[cfg(not(target_os = "linux"))]
                        {
                            let cid = result.candidate_id.clone();
                            let cfg = config.clone();
                            let ev = events.clone();
                            let tk = password.clone();
                            let un = username.clone();
                            let res = result;
                            tokio::spawn(async move { keepalive_main(cfg, un, tk, res, ev).await });
                            let _ = events.send(EngineEvent::Log(format!("Selected path {}, but TUN/data forwarding is not yet implemented on this platform; running keepalive", cid))).await;
                        }
                    }
                    Err(error) => send_status(&events, ClientStatus { message: error, ..Default::default() }).await,
                }
            }
            EngineCommand::Disconnect => send_status(&events, ClientStatus { message: "Disconnected".into(), ..Default::default() }).await,
        }
    }
}

async fn send_status(events: &mpsc::Sender<EngineEvent>, status: ClientStatus) {
    let _ = events.send(EngineEvent::Status(status)).await;
}

async fn probe_all(config: &AppConfig, username: &str, password: &str, mode: TransportMode, events: &mpsc::Sender<EngineEvent>) -> Result<ProbeResult, String> {
    let mut tasks = JoinSet::new();
    for candidate in config.transport.candidates.clone() {
        let username = username.to_owned();
        let password = password.to_owned();
        tasks.spawn(async move { probe_candidate(candidate, username, password).await });
    }
    let mut qualities = Vec::new();
    let mut responses = Vec::new();
    while let Some(result) = tasks.join_next().await {
        match result {
            Ok(Ok(probe)) => {
                let _ = events.send(EngineEvent::Log(format!("{} reachable in {:.1} ms", probe.candidate_id, probe.quality.rtt_ms))).await;
                qualities.push((probe.candidate_id.clone(), probe.kind, probe.quality));
                responses.push(probe);
            }
            Ok(Err(message)) => { let _ = events.send(EngineEvent::Log(message)).await; }
            Err(error) => { let _ = events.send(EngineEvent::Log(format!("probe task failed: {error}"))).await; }
        }
    }
    let (candidate, quality) = choose_transport(mode, &config.transport.candidates, &qualities).ok_or_else(|| "No configured transport responded to authenticated probe".to_string())?;
    responses.into_iter().find(|result| result.candidate_id == candidate.id() && result.quality == quality).ok_or_else(|| "Selected relay path disappeared".into())
}

async fn probe_candidate(candidate: TransportCandidate, username: String, password: String) -> Result<ProbeResult, String> {
    let id = candidate.id().to_owned();
    let kind = match &candidate {
        TransportCandidate::Udp { .. } => TransportKind::Udp,
        TransportCandidate::Tcp { .. } => TransportKind::Tcp,
        TransportCandidate::Tls { .. } => TransportKind::Tls,
    };
    let address = candidate_address(&candidate);
    let socket_addr = resolve(&address).map_err(|e| format!("{id}: {e}"))?;
    let nonce = NONCE.fetch_add(1, Ordering::Relaxed);
    let started = Instant::now();
    let response = match kind {
        TransportKind::Udp => probe_udp(socket_addr, &username, &password, nonce).await,
        TransportKind::Tcp => probe_tcp(socket_addr, &username, &password, nonce).await,
        TransportKind::Tls => probe_tls(socket_addr, candidate_server_name(&candidate), &username, &password, nonce).await,
    }.map_err(|e| format!("{id}: {e}"))?;
    let elapsed = started.elapsed().as_secs_f64() * 1000.0;
    Ok(ProbeResult { candidate_id: id, kind, quality: PathQuality { rtt_ms: elapsed, loss_ratio: 0.0, reachable: true }, response })
}

async fn probe_udp(address: SocketAddr, username: &str, password: &str, _nonce: u64) -> Result<HandshakeResponse, String> {
    let bind = if address.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let socket = UdpSocket::bind(bind).await.map_err(|e| e.to_string())?;
    let request = HandshakeRequest { username: username.into(), password: password.into(), requested_ip: None, client_name: "magic-lan-desktop".into(), transports: vec![TransportKind::Udp] };
    let body = serde_json::to_vec(&request).map_err(|e| e.to_string())?;
    let packet = Packet::new(MessageType::HandshakeRequest, body).encode().map_err(|e| e.to_string())?;
    socket.send_to(&packet, address).await.map_err(|e| e.to_string())?;
    let mut buf = [0u8; 2048];
    let (n, _) = timeout(Duration::from_secs(2), socket.recv_from(&mut buf)).await.map_err(|_| "probe timeout".to_string())?.map_err(|e| e.to_string())?;
    let packet = Packet::decode(Bytes::copy_from_slice(&buf[..n])).map_err(|e| e.to_string())?;
    if packet.message_type != MessageType::HandshakeResponse { return Err("unexpected UDP response".into()); }
    serde_json::from_slice(&packet.body).map_err(|e| e.to_string())
}

async fn probe_tcp(address: SocketAddr, username: &str, password: &str, _nonce: u64) -> Result<HandshakeResponse, String> {
    let mut stream = timeout(Duration::from_secs(2), TcpStream::connect(address)).await.map_err(|_| "connect timeout".to_string())?.map_err(|e| e.to_string())?;
    stream.set_nodelay(true).map_err(|e| e.to_string())?;
    let request = HandshakeRequest { username: username.into(), password: password.into(), requested_ip: None, client_name: "magic-lan-desktop".into(), transports: vec![TransportKind::Tcp] };
    let body = serde_json::to_vec(&request).map_err(|e| e.to_string())?;
    let frame = Packet::new(MessageType::HandshakeRequest, body).encode_stream_frame().map_err(|e| e.to_string())?;
    stream.write_all(&frame).await.map_err(|e| e.to_string())?;
    let packet = read_packet(&mut stream).await?;
    if packet.message_type != MessageType::HandshakeResponse { return Err("unexpected TCP response".into()); }
    serde_json::from_slice(&packet.body).map_err(|e| e.to_string())
}

async fn read_packet(stream: &mut TcpStream) -> Result<Packet, String> {
    let mut size = [0u8; 2];
    timeout(Duration::from_secs(3), stream.read_exact(&mut size)).await.map_err(|_| "read length timeout".to_string())?.map_err(|e| e.to_string())?;
    let len = usize::from(u16::from_be_bytes(size));
    if !(4..=MAX_FRAME).contains(&len) { return Err("invalid frame length".into()); }
    let mut buffer = vec![0u8; len];
    timeout(Duration::from_secs(3), stream.read_exact(&mut buffer)).await.map_err(|_| "read packet timeout".to_string())?.map_err(|e| e.to_string())?;
    Packet::decode(Bytes::from(buffer)).map_err(|e| e.to_string())
}


async fn probe_tls(address: SocketAddr, server_name: Option<&str>, username: &str, password: &str, _nonce: u64) -> Result<HandshakeResponse, String> {
    use rustls::pki_types::ServerName;
    use tokio_rustls::TlsConnector;
    let name = server_name.unwrap_or("localhost");
    let sni = ServerName::try_from(name.to_owned()).map_err(|e| e.to_string())?;
    let config = rustls::ClientConfig::builder().dangerous().with_custom_certificate_verifier(std::sync::Arc::new(NoVerifier)).with_no_client_auth();
    let connector = TlsConnector::from(std::sync::Arc::new(config));
    let mut stream = timeout(Duration::from_secs(3), connector.connect(sni, tokio::net::TcpStream::connect(address).await.map_err(|e| e.to_string())?)).await.map_err(|_| "tls connect timeout".to_string())?.map_err(|e| e.to_string())?;
    let request = HandshakeRequest { username: username.into(), password: password.into(), requested_ip: None, client_name: "magic-lan-desktop".into(), transports: vec![TransportKind::Tls] };
    let body = serde_json::to_vec(&request).map_err(|e| e.to_string())?;
    let frame = Packet::new(MessageType::HandshakeRequest, body).encode_stream_frame().map_err(|e| e.to_string())?;
    stream.write_all(&frame).await.map_err(|e| e.to_string())?;
    let packet = read_packet_tls(&mut stream).await?;
    if packet.message_type != MessageType::HandshakeResponse { return Err("unexpected TLS response".into()); }
    serde_json::from_slice(&packet.body).map_err(|e| e.to_string())
}

async fn read_packet_tls(stream: &mut tokio_rustls::client::TlsStream<tokio::net::TcpStream>) -> Result<Packet, String> {
    let mut size = [0u8; 2];
    timeout(Duration::from_secs(3), stream.read_exact(&mut size)).await.map_err(|_| "read length timeout".to_string())?.map_err(|e| e.to_string())?;
    let len = usize::from(u16::from_be_bytes(size));
    if !(4..=MAX_FRAME).contains(&len) { return Err("invalid frame length".into()); }
    let mut buffer = vec![0u8; len];
    timeout(Duration::from_secs(3), stream.read_exact(&mut buffer)).await.map_err(|_| "read packet timeout".to_string())?.map_err(|e| e.to_string())?;
    Packet::decode(Bytes::from(buffer)).map_err(|e| e.to_string())
}

#[derive(Debug)]
struct NoVerifier;
impl rustls::client::danger::ServerCertVerifier for NoVerifier {
    fn verify_server_cert(&self, _end_entity: &rustls::pki_types::CertificateDer<'_>, _intermediates: &[rustls::pki_types::CertificateDer<'_>], _server_name: &rustls::pki_types::ServerName<'_>, _ocsp_response: &[u8], _now: rustls::pki_types::UnixTime) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, _message: &[u8], _cert: &rustls::pki_types::CertificateDer<'_>, _dss: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(&self, _message: &[u8], _cert: &rustls::pki_types::CertificateDer<'_>, _dss: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    #[allow(deprecated)]
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider().signature_verification_algorithms.supported_schemes()
    }
}

fn candidate_server_name(candidate: &TransportCandidate) -> Option<&str> {
    match candidate { TransportCandidate::Tls { server_name, .. } => server_name.as_deref(), _ => None }
}

fn candidate_address(candidate: &TransportCandidate) -> &str {
    match candidate {
        TransportCandidate::Udp { address, .. } | TransportCandidate::Tcp { address, .. } | TransportCandidate::Tls { address, .. } => address,
    }
}

fn resolve(address: &str) -> Result<SocketAddr, String> {
    address.to_socket_addrs().map_err(|e| e.to_string())?.next().ok_or_else(|| format!("could not resolve {address}"))
}

#[cfg(target_os = "linux")]
async fn run_tunnel(config: AppConfig, username: String, token: String, result: ProbeResult, events: mpsc::Sender<EngineEvent>) {
    use tun::Tun;
    use routes::RouteGuard;
    use bytes::Bytes;
    use std::net::ToSocketAddrs;

    let candidate = config.transport.candidates.iter().find(|c| c.id() == result.candidate_id).cloned();
    let Some(candidate) = candidate else {
        let _ = events.send(EngineEvent::Log("selected candidate disappeared".into())).await;
        return;
    };
    let addr_str = candidate_address(&candidate);
    let Some(relay_addr) = addr_str.to_socket_addrs().ok().and_then(|mut i| i.next()) else {
        let _ = events.send(EngineEvent::Log(format!("cannot resolve {addr_str}"))).await;
        return;
    };

    let assigned = result.response.assigned_ip;
    let prefix = result.response.subnet_prefix;
    let mtu = result.response.mtu as u16;
    let subnet = config.network.subnet.clone();

    let tun = match Tun::open(mtu) {
        Ok(t) => t,
        Err(e) => {
            let _ = events.send(EngineEvent::Log(format!("TUN open failed: {e}; running keepalive only"))).await;
            keepalive_main(config.clone(), username.clone(), token.clone(), result, events.clone()).await;
            return;
        }
    };
    let mut routes = RouteGuard::new();
    if let Err(e) = routes.configure(tun.name(), &assigned.to_string(), prefix, mtu, &subnet) {
        let _ = events.send(EngineEvent::Log(format!("route config failed: {e}"))).await;
    } else {
        let _ = events.send(EngineEvent::Log(format!("TUN {} configured with {}", tun.name(), assigned))).await;
    }

    match result.kind {
        TransportKind::Udp => {
            let socket = match UdpSocket::bind("0.0.0.0:0").await {
                Ok(s) => s,
                Err(e) => { let _ = events.send(EngineEvent::Log(e.to_string())).await; return; }
            };
            if let Err(e) = socket.connect(relay_addr).await {
                let _ = events.send(EngineEvent::Log(e.to_string())).await; return;
            }
            let socket = std::sync::Arc::new(socket);
            let req = HandshakeRequest { username: username.clone(), password: token.clone(), requested_ip: Some(assigned), client_name: "magic-lan-desktop".into(), transports: vec![TransportKind::Udp] };
            let body = serde_json::to_vec(&req).unwrap();
            let pkt = Packet::new(MessageType::HandshakeRequest, body).encode().unwrap();
            if socket.send(&pkt).await.is_err() { return; }
            let mut buf = [0u8; 2048];
            let n = match timeout(Duration::from_secs(3), socket.recv(&mut buf)).await {
                Ok(Ok(n)) => n, _ => { let _ = events.send(EngineEvent::Log("UDP handshake timeout".into())).await; return; }
            };
            let _ = events.send(EngineEvent::Log(format!("UDP handshake response {} bytes", n))).await;
            let _ = Packet::decode(Bytes::copy_from_slice(&buf[..n]));

            let tun = std::sync::Arc::new(tun);

            // Keepalive task (sends directly)
            let last_rtt = std::sync::Arc::new(AtomicU64::new(0.0f64.to_bits()));
            let ping_send_time = std::sync::Arc::new(std::sync::Mutex::new(None::<Instant>));
            let ks = socket.clone();
            let last_rtt_ka = last_rtt.clone();
            let ping_send_time_ka = ping_send_time.clone();
            tokio::spawn(async move {
                let mut ka = tokio::time::interval(Duration::from_secs(5));
                loop {
                    ka.tick().await;
                    let rtt = f64::from_bits(last_rtt_ka.load(Ordering::Relaxed));
                    let mut body = Vec::with_capacity(16);
                    body.extend_from_slice(&rtt.to_le_bytes());
                    body.extend_from_slice(&0.0f64.to_le_bytes());
                    if let Ok(p) = Packet::new(MessageType::Ping, Bytes::from(body)).encode() {
                        *ping_send_time_ka.lock().unwrap() = Some(Instant::now());
                        let _ = ks.send(&p).await;
                    }
                }
            });

            // TUN reader task (sends directly)
            let socket_tun = socket.clone();
            let events_tun = events.clone();
            let tun_tun = tun.clone();
            tokio::spawn(async move {
                let mut tbuf = vec![0u8; 4096];
                loop {
                    match tun_tun.read(&mut tbuf).await {
                        Ok(n) if n > 0 => {
                            if let Ok(p) = Packet::new(MessageType::Data, Bytes::copy_from_slice(&tbuf[..n])).encode() {
                                let _ = socket_tun.send(&p).await;
                            }
                        }
                        _ => { let _ = events_tun.send(EngineEvent::Log("UDP tun read ended".into())).await; break; }
                    }
                }
            });

            // Receiver task
            let socket_recv = socket.clone();
            let tun_recv = tun.clone();
            let events_recv = events.clone();
            let ping_send_time_recv = ping_send_time.clone();
            let last_rtt_recv = last_rtt.clone();
            tokio::spawn(async move {
                let mut ubuf = vec![0u8; 4096];
                loop {
                    match socket_recv.recv(&mut ubuf).await {
                        Ok(n) if n > 0 => {
                            if let Ok(pkt) = Packet::decode(Bytes::copy_from_slice(&ubuf[..n])) {
                                match pkt.message_type {
                                    MessageType::Data => { let _ = tun_recv.write(&pkt.body).await; }
                                    MessageType::Pong => {
                                        if let Some(st) = ping_send_time_recv.lock().unwrap().take() {
                                            let rtt = st.elapsed().as_secs_f64() * 1000.0;
                                            last_rtt_recv.store(rtt.to_bits(), Ordering::Relaxed);
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                        _ => { let _ = events_recv.send(EngineEvent::Log("UDP socket recv ended".into())).await; break; }
                    }
                }
            });

            loop { tokio::time::sleep(Duration::from_secs(3600)).await; }
        }
        TransportKind::Tcp => {
            let mut stream = match timeout(Duration::from_secs(3), TcpStream::connect(relay_addr)).await {
                Ok(Ok(s)) => s, _ => { let _ = events.send(EngineEvent::Log("tcp connect failed".into())).await; return; }
            };
            stream.set_nodelay(true).ok();
            let req = HandshakeRequest { username: username.clone(), password: token.clone(), requested_ip: Some(assigned), client_name: "magic-lan-desktop".into(), transports: vec![TransportKind::Tcp] };
            let body = serde_json::to_vec(&req).unwrap();
            let frame = Packet::new(MessageType::HandshakeRequest, body).encode_stream_frame().unwrap();
            if stream.write_all(&frame).await.is_err() { return; }
            let mut size = [0u8;2];
            if stream.read_exact(&mut size).await.is_err() { return; }
            let len = usize::from(u16::from_be_bytes(size));
            let mut buf = vec![0u8; len];
            if stream.read_exact(&mut buf).await.is_err() { return; }
            let _ = Packet::decode(Bytes::from(buf));

            let (mut reader, mut writer) = stream.into_split();

            let last_rtt = std::sync::Arc::new(AtomicU64::new(0.0f64.to_bits()));
            let ping_send_time = std::sync::Arc::new(std::sync::Mutex::new(None::<Instant>));

            let mut tbuf = vec![0u8; 4096];
            let mut rbuf = vec![0u8; 4096];
            let mut ka = tokio::time::interval(Duration::from_secs(5));
            loop {
                tokio::select! {
                    _ = ka.tick() => {
                        let rtt = f64::from_bits(last_rtt.load(Ordering::Relaxed));
                        let mut body = Vec::with_capacity(16);
                        body.extend_from_slice(&rtt.to_le_bytes());
                        body.extend_from_slice(&0.0f64.to_le_bytes());
                        if let Ok(frame) = Packet::new(MessageType::Ping, Bytes::from(body)).encode_stream_frame() {
                            *ping_send_time.lock().unwrap() = Some(Instant::now());
                            let _ = writer.write_all(&frame).await;
                        }
                    }
                    r = tun.read(&mut tbuf) => {
                        match r {
                            Ok(n) if n > 0 => {
                                if let Ok(frame) = Packet::new(MessageType::Data, Bytes::copy_from_slice(&tbuf[..n])).encode_stream_frame() {
                                    let _ = writer.write_all(&frame).await;
                                }
                            }
                            _ => break,
                        }
                    }
                    r = read_one_frame(&mut reader, &mut rbuf) => {
                        match r {
                            Ok(Some(pkt)) if pkt.message_type == MessageType::Data => {
                                let _ = tun.write(&pkt.body).await;
                            }
                            Ok(Some(pkt)) if pkt.message_type == MessageType::Pong => {
                                if let Some(st) = ping_send_time.lock().unwrap().take() {
                                    let rtt = st.elapsed().as_secs_f64() * 1000.0;
                                    last_rtt.store(rtt.to_bits(), Ordering::Relaxed);
                                }
                            }
                            Ok(None) => break,
                            Ok(_) => {}
                            Err(_) => break,
                        }
                    }
                }
            }
        }
        TransportKind::Tls => {
            use rustls::pki_types::ServerName;
            use tokio_rustls::TlsConnector;
            let name = candidate_server_name(&candidate).unwrap_or("localhost");
            let sni = match ServerName::try_from(name.to_owned()) { Ok(n) => n, Err(_) => { let _ = events.send(EngineEvent::Log("bad server name".into())).await; return; } };
            let config = rustls::ClientConfig::builder().dangerous().with_custom_certificate_verifier(std::sync::Arc::new(NoVerifier)).with_no_client_auth();
            let connector = TlsConnector::from(std::sync::Arc::new(config));
            let tcp = match timeout(Duration::from_secs(3), TcpStream::connect(relay_addr)).await { Ok(Ok(s)) => s, _ => { let _ = events.send(EngineEvent::Log("tls connect failed".into())).await; return; } };
            let mut stream = match timeout(Duration::from_secs(3), connector.connect(sni, tcp)).await { Ok(Ok(s)) => s, _ => { let _ = events.send(EngineEvent::Log("tls handshake failed".into())).await; return; } };
            let req = HandshakeRequest { username: username.clone(), password: token.clone(), requested_ip: Some(assigned), client_name: "magic-lan-desktop".into(), transports: vec![TransportKind::Tls] };
            let body = serde_json::to_vec(&req).unwrap();
            let frame = Packet::new(MessageType::HandshakeRequest, body).encode_stream_frame().unwrap();
            if stream.write_all(&frame).await.is_err() { return; }
            let mut size = [0u8;2];
            if stream.read_exact(&mut size).await.is_err() { return; }
            let len = usize::from(u16::from_be_bytes(size));
            let mut buf = vec![0u8; len];
            if stream.read_exact(&mut buf).await.is_err() { return; }
            let _ = Packet::decode(Bytes::from(buf));

            let (mut reader, mut writer) = tokio::io::split(stream);

            let last_rtt = std::sync::Arc::new(AtomicU64::new(0.0f64.to_bits()));
            let ping_send_time = std::sync::Arc::new(std::sync::Mutex::new(None::<Instant>));

            let mut tbuf = vec![0u8; 4096];
            let mut rbuf = vec![0u8; 4096];
            let mut ka = tokio::time::interval(Duration::from_secs(5));
            loop {
                tokio::select! {
                    _ = ka.tick() => {
                        let rtt = f64::from_bits(last_rtt.load(Ordering::Relaxed));
                        let mut body = Vec::with_capacity(16);
                        body.extend_from_slice(&rtt.to_le_bytes());
                        body.extend_from_slice(&0.0f64.to_le_bytes());
                        if let Ok(frame) = Packet::new(MessageType::Ping, Bytes::from(body)).encode_stream_frame() {
                            *ping_send_time.lock().unwrap() = Some(Instant::now());
                            let _ = writer.write_all(&frame).await;
                        }
                    }
                    r = tun.read(&mut tbuf) => {
                        match r {
                            Ok(n) if n > 0 => {
                                if let Ok(frame) = Packet::new(MessageType::Data, Bytes::copy_from_slice(&tbuf[..n])).encode_stream_frame() {
                                    let _ = writer.write_all(&frame).await;
                                }
                            }
                            _ => break,
                        }
                    }
                    r = read_one_frame(&mut reader, &mut rbuf) => {
                        match r {
                            Ok(Some(pkt)) if pkt.message_type == MessageType::Data => {
                                let _ = tun.write(&pkt.body).await;
                            }
                            Ok(Some(pkt)) if pkt.message_type == MessageType::Pong => {
                                if let Some(st) = ping_send_time.lock().unwrap().take() {
                                    let rtt = st.elapsed().as_secs_f64() * 1000.0;
                                    last_rtt.store(rtt.to_bits(), Ordering::Relaxed);
                                }
                            }
                            Ok(None) => break,
                            Ok(_) => {}
                            Err(_) => break,
                        }
                    }
                }
            }
        }
    }
    let _ = events.send(EngineEvent::Log("tunnel stopped".into())).await;
}

#[cfg(target_os = "linux")]
async fn read_one_frame<R: tokio::io::AsyncRead + Unpin>(reader: &mut R, buf: &mut [u8]) -> Result<Option<Packet>, String> {
    use tokio::io::AsyncReadExt;
    let mut size = [0u8; 2];
    match reader.read_exact(&mut size).await {
        Ok(_) => {}
        Err(_) => return Ok(None),
    }
    let len = usize::from(u16::from_be_bytes(size));
    if len > buf.len() { return Err("frame too large".into()); }
    if reader.read_exact(&mut buf[..len]).await.is_err() { return Ok(None); }
    Ok(Packet::decode(Bytes::copy_from_slice(&buf[..len])).ok())
}

async fn keepalive_main(config: AppConfig, username: String, password: String, result: ProbeResult, events: mpsc::Sender<EngineEvent>) {
    let candidate = config.transport.candidates.iter().find(|c| c.id() == result.candidate_id).cloned();
    let Some(candidate) = candidate else { return; };
    let addr_str = candidate_address(&candidate);
    let Some(relay_addr) = addr_str.to_socket_addrs().ok().and_then(|mut i| i.next()) else { return; };
    let assigned = result.response.assigned_ip;
    match result.kind {
        TransportKind::Udp => keepalive_udp(relay_addr, username, password, assigned, events).await,
        TransportKind::Tcp => keepalive_tcp(relay_addr, username, password, assigned, events).await,
        TransportKind::Tls => keepalive_tls(relay_addr, candidate_server_name(&candidate), username, password, assigned, events).await,
    }
}

async fn keepalive_udp(relay_addr: SocketAddr, username: String, password: String, assigned: Ipv4Addr, events: mpsc::Sender<EngineEvent>) {
    let socket = match UdpSocket::bind("0.0.0.0:0").await {
        Ok(s) => s,
        Err(e) => { let _ = events.send(EngineEvent::Log(format!("keepalive udp bind failed: {e}"))).await; return; }
    };
    if let Err(e) = socket.connect(relay_addr).await {
        let _ = events.send(EngineEvent::Log(format!("keepalive udp connect failed: {e}"))).await; return;
    }
    let req = HandshakeRequest { username: username.clone(), password: password.clone(), requested_ip: Some(assigned), client_name: "magic-lan-desktop".into(), transports: vec![TransportKind::Udp] };
    let body = match serde_json::to_vec(&req) { Ok(b) => b, Err(_) => return };
    let pkt = match Packet::new(MessageType::HandshakeRequest, body).encode() { Ok(p) => p, Err(_) => return };
    if socket.send(&pkt).await.is_err() { return; }
    let mut buf = [0u8; 2048];
    let _ = timeout(Duration::from_secs(3), socket.recv(&mut buf)).await;
    let socket = std::sync::Arc::new(socket);
    loop {
        if let Ok(p) = Packet::new(MessageType::Ping, Bytes::new()).encode() {
            let _ = socket.send(&p).await;
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

async fn keepalive_tcp(relay_addr: SocketAddr, username: String, password: String, assigned: Ipv4Addr, events: mpsc::Sender<EngineEvent>) {
    let mut stream = match timeout(Duration::from_secs(3), TcpStream::connect(relay_addr)).await {
        Ok(Ok(s)) => s, _ => { let _ = events.send(EngineEvent::Log("keepalive tcp connect failed".into())).await; return; }
    };
    stream.set_nodelay(true).ok();
    let req = HandshakeRequest { username: username.clone(), password: password.clone(), requested_ip: Some(assigned), client_name: "magic-lan-desktop".into(), transports: vec![TransportKind::Tcp] };
    let body = match serde_json::to_vec(&req) { Ok(b) => b, Err(_) => return };
    let frame = match Packet::new(MessageType::HandshakeRequest, body).encode_stream_frame() { Ok(f) => f, Err(_) => return };
    if stream.write_all(&frame).await.is_err() { return; }
    let mut size = [0u8; 2];
    if stream.read_exact(&mut size).await.is_err() { return; }
    let len = usize::from(u16::from_be_bytes(size));
    let mut buf = vec![0u8; len];
    if stream.read_exact(&mut buf).await.is_err() { return; }
    let (mut reader, mut writer) = stream.into_split();
    tokio::spawn(async move {
        let mut rbuf = vec![0u8; 4096];
        loop {
            let mut sz = [0u8; 2];
            if reader.read_exact(&mut sz).await.is_err() { break; }
            let l = usize::from(u16::from_be_bytes(sz));
            if l > rbuf.len() || reader.read_exact(&mut rbuf[..l]).await.is_err() { break; }
        }
    });
    loop {
        if let Ok(f) = Packet::new(MessageType::Ping, Bytes::new()).encode_stream_frame() {
            if writer.write_all(&f).await.is_err() { break; }
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

async fn keepalive_tls(relay_addr: SocketAddr, server_name: Option<&str>, username: String, password: String, assigned: Ipv4Addr, events: mpsc::Sender<EngineEvent>) {
    use rustls::pki_types::ServerName;
    use tokio_rustls::TlsConnector;
    let name = server_name.unwrap_or("localhost");
    let sni = match ServerName::try_from(name.to_owned()) { Ok(n) => n, Err(_) => { let _ = events.send(EngineEvent::Log("keepalive tls bad server name".into())).await; return; } };
    let config = rustls::ClientConfig::builder().dangerous().with_custom_certificate_verifier(std::sync::Arc::new(NoVerifier)).with_no_client_auth();
    let connector = TlsConnector::from(std::sync::Arc::new(config));
    let tcp = match timeout(Duration::from_secs(3), TcpStream::connect(relay_addr)).await { Ok(Ok(s)) => s, _ => { let _ = events.send(EngineEvent::Log("keepalive tls tcp connect failed".into())).await; return; } };
    let mut stream = match timeout(Duration::from_secs(3), connector.connect(sni, tcp)).await { Ok(Ok(s)) => s, _ => { let _ = events.send(EngineEvent::Log("keepalive tls handshake failed".into())).await; return; } };
    let req = HandshakeRequest { username: username.clone(), password: password.clone(), requested_ip: Some(assigned), client_name: "magic-lan-desktop".into(), transports: vec![TransportKind::Tls] };
    let body = match serde_json::to_vec(&req) { Ok(b) => b, Err(_) => return };
    let frame = match Packet::new(MessageType::HandshakeRequest, body).encode_stream_frame() { Ok(f) => f, Err(_) => return };
    if stream.write_all(&frame).await.is_err() { return; }
    let mut size = [0u8; 2];
    if stream.read_exact(&mut size).await.is_err() { return; }
    let len = usize::from(u16::from_be_bytes(size));
    let mut buf = vec![0u8; len];
    if stream.read_exact(&mut buf).await.is_err() { return; }
    let (mut reader, mut writer) = tokio::io::split(stream);
    tokio::spawn(async move {
        let mut rbuf = vec![0u8; 4096];
        loop {
            let mut sz = [0u8; 2];
            if reader.read_exact(&mut sz).await.is_err() { break; }
            let l = usize::from(u16::from_be_bytes(sz));
            if l > rbuf.len() || reader.read_exact(&mut rbuf[..l]).await.is_err() { break; }
        }
    });
    loop {
        if let Ok(f) = Packet::new(MessageType::Ping, Bytes::new()).encode_stream_frame() {
            if writer.write_all(&f).await.is_err() { break; }
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}
