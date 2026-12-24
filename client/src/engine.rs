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
    Connect { token: String, mode: TransportMode },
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
            EngineCommand::Connect { token, mode } => {
                send_status(&events, ClientStatus { message: "Testing relay paths…".into(), ..Default::default() }).await;
                match probe_all(&config, &token, mode, &events).await {
                    Ok(result) => {
                        let status = ClientStatus {
                            connected: true,
                            assigned_ip: Some(result.response.assigned_ip),
                            transport: Some(result.kind),
                            candidate_id: Some(result.candidate_id.clone()),
                            rtt_ms: Some(result.quality.rtt_ms),
                            message: format!("Selected {} ({:.1} ms); tunnel backend pending", result.candidate_id, result.quality.rtt_ms),
                        };
                        send_status(&events, status).await;
                        let _ = events.send(EngineEvent::Log(format!("Selected path {}, but TUN/data forwarding is not yet implemented", result.candidate_id))).await;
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

async fn probe_all(config: &AppConfig, token: &str, mode: TransportMode, events: &mpsc::Sender<EngineEvent>) -> Result<ProbeResult, String> {
    let mut tasks = JoinSet::new();
    for candidate in config.transport.candidates.clone() {
        let token = token.to_owned();
        tasks.spawn(async move { probe_candidate(candidate, token).await });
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

async fn probe_candidate(candidate: TransportCandidate, token: String) -> Result<ProbeResult, String> {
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
        TransportKind::Udp => probe_udp(socket_addr, &token, nonce).await,
        TransportKind::Tcp => probe_tcp(socket_addr, &token, nonce).await,
        TransportKind::Tls => probe_tls(socket_addr, candidate_server_name(&candidate), &token, nonce).await,
    }.map_err(|e| format!("{id}: {e}"))?;
    let elapsed = started.elapsed().as_secs_f64() * 1000.0;
    Ok(ProbeResult { candidate_id: id, kind, quality: PathQuality { rtt_ms: elapsed, loss_ratio: 0.0, reachable: true }, response })
}

async fn probe_udp(address: SocketAddr, token: &str, _nonce: u64) -> Result<HandshakeResponse, String> {
    let bind = if address.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let socket = UdpSocket::bind(bind).await.map_err(|e| e.to_string())?;
    let request = HandshakeRequest { username: "user".into(), password: token.into(), requested_ip: None, client_name: "magic-lan-desktop".into(), transports: vec![TransportKind::Udp] };
    let body = serde_json::to_vec(&request).map_err(|e| e.to_string())?;
    let packet = Packet::new(MessageType::HandshakeRequest, body).encode().map_err(|e| e.to_string())?;
    socket.send_to(&packet, address).await.map_err(|e| e.to_string())?;
    let mut buf = [0u8; 2048];
    let (n, _) = timeout(Duration::from_secs(2), socket.recv_from(&mut buf)).await.map_err(|_| "probe timeout".to_string())?.map_err(|e| e.to_string())?;
    let packet = Packet::decode(Bytes::copy_from_slice(&buf[..n])).map_err(|e| e.to_string())?;
    if packet.message_type != MessageType::HandshakeResponse { return Err("unexpected UDP response".into()); }
    serde_json::from_slice(&packet.body).map_err(|e| e.to_string())
}

async fn probe_tcp(address: SocketAddr, token: &str, _nonce: u64) -> Result<HandshakeResponse, String> {
    let mut stream = timeout(Duration::from_secs(2), TcpStream::connect(address)).await.map_err(|_| "connect timeout".to_string())?.map_err(|e| e.to_string())?;
    stream.set_nodelay(true).map_err(|e| e.to_string())?;
    let request = HandshakeRequest { username: "user".into(), password: token.into(), requested_ip: None, client_name: "magic-lan-desktop".into(), transports: vec![TransportKind::Tcp] };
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


async fn probe_tls(address: SocketAddr, server_name: Option<&str>, token: &str, _nonce: u64) -> Result<HandshakeResponse, String> {
    use rustls::pki_types::ServerName;
    use tokio_rustls::TlsConnector;
    let name = server_name.unwrap_or("localhost");
    let sni = ServerName::try_from(name.to_owned()).map_err(|e| e.to_string())?;
    let config = rustls::ClientConfig::builder().dangerous().with_custom_certificate_verifier(std::sync::Arc::new(NoVerifier)).with_no_client_auth();
    let connector = TlsConnector::from(std::sync::Arc::new(config));
    let mut stream = timeout(Duration::from_secs(3), connector.connect(sni, tokio::net::TcpStream::connect(address).await.map_err(|e| e.to_string())?)).await.map_err(|_| "tls connect timeout".to_string())?.map_err(|e| e.to_string())?;
    let request = HandshakeRequest { username: "user".into(), password: token.into(), requested_ip: None, client_name: "magic-lan-desktop".into(), transports: vec![TransportKind::Tls] };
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
