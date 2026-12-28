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
    sync::Arc,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};
use tokio::{
    net::UdpSocket,
    sync::mpsc,
    task::JoinSet,
    time::timeout,
};

static NONCE: AtomicU64 = AtomicU64::new(1);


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
    let mut running: Option<Arc<std::sync::atomic::AtomicBool>> = None;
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
                            let flag = Arc::new(std::sync::atomic::AtomicBool::new(true));
                            running = Some(flag.clone());
                            tokio::spawn(async move { run_tunnel(cfg, un, tk, res, ev, flag).await });
                        }
                        #[cfg(not(target_os = "linux"))]
                        {
                            let cid = result.candidate_id.clone();
                            let cfg = config.clone();
                            let ev = events.clone();
                            let tk = password.clone();
                            let un = username.clone();
                            let res = result;
                            let flag = Arc::new(std::sync::atomic::AtomicBool::new(true));
                            running = Some(flag.clone());
                            tokio::spawn(async move { keepalive_main(cfg, un, tk, res, ev, flag).await });
                            let _ = events.send(EngineEvent::Log(format!("Selected path {}, but TUN/data forwarding is not yet implemented on this platform; running keepalive", cid))).await;
                        }
                    }
                    Err(error) => send_status(&events, ClientStatus { message: error, ..Default::default() }).await,
                }
            }
            EngineCommand::Disconnect => {
                if let Some(flag) = running.take() { flag.store(false, std::sync::atomic::Ordering::Relaxed); }
                send_status(&events, ClientStatus { message: "Disconnected".into(), ..Default::default() }).await
            }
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
    let kind = TransportKind::Udp;
    let address = candidate_address(&candidate);
    let socket_addr = resolve(&address).map_err(|e| format!("{id}: {e}"))?;
    let nonce = NONCE.fetch_add(1, Ordering::Relaxed);
    let started = Instant::now();
    let response = probe_udp(socket_addr, &username, &password, nonce).await.map_err(|e| format!("{id}: {e}"))?;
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

fn candidate_address(candidate: &TransportCandidate) -> &str {
    match candidate {
        TransportCandidate::Udp { address, .. } => address,
    }
}

fn resolve(address: &str) -> Result<SocketAddr, String> {
    address.to_socket_addrs().map_err(|e| e.to_string())?.next().ok_or_else(|| format!("could not resolve {address}"))
}

#[cfg(target_os = "linux")]
async fn run_tunnel(config: AppConfig, username: String, token: String, result: ProbeResult, events: mpsc::Sender<EngineEvent>, running: Arc<std::sync::atomic::AtomicBool>) {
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
            keepalive_main(config.clone(), username.clone(), token.clone(), result, events.clone(), running.clone()).await;
            return;
        }
    };
    let mut routes = RouteGuard::new();
    if let Err(e) = routes.configure(tun.name(), &assigned.to_string(), prefix, mtu, &subnet) {
        let _ = events.send(EngineEvent::Log(format!("route config failed: {e}"))).await;
    } else {
        let _ = events.send(EngineEvent::Log(format!("TUN {} configured with {}", tun.name(), assigned))).await;
    }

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
            let running_ka = running.clone();
            tokio::spawn(async move {
                let mut ka = tokio::time::interval(Duration::from_secs(5));
                while running_ka.load(std::sync::atomic::Ordering::Relaxed) {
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
            let running_tun = running.clone();
            tokio::spawn(async move {
                let mut tbuf = vec![0u8; 4096];
                while running_tun.load(std::sync::atomic::Ordering::Relaxed) {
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
            let running_recv = running.clone();
            tokio::spawn(async move {
                let mut ubuf = vec![0u8; 4096];
                while running_recv.load(std::sync::atomic::Ordering::Relaxed) {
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

            while running.load(std::sync::atomic::Ordering::Relaxed) { tokio::time::sleep(Duration::from_secs(1)).await; }
}

async fn keepalive_main(config: AppConfig, username: String, password: String, result: ProbeResult, events: mpsc::Sender<EngineEvent>, running: Arc<std::sync::atomic::AtomicBool>) {
    let candidate = config.transport.candidates.iter().find(|c| c.id() == result.candidate_id).cloned();
    let Some(candidate) = candidate else { return; };
    let addr_str = candidate_address(&candidate);
    let Some(relay_addr) = addr_str.to_socket_addrs().ok().and_then(|mut i| i.next()) else { return; };
    let assigned = result.response.assigned_ip;
    keepalive_udp(relay_addr, username, password, assigned, events, running).await;
}

async fn keepalive_udp(relay_addr: SocketAddr, username: String, password: String, assigned: Ipv4Addr, events: mpsc::Sender<EngineEvent>, running: Arc<std::sync::atomic::AtomicBool>) {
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
    while running.load(std::sync::atomic::Ordering::Relaxed) {
        if let Ok(p) = Packet::new(MessageType::Ping, Bytes::new()).encode() {
            let _ = socket.send(&p).await;
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}
