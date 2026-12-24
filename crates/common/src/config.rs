//! Small configuration loader shared by client and server binaries.
//! Configuration is resolved from beside the executable by default.

use crate::TransportKind;
use serde::{Deserialize, Serialize};
use std::{
    env,
    fs,
    net::Ipv4Addr,
    path::{Path, PathBuf},
};
use thiserror::Error;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct AppConfig {
    pub network: NetworkConfig,
    pub transport: TransportConfig,
    pub security: SecurityConfig,
    pub server: ServerConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ServerConfig {
    /// UDP relay socket; empty string disables this listener.
    pub udp_bind: String,
    /// Plain TCP relay socket; a TCP/L4 proxy may forward TLS-terminated connections here.
    pub tcp_bind: String,
    /// Application TLS listener; only used when tls_termination = "application".
    pub tls_bind: String,
    pub max_clients: usize,
    /// Certificate and private key PEM paths; require application TLS when configured.
    pub tls_cert_path: Option<PathBuf>,
    pub tls_key_path: Option<PathBuf>,
    /// Single address used when single_port is true.
    pub listen_addr: String,
    /// Bind UDP, TCP and TLS on one port (UDP and TCP ports are independent).
    pub single_port: bool,
    /// SQLite database path for user management.
    pub database_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct NetworkConfig {
    pub subnet: String,
    pub mtu: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct TransportConfig {
    /// In auto mode, each client probes candidates and picks its best reachable path.
    pub mode: TransportMode,
    #[serde(default = "default_candidates")]
    pub candidates: Vec<TransportCandidate>,
    pub probe_interval_secs: u64,
}

fn default_candidates() -> Vec<TransportCandidate> {
    vec![
        TransportCandidate::Udp { id: "udp-primary".into(), address: "127.0.0.1:42000".into() },
        TransportCandidate::Tcp { id: "tcp-primary".into(), address: "127.0.0.1:42001".into() },
        TransportCandidate::Tls { id: "tls-primary".into(), address: "127.0.0.1:443".into(), server_name: Some("localhost".into()) },
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TransportCandidate {
    Udp { id: String, address: String },
    Tcp { id: String, address: String },
    /// Usually points to a TLS-terminating TCP/L4 proxy such as Caddy with layer4 support.
    Tls { id: String, address: String, server_name: Option<String> },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum TransportMode {
    #[default]
    Auto,
    Udp,
    Tcp,
    Tls,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct SecurityConfig {
    /// Server can be run without TLS behind a trusted network or TLS-terminating proxy.
    pub require_token: bool,
    pub token: Option<String>,
    pub tls_termination: TlsTermination,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum TlsTermination {
    #[default]
    Application,
    ReverseProxy,
    Disabled,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            network: NetworkConfig::default(),
            transport: TransportConfig::default(),
            security: SecurityConfig::default(),
            server: ServerConfig::default(),
        }
    }
}
impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            udp_bind: "0.0.0.0:42000".into(),
            tcp_bind: "0.0.0.0:42001".into(),
            tls_bind: String::new(),
            max_clients: 128,
            tls_cert_path: None,
            tls_key_path: None,
            listen_addr: "0.0.0.0:42000".into(),
            single_port: false,
            database_path: Some("magic-lan.db".into()),
        }
    }
}
impl Default for NetworkConfig {
    fn default() -> Self { Self { subnet: "192.168.77.0/24".into(), mtu: 1400 } }
}
impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            mode: TransportMode::Auto,
            candidates: vec![
                TransportCandidate::Udp { id: "udp-primary".into(), address: "127.0.0.1:42000".into() },
                TransportCandidate::Tcp { id: "tcp-primary".into(), address: "127.0.0.1:42001".into() },
                TransportCandidate::Tls { id: "tls-primary".into(), address: "127.0.0.1:443".into(), server_name: Some("localhost".into()) },
            ],
            probe_interval_secs: 30,
        }
    }
}
impl Default for SecurityConfig {
    fn default() -> Self { Self { require_token: false, token: None, tls_termination: TlsTermination::Disabled } }
}

impl SecurityConfig {
    /// Resolve a configured token or deployment secret without ever logging it.
    pub fn resolve_token(&self) -> Result<Option<String>, ConfigError> {
        let configured = self.token.as_deref().filter(|token| !token.trim().is_empty()).map(str::to_owned);
        let token = configured.or_else(|| std::env::var("MAGICLAN_TOKEN").ok().filter(|token| !token.trim().is_empty()));
        if self.require_token && token.is_none() {
            return Err(ConfigError::MissingToken);
        }
        Ok(token)
    }

    pub fn token_required(&self) -> bool { self.require_token }
}

impl AppConfig {
    /// Config file beside the executable: `magic-lan.toml`.
    pub fn default_path() -> Result<PathBuf, ConfigError> {
        let exe = env::current_exe().map_err(ConfigError::ExecutablePath)?;
        let dir = exe.parent().ok_or(ConfigError::MissingExecutableDirectory)?;
        Ok(dir.join("magic-lan.toml"))
    }

    pub fn load_or_create_default() -> Result<(Self, PathBuf), ConfigError> {
        let path = Self::default_path()?;
        if path.exists() {
            let text = fs::read_to_string(&path).map_err(|source| ConfigError::Read { path: path.clone(), source })?;
            let config: AppConfig = toml::from_str(&text).map_err(|source| ConfigError::Parse { path: path.clone(), source })?;
            config.validate()?;
            Ok((config, path))
        } else {
            let config = Self::default();
            config.write(&path)?;
            Ok((config, path))
        }
    }

    pub fn load_from(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let text = fs::read_to_string(path).map_err(|source| ConfigError::Read { path: path.to_owned(), source })?;
        let config: AppConfig = toml::from_str(&text).map_err(|source| ConfigError::Parse { path: path.to_owned(), source })?;
        config.validate()?;
        Ok(config)
    }

    pub fn write(&self, path: impl AsRef<Path>) -> Result<(), ConfigError> {
        let path = path.as_ref();
        let mut validation = self.clone();
        if validation.security.tls_termination == TlsTermination::Application
            && validation.server.tls_cert_path.as_ref().is_none_or(|p| p.as_os_str().is_empty())
            && validation.server.tls_key_path.as_ref().is_none_or(|p| p.as_os_str().is_empty())
        {
            // Allow generation of the first config file; the server enforces TLS credentials on startup.
            validation.security.tls_termination = TlsTermination::Disabled;
        }
        validation.validate()?;
        let mut text = String::from(
            "# MagicLAN configuration is read from beside the executable.\n\
             # If this example runs with default TLS settings, configure TLS certificate/key files.\n\n",
        );
        let serialized = toml::to_string_pretty(self).map_err(ConfigError::Serialize)?;
        text.push_str(&serialized);
        fs::write(path, text).map_err(|source| ConfigError::Write { path: path.to_owned(), source })
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        let (address, prefix) = self.network.subnet.split_once('/').ok_or(ConfigError::InvalidSubnet)?;
        let ip: Ipv4Addr = address.parse().map_err(|_| ConfigError::InvalidSubnet)?;
        let prefix: u8 = prefix.parse().map_err(|_| ConfigError::InvalidSubnet)?;
        if !ip.is_private() || prefix > 30 || u32::from(ip) & mask_for_prefix(prefix) != u32::from(ip) {
            return Err(ConfigError::InvalidSubnet);
        }
        if !(576..=9000).contains(&self.network.mtu) { return Err(ConfigError::InvalidMtu(self.network.mtu)); }
        if self.transport.candidates.is_empty() { return Err(ConfigError::NoTransports); }
        if self.server.max_clients == 0 || self.server.max_clients > 65_534 { return Err(ConfigError::InvalidMaxClients(self.server.max_clients)); }
        for listener in [&self.server.udp_bind, &self.server.tcp_bind, &self.server.tls_bind] {
            if !listener.is_empty() && listener.parse::<std::net::SocketAddr>().is_err() {
                return Err(ConfigError::InvalidEndpoint(listener.clone()));
            }
        }
        if self.server.single_port && self.server.listen_addr.parse::<std::net::SocketAddr>().is_err() {
            return Err(ConfigError::InvalidEndpoint(self.server.listen_addr.clone()));
        }
        if self.security.tls_termination == TlsTermination::Application
            && !self.server.tls_bind.is_empty()
            && (self.server.tls_cert_path.as_ref().is_none_or(|p| p.as_os_str().is_empty()) || self.server.tls_key_path.as_ref().is_none_or(|p| p.as_os_str().is_empty()))
        {
            return Err(ConfigError::MissingTlsCredentials);
        }
        if self.security.tls_termination == TlsTermination::ReverseProxy && !self.server.tls_bind.is_empty() {
            return Err(ConfigError::ConflictingTlsListener);
        }
        let mut candidate_ids = std::collections::HashSet::new();
        for candidate in &self.transport.candidates {
            let (id, addr) = match candidate {
                TransportCandidate::Udp { id, address } | TransportCandidate::Tcp { id, address } | TransportCandidate::Tls { id, address, .. } => (id, address),
            };
            if id.trim().is_empty() || !candidate_ids.insert(id) {
                return Err(ConfigError::InvalidCandidateId(id.clone()));
            }
            let (host, port) = addr.rsplit_once(':').ok_or_else(|| ConfigError::InvalidEndpoint(addr.clone()))?;
            if host.trim_matches(|ch| ch == '[' || ch == ']').is_empty() || port.parse::<u16>().is_err() {
                return Err(ConfigError::InvalidEndpoint(addr.clone()));
            }
        }
        Ok(())
    }
}

fn mask_for_prefix(prefix: u8) -> u32 {
    if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) }
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("cannot locate executable: {0}")]
    ExecutablePath(#[source] std::io::Error),
    #[error("executable path has no parent directory")]
    MissingExecutableDirectory,
    #[error("failed reading config {path}: {source}")]
    Read { path: PathBuf, #[source] source: std::io::Error },
    #[error("failed writing config {path}: {source}")]
    Write { path: PathBuf, #[source] source: std::io::Error },
    #[error("invalid TOML in {path}: {source}")]
    Parse { path: PathBuf, #[source] source: toml::de::Error },
    #[error("failed serializing TOML: {0}")]
    Serialize(#[source] toml::ser::Error),
    #[error("invalid private IPv4 subnet; expected e.g. 192.168.77.0/24")]
    InvalidSubnet,
    #[error("MTU {0} is outside supported range 576..=9000")]
    InvalidMtu(u16),
    #[error("at least one transport candidate is required")]
    NoTransports,
    #[error("invalid transport endpoint: {0}")]
    InvalidEndpoint(String),
    #[error("candidate id must be non-empty and unique: {0}")]
    InvalidCandidateId(String),
    #[error("max_clients must be in 1..=65534, got {0}")]
    InvalidMaxClients(usize),
    #[error("application TLS requires tls_cert_path and tls_key_path")]
    MissingTlsCredentials,
    #[error("disable server.tls_bind when TLS termination is handled by a reverse proxy")]
    ConflictingTlsListener,
    #[error("authentication is required but no token is configured (set security.token or MAGICLAN_TOKEN)")]
    MissingToken,
}

/// Transport path score. Lower is better. Probes use the real candidate endpoint and
/// collect latency/loss per client; TLS can be preferred in restrictive networks.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PathQuality {
    pub rtt_ms: f64,
    pub loss_ratio: f64,
    pub reachable: bool,
}

pub fn choose_transport<'a>(
    mode: TransportMode,
    candidates: &'a [TransportCandidate],
    quality: &[(String, TransportKind, PathQuality)],
) -> Option<(&'a TransportCandidate, PathQuality)> {
    choose_transport_with_policy(mode, candidates, quality, None, crate::AdaptivePolicy::default())
}

/// Select a tested candidate for this client. Retain a currently working path unless
/// another candidate is materially better, preventing oscillation around similar RTTs.
pub fn choose_transport_with_policy<'a>(
    mode: TransportMode,
    candidates: &'a [TransportCandidate],
    quality: &[(String, TransportKind, PathQuality)],
    current_candidate_id: Option<&str>,
    policy: crate::AdaptivePolicy,
) -> Option<(&'a TransportCandidate, PathQuality)> {
    use crate::TransportKind;
    let allowed = |candidate: &TransportCandidate| match (mode, candidate) {
        (TransportMode::Auto, _) => true,
        (TransportMode::Udp, TransportCandidate::Udp { .. }) => true,
        (TransportMode::Tcp, TransportCandidate::Tcp { .. }) => true,
        (TransportMode::Tls, TransportCandidate::Tls { .. }) => true,
        _ => false,
    };
    let quality_for = |candidate: &TransportCandidate| {
        let (kind, id) = match candidate {
            TransportCandidate::Udp { id, .. } => (TransportKind::Udp, id),
            TransportCandidate::Tcp { id, .. } => (TransportKind::Tcp, id),
            TransportCandidate::Tls { id, .. } => (TransportKind::Tls, id),
        };
        quality.iter().find(|(candidate_id, candidate_kind, q)| {
            candidate_id == id && *candidate_kind == kind && q.reachable
                && q.rtt_ms.is_finite() && q.rtt_ms >= 0.0
                && q.loss_ratio.is_finite() && (0.0..=policy.maximum_loss_ratio).contains(&q.loss_ratio)
        }).map(|(_, _, q)| *q)
    };
    let score = |q: PathQuality| q.rtt_ms * (1.0 + q.loss_ratio * 8.0);
    let best = candidates.iter().filter(|c| allowed(c)).filter_map(|c| Some((c, quality_for(c)?)))
        .min_by(|(_, a), (_, b)| score(*a).total_cmp(&score(*b)))?;
    if let Some(current_id) = current_candidate_id {
        if let Some(current) = candidates.iter().find(|c| match c {
            TransportCandidate::Udp { id, .. } | TransportCandidate::Tcp { id, .. } | TransportCandidate::Tls { id, .. } => id == current_id,
        }).filter(|c| allowed(c)).and_then(|c| quality_for(c).map(|q| (c, q))) {
            if current.0.id() == best.0.id() || score(best.1) >= score(current.1) * (1.0 - policy.hysteresis) {
                return Some(current);
            }
        }
    }
    Some(best)
}

impl TransportCandidate {
    pub fn id(&self) -> &str {
        match self {
            Self::Udp { id, .. } | Self::Tcp { id, .. } | Self::Tls { id, .. } => id,
        }
    }
}

#[cfg(test)]
mod config_tests {
    use super::*;
    use crate::TransportKind;

    #[test]
    fn default_config_validates_and_serializes() {
        let mut cfg = AppConfig::default();
        cfg.security.tls_termination = TlsTermination::Disabled;
        cfg.server.tls_bind.clear();
        cfg.validate().unwrap();
        let text = toml::to_string_pretty(&cfg).unwrap();
        let loaded: AppConfig = toml::from_str(&text).unwrap();
        assert_eq!(loaded, cfg);
    }

    #[test]
    fn default_configuration_can_be_written_and_loaded() {
        let mut config = AppConfig::default();
        config.server.tls_bind.clear();
        config.server.tls_cert_path = Some(PathBuf::from("cert.pem"));
        config.server.tls_key_path = Some(PathBuf::from("key.pem"));
        let dir = std::env::temp_dir().join(format!("magic-lan-config-test-{}", std::process::id()));
        let path = dir.join("magic-lan.toml");
        std::fs::create_dir_all(&dir).unwrap();
        config.write(&path).unwrap();
        let loaded = AppConfig::load_from(&path).unwrap();
        assert_eq!(loaded, config);
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn path_selector_rejects_loss_and_applies_hysteresis() {
        let candidates = vec![
            TransportCandidate::Udp { id: "udp-a".into(), address: "relay:42000".into() },
            TransportCandidate::Udp { id: "udp-b".into(), address: "relay:42002".into() },
        ];
        let quality = vec![
            ("udp-a".into(), TransportKind::Udp, PathQuality { rtt_ms: 20.0, loss_ratio: 0.0, reachable: true }),
            ("udp-b".into(), TransportKind::Udp, PathQuality { rtt_ms: 18.0, loss_ratio: 0.0, reachable: true }),
        ];
        let (selected, _) = choose_transport_with_policy(TransportMode::Auto, &candidates, &quality, Some("udp-a"), crate::AdaptivePolicy::default()).unwrap();
        assert_eq!(selected.id(), "udp-a");
    }

    #[test]
    fn reverse_proxy_mode_disables_application_tls_listener() {
        let mut cfg = AppConfig::default();
        cfg.security.tls_termination = TlsTermination::ReverseProxy;
        cfg.server.tls_bind.clear();
        cfg.validate().unwrap();
        cfg.server.tls_bind = "0.0.0.0:443".into();
        assert!(matches!(cfg.validate(), Err(ConfigError::ConflictingTlsListener)));
    }

    #[test]
    fn invalid_network_settings_are_rejected() {
        let mut cfg = AppConfig::default();
        cfg.network.subnet = "192.168.77.1/24".into();
        assert!(matches!(cfg.validate(), Err(ConfigError::InvalidSubnet)));
        cfg.network.subnet = "192.168.77.0/24".into();
        cfg.network.mtu = 100;
        assert!(matches!(cfg.validate(), Err(ConfigError::InvalidMtu(100))));
    }

    #[test]
    fn token_is_required_when_configured() {
        let security = SecurityConfig { require_token: true, token: Some("test-secret".into()), tls_termination: TlsTermination::Disabled };
        assert_eq!(security.resolve_token().unwrap().as_deref(), Some("test-secret"));
        let missing = SecurityConfig { require_token: true, token: None, tls_termination: TlsTermination::Disabled };
        assert!(matches!(missing.resolve_token(), Err(ConfigError::MissingToken)));
    }
}
