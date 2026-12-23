use serde::{Deserialize, Serialize};
use std::time::Duration;

use crate::TransportKind;

/// An ephemeral authenticated path probe. Nonce prevents replay of old responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeRequest {
    pub session_id: [u8; 16],
    pub nonce: u64,
    pub sent_unix_millis: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeResponse {
    pub session_id: [u8; 16],
    pub nonce: u64,
    pub received_unix_millis: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectPath {
    /// Candidate identifier is per configured endpoint; two UDP endpoints are distinct.
    pub candidate_id: String,
    pub transport: TransportKind,
    pub nonce: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathAccepted {
    pub candidate_id: String,
    pub transport: TransportKind,
    pub heartbeat_interval_ms: u32,
}

/// A runtime policy for adaptive selection. Probe actual candidate endpoints concurrently,
/// then retain the current path unless a better path clears the configured hysteresis margin.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AdaptivePolicy {
    pub probe_timeout: Duration,
    pub probe_count: u8,
    pub hysteresis: f64,
    pub maximum_loss_ratio: f64,
}

impl Default for AdaptivePolicy {
    fn default() -> Self {
        Self {
            probe_timeout: Duration::from_millis(900),
            probe_count: 3,
            hysteresis: 0.2,
            maximum_loss_ratio: 0.25,
        }
    }
}
