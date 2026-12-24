//! Shared, transport-agnostic wire protocol primitives for MagicLAN.

pub mod config;
pub mod models;
pub mod negotiation;
pub use config::{AppConfig, ConfigError, NetworkConfig, PathQuality, SecurityConfig, ServerConfig, TlsTermination, TransportCandidate, TransportConfig, TransportMode, choose_transport, choose_transport_with_policy};
pub use models::{HandshakeRequest, HandshakeResponse, TransportKind};
pub use negotiation::{AdaptivePolicy, PathAccepted, ProbeRequest, ProbeResponse, SelectPath};

use bytes::{BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const MAGIC: u8 = 0x52;
pub const VERSION: u8 = 0x01;
pub const HEADER_LEN: usize = 4;
pub const TCP_FRAME_HEADER_LEN: usize = 2;
pub const MAX_FRAME_LEN: usize = u16::MAX as usize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum MessageType {
    HandshakeRequest = 0x01,
    HandshakeResponse = 0x02,
    Ping = 0x03,
    Pong = 0x04,
    ProbeRequest = 0x05,
    ProbeResponse = 0x06,
    SelectPath = 0x07,
    PathAccepted = 0x08,
    VersionMismatch = 0x09,
    Data = 0x10,
}

impl TryFrom<u8> for MessageType {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::HandshakeRequest),
            0x02 => Ok(Self::HandshakeResponse),
            0x03 => Ok(Self::Ping),
            0x04 => Ok(Self::Pong),
            0x05 => Ok(Self::ProbeRequest),
            0x06 => Ok(Self::ProbeResponse),
            0x07 => Ok(Self::SelectPath),
            0x08 => Ok(Self::PathAccepted),
            0x09 => Ok(Self::VersionMismatch),
            0x10 => Ok(Self::Data),
            other => Err(ProtocolError::UnknownMessageType(other)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub message_type: MessageType,
    pub body: Bytes,
}

impl Packet {
    pub fn new(message_type: MessageType, body: impl Into<Bytes>) -> Self {
        Self { message_type, body: body.into() }
    }

    /// Encode a protocol packet without transport-specific framing.
    pub fn encode(&self) -> Result<Bytes, ProtocolError> {
        if self.body.len() + HEADER_LEN > MAX_FRAME_LEN {
            return Err(ProtocolError::FrameTooLarge(self.body.len() + HEADER_LEN));
        }
        let mut out = BytesMut::with_capacity(HEADER_LEN + self.body.len());
        out.put_u8(MAGIC);
        out.put_u8(VERSION);
        out.put_u8(self.message_type as u8);
        out.put_u8(0); // reserved
        out.extend_from_slice(&self.body);
        Ok(out.freeze())
    }

    pub fn decode(raw: Bytes) -> Result<Self, ProtocolError> {
        if raw.len() < HEADER_LEN {
            return Err(ProtocolError::PacketTooShort(raw.len()));
        }
        if raw[0] != MAGIC {
            return Err(ProtocolError::InvalidMagic(raw[0]));
        }
        if raw[1] != VERSION {
            return Err(ProtocolError::UnsupportedVersion(raw[1]));
        }
        if raw[3] != 0 {
            return Err(ProtocolError::ReservedByteNotZero(raw[3]));
        }
        Ok(Self { message_type: MessageType::try_from(raw[2])?, body: raw.slice(HEADER_LEN..) })
    }

    /// Return bytes ready for a TCP/TLS stream: a 2-byte big-endian size prefix.
    pub fn encode_stream_frame(&self) -> Result<Bytes, ProtocolError> {
        let packet = self.encode()?;
        let len = u16::try_from(packet.len()).map_err(|_| ProtocolError::FrameTooLarge(packet.len()))?;
        let mut out = BytesMut::with_capacity(TCP_FRAME_HEADER_LEN + packet.len());
        out.put_u16(len);
        out.extend_from_slice(&packet);
        Ok(out.freeze())
    }

    /// Parse one stream frame payload after a codec has removed its length prefix.
    pub fn decode_stream_payload(payload: Bytes) -> Result<Self, ProtocolError> {
        Self::decode(payload)
    }
}


#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("packet is shorter than protocol header: {0} bytes")]
    PacketTooShort(usize),
    #[error("invalid protocol magic: {0:#04x}")]
    InvalidMagic(u8),
    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u8),
    #[error("reserved header byte must be zero, got {0}")]
    ReservedByteNotZero(u8),
    #[error("unknown message type: {0:#04x}")]
    UnknownMessageType(u8),
    #[error("frame length {0} exceeds the maximum")]
    FrameTooLarge(usize),
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn packet_round_trips_and_preserves_body() {
        let packet = Packet::new(MessageType::Data, Bytes::from_static(b"ipv4"));
        let encoded = packet.encode().unwrap();
        assert_eq!(&encoded[..HEADER_LEN], &[MAGIC, VERSION, 0x10, 0]);
        assert_eq!(Packet::decode(encoded).unwrap(), packet);
    }

    #[test]
    fn stream_frame_uses_big_endian_length() {
        let packet = Packet::new(MessageType::Ping, Bytes::new());
        let framed = packet.encode_stream_frame().unwrap();
        assert_eq!(&framed[..2], &[0, HEADER_LEN as u8]);
        assert_eq!(Packet::decode_stream_payload(framed.slice(2..)).unwrap(), packet);
    }

    #[test]
    fn stream_length_prefix_cannot_overflow() {
        let packet = Packet::new(MessageType::Data, Bytes::from(vec![0u8; u16::MAX as usize]));
        assert!(matches!(packet.encode_stream_frame(), Err(ProtocolError::FrameTooLarge(_))));
    }

    #[test]
    fn malformed_headers_are_rejected() {
        assert_eq!(Packet::decode(Bytes::from_static(&[MAGIC])), Err(ProtocolError::PacketTooShort(1)));
        assert_eq!(Packet::decode(Bytes::from_static(&[0, VERSION, 3, 0])), Err(ProtocolError::InvalidMagic(0)));
        assert_eq!(Packet::decode(Bytes::from_static(&[MAGIC, VERSION, 0xff, 0])), Err(ProtocolError::UnknownMessageType(0xff)));
    }

    #[test]
    fn version_mismatch_is_rejected() {
        let mut raw = vec![MAGIC, VERSION, 0x03, 0];
        assert!(Packet::decode(Bytes::from(raw.clone())).is_ok());
        raw[1] = 0x02;
        assert_eq!(Packet::decode(Bytes::from(raw)), Err(ProtocolError::UnsupportedVersion(0x02)));
    }

    #[test]
    fn handshake_models_are_json_compatible() {
        let request = HandshakeRequest {
            username: "player".into(),
            password: "secret".into(),
            requested_ip: Some(Ipv4Addr::new(192, 168, 2, 5)),
            client_name: "player".into(),
            transports: vec![TransportKind::Udp, TransportKind::Tcp],
        };
        let json = serde_json::to_string(&request).unwrap();
        assert_eq!(serde_json::from_str::<HandshakeRequest>(&json).unwrap(), request);
    }
}
