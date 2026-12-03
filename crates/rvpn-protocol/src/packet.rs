use bytes::{Buf, Bytes, BytesMut};
use rvpn_core::{PROTOCOL_VERSION, ProtocolVersion, SessionId};
use thiserror::Error;

pub const VERSION: u8 = 4;
pub const HEADER_LEN: usize = 1 + 1 + 4 + 8 + SessionId::LENGTH;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum PacketKind {
    Handshake = 1,
    Data = 2,
    Rekey = 3,
    Close = 4,
    DataTap = 5,
    Keepalive = 6,
    MtuProbe = 7,
    MtuProbeAck = 8,
}

impl TryFrom<u8> for PacketKind {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Handshake),
            2 => Ok(Self::Data),
            3 => Ok(Self::Rekey),
            4 => Ok(Self::Close),
            5 => Ok(Self::DataTap),
            6 => Ok(Self::Keepalive),
            7 => Ok(Self::MtuProbe),
            8 => Ok(Self::MtuProbeAck),
            _ => Err(ProtocolError::UnknownPacketKind(value)),
        }
    }
}

/// Authenticated payload shared by MTU probes and acknowledgements.
/// Probe packets append authenticated padding to reach `datagram_size` on wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MtuProbe {
    pub nonce: u64,
    pub datagram_size: u16,
}

impl MtuProbe {
    pub const ENCODED_LEN: usize = 10;

    pub fn encode(self) -> [u8; Self::ENCODED_LEN] {
        let mut output = [0; Self::ENCODED_LEN];
        output[..8].copy_from_slice(&self.nonce.to_be_bytes());
        output[8..].copy_from_slice(&self.datagram_size.to_be_bytes());
        output
    }

    pub fn decode(input: &[u8]) -> Result<Self, ProtocolError> {
        if input.len() < Self::ENCODED_LEN {
            return Err(ProtocolError::InvalidMtuProbe);
        }
        let nonce = u64::from_be_bytes(
            input[..8]
                .try_into()
                .map_err(|_| ProtocolError::InvalidMtuProbe)?,
        );
        let datagram_size = u16::from_be_bytes(
            input[8..10]
                .try_into()
                .map_err(|_| ProtocolError::InvalidMtuProbe)?,
        );
        if datagram_size == 0 || input[Self::ENCODED_LEN..].iter().any(|byte| *byte != 0) {
            return Err(ProtocolError::InvalidMtuProbe);
        }
        Ok(Self {
            nonce,
            datagram_size,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header {
    pub kind: PacketKind,
    pub key_phase: u32,
    pub sequence: u64,
    pub session_id: SessionId,
}

impl Header {
    pub fn encode(self) -> [u8; HEADER_LEN] {
        let mut bytes = [0; HEADER_LEN];
        bytes[0] = PROTOCOL_VERSION.encoded();
        bytes[1] = self.kind as u8;
        bytes[2..6].copy_from_slice(&self.key_phase.to_be_bytes());
        bytes[6..14].copy_from_slice(&self.sequence.to_be_bytes());
        bytes[14..].copy_from_slice(&self.session_id.into_bytes());
        bytes
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Packet {
    pub header: Header,
    pub payload: Bytes,
}

impl Packet {
    pub fn encode(&self) -> Bytes {
        let mut output = BytesMut::with_capacity(HEADER_LEN + self.payload.len());
        output.extend_from_slice(&self.header.encode());
        output.extend_from_slice(&self.payload);
        output.freeze()
    }

    pub fn decode(mut input: Bytes) -> Result<Self, ProtocolError> {
        if input.remaining() < HEADER_LEN {
            return Err(ProtocolError::TruncatedHeader);
        }
        let version = ProtocolVersion::new(input.get_u8(), PROTOCOL_VERSION.minor_digits());
        if version.encoded() != PROTOCOL_VERSION.encoded() {
            return Err(ProtocolError::UnsupportedVersion(
                version.major,
                version.minor,
            ));
        }
        let kind = PacketKind::try_from(input.get_u8())?;
        let key_phase = input.get_u32();
        let sequence = input.get_u64();
        let mut session_id = [0; SessionId::LENGTH];
        input.copy_to_slice(&mut session_id);
        Ok(Self {
            header: Header {
                kind,
                key_phase,
                sequence,
                session_id: SessionId::new(session_id),
            },
            payload: input,
        })
    }
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum ProtocolError {
    #[error("packet header is truncated")]
    TruncatedHeader,
    #[error("unsupported protocol version {0}.{1}")]
    UnsupportedVersion(u8, u8),
    #[error("unknown packet kind {0}")]
    UnknownPacketKind(u8),
    #[error("invalid handshake message")]
    InvalidHandshake,
    #[error("invalid MTU probe payload")]
    InvalidMtuProbe,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_round_trip_and_header_aad_are_stable() {
        let packet = Packet {
            header: Header {
                kind: PacketKind::Data,
                key_phase: 3,
                sequence: 7,
                session_id: SessionId::new([9; 16]),
            },
            payload: Bytes::from_static(b"payload"),
        };
        assert_eq!(Packet::decode(packet.encode()).unwrap(), packet);
        assert_eq!(packet.header.encode().len(), HEADER_LEN);
    }

    #[test]
    fn rejects_malformed_packet_kind() {
        let mut bytes = Header {
            kind: PacketKind::Data,
            key_phase: 0,
            sequence: 0,
            session_id: SessionId::new([0; 16]),
        }
        .encode();
        bytes[1] = 99;
        assert_eq!(
            Packet::decode(Bytes::copy_from_slice(&bytes)),
            Err(ProtocolError::UnknownPacketKind(99))
        );
    }

    #[test]
    fn mtu_probe_round_trips_and_rejects_nonzero_padding() {
        let probe = MtuProbe {
            nonce: 0x1234_5678_9abc_def0,
            datagram_size: 1280,
        };
        assert_eq!(MtuProbe::decode(&probe.encode()), Ok(probe));

        let mut padded = probe.encode().to_vec();
        padded.extend_from_slice(&[0, 0, 0]);
        assert_eq!(MtuProbe::decode(&padded), Ok(probe));
        padded[10] = 1;
        assert_eq!(
            MtuProbe::decode(&padded),
            Err(ProtocolError::InvalidMtuProbe)
        );
    }

    #[test]
    fn datatap_round_trip() {
        let packet = Packet {
            header: Header {
                kind: PacketKind::DataTap,
                key_phase: 1,
                sequence: 42,
                session_id: SessionId::new([7; 16]),
            },
            payload: Bytes::from_static(b"ethernet-frame"),
        };
        assert_eq!(Packet::decode(packet.encode()).unwrap(), packet);
    }

    #[test]
    fn keepalive_round_trips_like_data() {
        let packet = Packet {
            header: Header {
                kind: PacketKind::Keepalive,
                key_phase: 0,
                sequence: 5,
                session_id: SessionId::new([1; 16]),
            },
            payload: Bytes::new(),
        };
        assert_eq!(Packet::decode(packet.encode()).unwrap(), packet);
    }
}
