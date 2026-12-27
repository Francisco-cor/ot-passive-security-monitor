//! Zero-copy BACnet/IP (BVLC + NPDU + APDU) decoder on UDP port 47808 (HVAC / BMS).

use ot_proto_modbus::Operation;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// BACnet APDU PDU type (upper nibble of first APDU byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BacnetApduType {
    ConfirmedRequest,
    UnconfirmedRequest,
    SimpleAck,
    ComplexAck,
    SegmentAck,
    Error,
    Reject,
    Abort,
    Unknown(u8),
}

impl BacnetApduType {
    pub const fn from_nibble(n: u8) -> Self {
        match n {
            0 => Self::ConfirmedRequest,
            1 => Self::UnconfirmedRequest,
            2 => Self::SimpleAck,
            3 => Self::ComplexAck,
            4 => Self::SegmentAck,
            5 => Self::Error,
            6 => Self::Reject,
            7 => Self::Abort,
            other => Self::Unknown(other),
        }
    }
}

/// Security-relevant BACnet confirmed and unconfirmed services.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BacnetService {
    // Confirmed services
    ReadProperty,
    ReadPropertyMultiple,
    WriteProperty,
    WritePropertyMultiple,
    DeviceCommunicationControl,
    ReinitializeDevice,
    // Unconfirmed services
    IAm,
    WhoIs,
    WhoHas,
    Unknown(u8),
}

impl BacnetService {
    pub const fn from_confirmed(code: u8) -> Self {
        match code {
            12 => Self::ReadProperty,
            14 => Self::ReadPropertyMultiple,
            15 => Self::WriteProperty,
            16 => Self::WritePropertyMultiple,
            17 => Self::DeviceCommunicationControl,
            20 => Self::ReinitializeDevice,
            other => Self::Unknown(other),
        }
    }

    pub const fn from_unconfirmed(code: u8) -> Self {
        match code {
            0 => Self::IAm,
            7 => Self::WhoHas,
            8 => Self::WhoIs,
            other => Self::Unknown(other),
        }
    }

    pub const fn operation(self) -> Operation {
        match self {
            Self::ReadProperty | Self::ReadPropertyMultiple => Operation::Read,
            Self::WriteProperty
            | Self::WritePropertyMultiple
            | Self::DeviceCommunicationControl
            | Self::ReinitializeDevice => Operation::Write,
            Self::IAm | Self::WhoIs | Self::WhoHas => Operation::Diag,
            Self::Unknown(_) => Operation::Other,
        }
    }

    pub const fn attack_technique(self) -> Option<&'static str> {
        match self {
            Self::ReinitializeDevice => Some("T0816"),
            Self::DeviceCommunicationControl => Some("T0813"),
            Self::WriteProperty | Self::WritePropertyMultiple => Some("T0836"),
            Self::WhoIs | Self::WhoHas => Some("T0846"),
            _ => None,
        }
    }
}

/// Zero-copy parsed BACnet/IP frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BacnetFrame<'a> {
    pub bvlc_function: u8,
    pub bvlc_length: u16,
    pub npdu_version: u8,
    pub apdu_type: Option<BacnetApduType>,
    pub service: Option<BacnetService>,
    pub apdu_bytes: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BacnetError {
    #[error("truncated BACnet/IP packet")]
    Truncated,
    #[error("invalid BVLC type 0x{0:02X} (expected 0x81)")]
    InvalidBvlcType(u8),
    #[error("invalid BVLC length {0}")]
    InvalidBvlcLength(u16),
    #[error("unsupported NPDU version {0}")]
    InvalidNpduVersion(u8),
}

/// Parse a BACnet/IP UDP datagram (BVLC + NPDU + APDU) zero-copy.
pub fn parse_bacnet_ip(input: &[u8]) -> Result<BacnetFrame<'_>, BacnetError> {
    if input.len() < 6 {
        return Err(BacnetError::Truncated);
    }
    if input[0] != 0x81 {
        return Err(BacnetError::InvalidBvlcType(input[0]));
    }
    let bvlc_function = input[1];
    let bvlc_length = u16::from_be_bytes([input[2], input[3]]);
    if (bvlc_length as usize) < 6 || (bvlc_length as usize) > input.len() {
        return Err(BacnetError::InvalidBvlcLength(bvlc_length));
    }
    // Forwarded-NPDU (0x04) adds 6 bytes of originating IPv4 + port after the 4B BVLC header
    let npdu_offset = if bvlc_function == 0x04 {
        10usize
    } else {
        4usize
    };
    if npdu_offset + 2 > bvlc_length as usize {
        return Err(BacnetError::Truncated);
    }

    let npdu = &input[npdu_offset..bvlc_length as usize];
    let npdu_version = npdu[0];
    if npdu_version != 0x01 {
        return Err(BacnetError::InvalidNpduVersion(npdu_version));
    }
    let control = npdu[1];
    // Bit 7 set = network layer message (no APDU)
    if control & 0x80 != 0 {
        return Ok(BacnetFrame {
            bvlc_function,
            bvlc_length,
            npdu_version,
            apdu_type: None,
            service: None,
            apdu_bytes: &[],
        });
    }

    let mut pos = 2usize;
    // Bit 5: destination specifier (DNET:2, DLEN:1, DADR:DLEN)
    if control & 0x20 != 0 {
        if pos + 3 > npdu.len() {
            return Err(BacnetError::Truncated);
        }
        let dlen = usize::from(npdu[pos + 2]);
        pos += 3 + dlen;
    }
    // Bit 3: source specifier (SNET:2, SLEN:1, SADR:SLEN)
    if control & 0x08 != 0 {
        if pos + 3 > npdu.len() {
            return Err(BacnetError::Truncated);
        }
        let slen = usize::from(npdu[pos + 2]);
        pos += 3 + slen;
    }
    // Hop count present when bit 5 is set
    if control & 0x20 != 0 {
        pos += 1;
    }
    if pos > npdu.len() {
        return Err(BacnetError::Truncated);
    }

    let apdu = &npdu[pos..];
    if apdu.is_empty() {
        return Ok(BacnetFrame {
            bvlc_function,
            bvlc_length,
            npdu_version,
            apdu_type: None,
            service: None,
            apdu_bytes: apdu,
        });
    }

    let apdu_type = BacnetApduType::from_nibble(apdu[0] >> 4);
    let service = match apdu_type {
        BacnetApduType::ConfirmedRequest => {
            let segmented = (apdu[0] & 0x08) != 0;
            let svc_idx = if segmented { 5 } else { 3 };
            apdu.get(svc_idx)
                .copied()
                .map(BacnetService::from_confirmed)
        }
        BacnetApduType::UnconfirmedRequest => {
            apdu.get(1).copied().map(BacnetService::from_unconfirmed)
        }
        _ => None,
    };

    Ok(BacnetFrame {
        bvlc_function,
        bvlc_length,
        npdu_version,
        apdu_type: Some(apdu_type),
        service,
        apdu_bytes: apdu,
    })
}

/// Encode a BACnet/IP Unicast ConfirmedRequest packet for tests/fixtures.
pub fn encode_bacnet_confirmed(invoke_id: u8, service_choice: u8, payload: &[u8]) -> Vec<u8> {
    let mut apdu = Vec::with_capacity(4 + payload.len());
    apdu.push(0x00); // Confirmed-Request, unsegmented
    apdu.push(0x05); // max segments / max APDU
    apdu.push(invoke_id);
    apdu.push(service_choice);
    apdu.extend_from_slice(payload);

    let npdu = [0x01u8, 0x04]; // version 1, expecting reply
    let bvlc_len = (4 + npdu.len() + apdu.len()) as u16;
    let mut out = Vec::with_capacity(bvlc_len as usize);
    out.extend_from_slice(&[0x81, 0x0A]); // Original-Unicast-NPDU
    out.extend_from_slice(&bvlc_len.to_be_bytes());
    out.extend_from_slice(&npdu);
    out.extend_from_slice(&apdu);
    out
}
