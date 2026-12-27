//! Zero-copy Rockwell / Allen-Bradley EtherNet/IP + CIP decoder (TCP port 44818).

use ot_proto_modbus::Operation;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// EtherNet/IP Encapsulation Commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnipCommand {
    ListServices,
    ListIdentity,
    ListInterfaces,
    RegisterSession,
    UnRegisterSession,
    SendRrData,
    SendUnitData,
    Unknown(u16),
}

impl EnipCommand {
    pub const fn from_u16(v: u16) -> Self {
        match v {
            0x0004 => Self::ListServices,
            0x0063 => Self::ListIdentity,
            0x0064 => Self::ListInterfaces,
            0x0065 => Self::RegisterSession,
            0x0066 => Self::UnRegisterSession,
            0x006F => Self::SendRrData,
            0x0070 => Self::SendUnitData,
            other => Self::Unknown(other),
        }
    }
}

/// Common Industrial Protocol (CIP) service codes embedded in `SendRRData` / `SendUnitData`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CipService {
    GetAttributesAll,
    SetAttributesAll,
    Reset,
    Start,
    Stop,
    GetAttributeSingle,
    SetAttributeSingle,
    ReadTag,
    WriteTag,
    ReadModifyWriteTag,
    ForwardOpen,
    ForwardClose,
    Unknown(u8),
}

impl CipService {
    pub const fn from_u8(v: u8) -> Self {
        match v & 0x7F {
            0x01 => Self::GetAttributesAll,
            0x02 => Self::SetAttributesAll,
            0x05 => Self::Reset,
            0x06 => Self::Start,
            0x07 => Self::Stop,
            0x0E => Self::GetAttributeSingle,
            0x10 => Self::SetAttributeSingle,
            0x4C => Self::ReadTag,
            0x4D => Self::WriteTag,
            0x4E => Self::ReadModifyWriteTag,
            0x54 => Self::ForwardOpen,
            0x5B => Self::ForwardClose,
            other => Self::Unknown(other),
        }
    }

    pub const fn operation(self) -> Operation {
        match self {
            Self::GetAttributesAll | Self::GetAttributeSingle | Self::ReadTag => Operation::Read,
            Self::SetAttributesAll
            | Self::SetAttributeSingle
            | Self::WriteTag
            | Self::ReadModifyWriteTag
            | Self::Reset
            | Self::Start
            | Self::Stop => Operation::Write,
            Self::ForwardOpen | Self::ForwardClose => Operation::Diag,
            Self::Unknown(_) => Operation::Other,
        }
    }

    pub const fn attack_technique(self) -> Option<&'static str> {
        match self {
            Self::Reset | Self::Stop => Some("T0816"),
            Self::WriteTag
            | Self::ReadModifyWriteTag
            | Self::SetAttributeSingle
            | Self::SetAttributesAll => Some("T0836"),
            _ => None,
        }
    }
}

/// Zero-copy parsed EtherNet/IP encapsulation frame with optional decoded CIP service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnipFrame<'a> {
    pub command: EnipCommand,
    pub length: u16,
    pub session_handle: u32,
    pub status: u32,
    pub cip_service: Option<CipService>,
    pub cip_is_response: bool,
    pub data: &'a [u8],
}

impl EnipFrame<'_> {
    pub const fn operation(&self) -> Operation {
        if let Some(svc) = self.cip_service {
            return svc.operation();
        }
        match self.command {
            EnipCommand::ListIdentity
            | EnipCommand::ListServices
            | EnipCommand::ListInterfaces
            | EnipCommand::RegisterSession
            | EnipCommand::UnRegisterSession => Operation::Diag,
            _ => Operation::Other,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EnipError {
    #[error("truncated EtherNet/IP encapsulation header (need 24 bytes)")]
    TruncatedHeader,
    #[error("EtherNet/IP payload length {declared} exceeds input {actual}")]
    TruncatedPayload { declared: usize, actual: usize },
}

/// Parse an EtherNet/IP TCP encapsulation packet zero-copy, extracting CIP service from CPF items.
pub fn parse_enip(input: &[u8]) -> Result<EnipFrame<'_>, EnipError> {
    if input.len() < 24 {
        return Err(EnipError::TruncatedHeader);
    }
    let command = EnipCommand::from_u16(u16::from_le_bytes([input[0], input[1]]));
    let length = u16::from_le_bytes([input[2], input[3]]);
    let session_handle = u32::from_le_bytes([input[4], input[5], input[6], input[7]]);
    let status = u32::from_le_bytes([input[8], input[9], input[10], input[11]]);
    let declared = usize::from(length);
    if input.len() < 24 + declared {
        return Err(EnipError::TruncatedPayload {
            declared,
            actual: input.len().saturating_sub(24),
        });
    }
    let data = &input[24..24 + declared];

    let mut cip_service = None;
    let mut cip_is_response = false;
    if matches!(command, EnipCommand::SendRrData | EnipCommand::SendUnitData) && data.len() >= 8 {
        // 4B interface handle + 2B timeout + 2B CPF item count
        let item_count = u16::from_le_bytes([data[6], data[7]]);
        let mut pos = 8usize;
        for _ in 0..item_count {
            if pos + 4 > data.len() {
                break;
            }
            let type_id = u16::from_le_bytes([data[pos], data[pos + 1]]);
            let item_len = usize::from(u16::from_le_bytes([data[pos + 2], data[pos + 3]]));
            pos += 4;
            if pos + item_len > data.len() {
                break;
            }
            let item_data = &data[pos..pos + item_len];
            // 0x00B2 = Unconnected Data Item, 0x00B1 = Connected Data Item (starts with 2B seq)
            if type_id == 0x00B2 && !item_data.is_empty() {
                cip_is_response = item_data[0] & 0x80 != 0;
                cip_service = Some(CipService::from_u8(item_data[0]));
                break;
            } else if type_id == 0x00B1 && item_data.len() >= 3 {
                cip_is_response = item_data[2] & 0x80 != 0;
                cip_service = Some(CipService::from_u8(item_data[2]));
                break;
            }
            pos += item_len;
        }
    }

    Ok(EnipFrame {
        command,
        length,
        session_handle,
        status,
        cip_service,
        cip_is_response,
        data,
    })
}

/// Encode an EtherNet/IP `SendRRData` carrying an Unconnected CIP service for tests/fixtures.
pub fn encode_enip_send_rr_cip(session_handle: u32, cip_payload: &[u8]) -> Vec<u8> {
    let mut data = Vec::with_capacity(16 + cip_payload.len());
    data.extend_from_slice(&0u32.to_le_bytes()); // interface handle
    data.extend_from_slice(&0u16.to_le_bytes()); // timeout
    data.extend_from_slice(&2u16.to_le_bytes()); // 2 CPF items
    // Item 1: Null Address Item (0x0000, len=0)
    data.extend_from_slice(&0x0000u16.to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    // Item 2: Unconnected Data Item (0x00B2)
    data.extend_from_slice(&0x00B2u16.to_le_bytes());
    data.extend_from_slice(&(cip_payload.len() as u16).to_le_bytes());
    data.extend_from_slice(cip_payload);

    let mut out = Vec::with_capacity(24 + data.len());
    out.extend_from_slice(&0x006Fu16.to_le_bytes()); // SendRRData
    out.extend_from_slice(&(data.len() as u16).to_le_bytes());
    out.extend_from_slice(&session_handle.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // status
    out.extend_from_slice(&[0u8; 8]); // sender context
    out.extend_from_slice(&0u32.to_le_bytes()); // options
    out.extend_from_slice(&data);
    out
}
