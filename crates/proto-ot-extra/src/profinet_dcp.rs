//! Zero-copy PROFINET DCP (Discovery and Basic Configuration Protocol,
//! Ethernet L2 EtherType `0x8892`, IEC 61158-6-10) decoder.
//!
//! Crucial in automotive / discrete manufacturing cells where unauthenticated
//! L2 DCP `Set` commands (`IPParameter`, `NameOfStation`, `FactoryReset`,
//! `ResetToFactory`) can instantly knock robots, weld controllers, and IO-Devices
//! offline without touching IP/TCP.

use ot_proto_modbus::Operation;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// PROFINET DCP Ethernet EtherType (`0x8892`).
pub const PROFINET_ETHERTYPE: u16 = 0x8892;

/// Multicast MAC for DCP-Identify requests (`01:0E:CF:00:00:00`).
pub const PROFINET_DCP_IDENTIFY_MAC: [u8; 6] = [0x01, 0x0E, 0xCF, 0x00, 0x00, 0x00];

/// Multicast MAC for DCP-Hello device boot announcements (`01:0E:CF:00:00:01`).
pub const PROFINET_DCP_HELLO_MAC: [u8; 6] = [0x01, 0x0E, 0xCF, 0x00, 0x00, 0x01];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfinetDcpService {
    Get,
    Set,
    Identify,
    Hello,
    Unknown(u8),
}

impl ProfinetDcpService {
    pub const fn from_id(id: u8) -> Self {
        match id {
            0x03 => Self::Get,
            0x04 => Self::Set,
            0x05 => Self::Identify,
            0x06 => Self::Hello,
            other => Self::Unknown(other),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfinetDcpServiceType {
    Request,
    ResponseSuccess,
    ResponseNotSupported,
    Unknown(u8),
}

impl ProfinetDcpServiceType {
    pub const fn from_byte(b: u8) -> Self {
        match b {
            0x00 => Self::Request,
            0x01 => Self::ResponseSuccess,
            0x05 => Self::ResponseNotSupported,
            other => Self::Unknown(other),
        }
    }
}

/// High-level security action decoded from PROFINET DCP blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfinetDcpAction {
    /// `Identify All` (`0xFF/0xFF`) active L2 device sweep (`T0846`).
    IdentifyAll,
    /// `Set IP/IPParameter` (`0x01/0x02`) reconfiguring controller IP (`T0836`).
    SetIpParameter,
    /// `Set DeviceProperties/NameOfStation` (`0x02/0x02`) breaking IO-Controller AR (`T0836`/`T0813`).
    SetNameOfStation,
    /// `Set Control/FactoryReset` (`0x05/0x05`, PN <= v2.2) wiping device config (`T0816`).
    FactoryReset,
    /// `Set Control/ResetToFactory` (`0x05/0x06`, PN v2.3+) with 2-byte `BlockQualifier` (`T0816`).
    ResetToFactory { qualifier: u16 },
    /// `Control/Response` (`0x05/0x04`) — benign acknowledgment block (NOT a reset!).
    ControlResponse,
    /// `Hello` (`0xFEFC` / `ServiceID=0x06`) — normal device boot / Fast Startup announcement.
    HelloAnnouncement,
    /// Benign or unclassified DCP operation (`Get`, `Identify Response`, `Control Start/Stop`).
    Other,
}

impl ProfinetDcpAction {
    pub const fn operation(self) -> Operation {
        match self {
            Self::SetIpParameter
            | Self::SetNameOfStation
            | Self::FactoryReset
            | Self::ResetToFactory { .. } => Operation::Write,
            Self::IdentifyAll | Self::HelloAnnouncement => Operation::Diag,
            Self::ControlResponse | Self::Other => Operation::Read,
        }
    }

    pub const fn attack_technique(self) -> Option<&'static str> {
        match self {
            Self::IdentifyAll => Some("T0846"),
            Self::SetIpParameter | Self::SetNameOfStation => Some("T0836"),
            Self::FactoryReset | Self::ResetToFactory { .. } => Some("T0816"),
            Self::ControlResponse | Self::HelloAnnouncement | Self::Other => None,
        }
    }

    pub const fn is_critical(self) -> bool {
        matches!(self, Self::FactoryReset | Self::ResetToFactory { .. })
    }
}

/// Zero-copy parsed PROFINET DCP L2 frame (payload after EtherType `0x8892`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfinetDcpFrame<'a> {
    pub frame_id: u16,
    pub service: ProfinetDcpService,
    pub service_type: ProfinetDcpServiceType,
    pub xid: u32,
    pub dcp_data_length: u16,
    pub action: ProfinetDcpAction,
    pub blocks_raw: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProfinetDcpError {
    #[error("truncated PROFINET DCP frame")]
    Truncated,
    #[error("not a PROFINET DCP FrameID (0x{0:04X})")]
    NotDcpFrameId(u16),
    #[error("DCPDataLength {0} exceeds payload")]
    InvalidDataLength(u16),
}

/// Parse a PROFINET DCP L2 payload (bytes immediately following EtherType `0x8892`).
pub fn parse_profinet_dcp(input: &[u8]) -> Result<ProfinetDcpFrame<'_>, ProfinetDcpError> {
    if input.len() < 12 {
        return Err(ProfinetDcpError::Truncated);
    }
    let frame_id = u16::from_be_bytes([input[0], input[1]]);
    if !matches!(frame_id, 0xFEFC..=0xFEFF) {
        return Err(ProfinetDcpError::NotDcpFrameId(frame_id));
    }
    let service = ProfinetDcpService::from_id(input[2]);
    let service_type = ProfinetDcpServiceType::from_byte(input[3]);
    let xid = u32::from_be_bytes([input[4], input[5], input[6], input[7]]);
    let dcp_data_length = u16::from_be_bytes([input[10], input[11]]);
    let data_end = 12usize.saturating_add(usize::from(dcp_data_length));
    if data_end > input.len() {
        return Err(ProfinetDcpError::InvalidDataLength(dcp_data_length));
    }
    let blocks_raw = &input[12..data_end];

    let action = if service == ProfinetDcpService::Hello || frame_id == 0xFEFC {
        ProfinetDcpAction::HelloAnnouncement
    } else if service_type != ProfinetDcpServiceType::Request {
        // Responses (including Control/Response 0x05/0x04) are never classified as attacks
        if blocks_raw.len() >= 2 && blocks_raw[0] == 0x05 && blocks_raw[1] == 0x04 {
            ProfinetDcpAction::ControlResponse
        } else {
            ProfinetDcpAction::Other
        }
    } else {
        classify_request_blocks(service, blocks_raw)
    };

    Ok(ProfinetDcpFrame {
        frame_id,
        service,
        service_type,
        xid,
        dcp_data_length,
        action,
        blocks_raw,
    })
}

fn classify_request_blocks(service: ProfinetDcpService, blocks: &[u8]) -> ProfinetDcpAction {
    let mut pos = 0usize;
    let mut best = ProfinetDcpAction::Other;

    while pos + 4 <= blocks.len() {
        let opt = blocks[pos];
        let sub = blocks[pos + 1];
        let blen = usize::from(u16::from_be_bytes([blocks[pos + 2], blocks[pos + 3]]));
        let val_start = pos + 4;
        let val_end = val_start.saturating_add(blen);
        if val_end > blocks.len() {
            break;
        }
        let val = &blocks[val_start..val_end];

        match (service, opt, sub) {
            (ProfinetDcpService::Set, 0x05, 0x05) => {
                return ProfinetDcpAction::FactoryReset;
            }
            (ProfinetDcpService::Set, 0x05, 0x06) => {
                let qualifier = if val.len() >= 2 {
                    u16::from_be_bytes([val[0], val[1]])
                } else {
                    0
                };
                return ProfinetDcpAction::ResetToFactory { qualifier };
            }
            (ProfinetDcpService::Set, 0x02, 0x02) => {
                best = ProfinetDcpAction::SetNameOfStation;
            }
            (ProfinetDcpService::Set, 0x01, 0x02) if best == ProfinetDcpAction::Other => {
                best = ProfinetDcpAction::SetIpParameter;
            }
            (ProfinetDcpService::Identify, 0xFF, 0xFF) if best == ProfinetDcpAction::Other => {
                best = ProfinetDcpAction::IdentifyAll;
            }
            _ => {}
        }

        // Odd block lengths carry 1 padding byte (except possibly the final block)
        let pad = usize::from(blen % 2 == 1 && val_end < blocks.len());
        pos = val_end + pad;
    }

    best
}

/// Encode a PROFINET DCP L2 payload (bytes after EtherType `0x8892`) for fixtures/tests.
pub fn encode_profinet_dcp(
    frame_id: u16,
    service_id: u8,
    service_type: u8,
    xid: u32,
    blocks: &[(u8, u8, &[u8])],
) -> Vec<u8> {
    let mut blk_bytes = Vec::new();
    for (idx, &(opt, sub, data)) in blocks.iter().enumerate() {
        blk_bytes.push(opt);
        blk_bytes.push(sub);
        blk_bytes.extend_from_slice(&(data.len() as u16).to_be_bytes());
        blk_bytes.extend_from_slice(data);
        if data.len() % 2 == 1 && idx + 1 < blocks.len() {
            blk_bytes.push(0x00);
        }
    }

    let mut out = Vec::with_capacity(12 + blk_bytes.len());
    out.extend_from_slice(&frame_id.to_be_bytes());
    out.push(service_id);
    out.push(service_type);
    out.extend_from_slice(&xid.to_be_bytes());
    out.extend_from_slice(&0x0001u16.to_be_bytes()); // ResponseDelayFactor
    out.extend_from_slice(&(blk_bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(&blk_bytes);
    out
}
