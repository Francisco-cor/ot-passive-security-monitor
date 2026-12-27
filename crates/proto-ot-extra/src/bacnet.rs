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

/// BACnet/IPv4 BVLC function codes (ASHRAE 135 Annex J, Table J-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BacnetBvlcFunction {
    WriteBroadcastDistributionTable,
    ForwardedNpdu,
    RegisterForeignDevice,
    DistributeBroadcastToNetwork,
    OriginalUnicastNpdu,
    OriginalBroadcastNpdu,
    Other(u8),
}

impl BacnetBvlcFunction {
    pub const fn from_byte(b: u8) -> Self {
        match b {
            0x01 => Self::WriteBroadcastDistributionTable,
            0x04 => Self::ForwardedNpdu,
            0x05 => Self::RegisterForeignDevice,
            0x09 => Self::DistributeBroadcastToNetwork,
            0x0A => Self::OriginalUnicastNpdu,
            0x0B => Self::OriginalBroadcastNpdu,
            other => Self::Other(other),
        }
    }

    /// True for BBMD management functions that can hijack or expose BACnet/IP broadcasts.
    pub const fn is_bbmd_security_event(self) -> bool {
        matches!(
            self,
            Self::WriteBroadcastDistributionTable | Self::RegisterForeignDevice
        )
    }

    pub const fn attack_technique(self) -> Option<&'static str> {
        match self {
            Self::WriteBroadcastDistributionTable => Some("T0830"),
            Self::RegisterForeignDevice => Some("T0846"),
            _ => None,
        }
    }
}

/// Zero-copy parsed BACnet/IP frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BacnetFrame<'a> {
    pub bvlc_function: u8,
    pub bvlc_kind: BacnetBvlcFunction,
    pub bvlc_length: u16,
    pub npdu_version: u8,
    pub apdu_type: Option<BacnetApduType>,
    pub service: Option<BacnetService>,
    /// Optional ASHRAE 135 Command Priority (`1..=16`) extracted from `WriteProperty` (`0x0F`) or `WritePropertyMultiple` (`0x10`).
    /// Priority `1` (Manual Life Safety) and `2` (Automatic Life Safety) override Priority `8` Manual Operator.
    pub write_priority: Option<u8>,
    /// True when `WriteProperty` writes ASN.1 `NULL` (`0x3E 0x00 0x3F`) to relinquish a latched priority slot.
    pub is_relinquish_null: bool,
    /// Originating IPv4 address carried inside `BVLC Forwarded-NPDU (0x04)` headers.
    pub forwarded_origin_ip: Option<std::net::Ipv4Addr>,
    pub apdu_bytes: &'a [u8],
}

impl BacnetFrame<'_> {
    /// Returns `true` when a non-NULL `WriteProperty`/`WritePropertyMultiple` latches Life Safety priority (`1` or `2`).
    pub const fn is_life_safety_override(&self) -> bool {
        matches!(self.write_priority, Some(1 | 2)) && !self.is_relinquish_null
    }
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
    if input.len() < 4 {
        return Err(BacnetError::Truncated);
    }
    if input[0] != 0x81 {
        return Err(BacnetError::InvalidBvlcType(input[0]));
    }
    let bvlc_function = input[1];
    let bvlc_kind = BacnetBvlcFunction::from_byte(bvlc_function);
    let bvlc_length = u16::from_be_bytes([input[2], input[3]]);
    if (bvlc_length as usize) < 4 || (bvlc_length as usize) > input.len() {
        return Err(BacnetError::InvalidBvlcLength(bvlc_length));
    }

    // BVLC management frames without an NPDU (BBMD Write-BDT 0x01, Read-BDT 0x02, Register-Foreign-Device 0x05, Read-FDT 0x06, etc.)
    if matches!(bvlc_function, 0x00..=0x03 | 0x05..=0x08) {
        return Ok(BacnetFrame {
            bvlc_function,
            bvlc_kind,
            bvlc_length,
            npdu_version: 0,
            apdu_type: None,
            service: None,
            write_priority: None,
            is_relinquish_null: false,
            forwarded_origin_ip: None,
            apdu_bytes: &input[4..bvlc_length as usize],
        });
    }

    if (bvlc_length as usize) < 6 {
        return Err(BacnetError::InvalidBvlcLength(bvlc_length));
    }
    // Forwarded-NPDU (0x04) adds 6 bytes of originating IPv4 + port after the 4B BVLC header
    let (npdu_offset, forwarded_origin_ip) = if bvlc_function == 0x04 {
        if (bvlc_length as usize) < 12 {
            return Err(BacnetError::Truncated);
        }
        (
            10usize,
            Some(std::net::Ipv4Addr::new(
                input[4], input[5], input[6], input[7],
            )),
        )
    } else {
        (4usize, None)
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
            bvlc_kind,
            bvlc_length,
            npdu_version,
            apdu_type: None,
            service: None,
            write_priority: None,
            is_relinquish_null: false,
            forwarded_origin_ip,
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
            bvlc_kind,
            bvlc_length,
            npdu_version,
            apdu_type: None,
            service: None,
            write_priority: None,
            is_relinquish_null: false,
            forwarded_origin_ip,
            apdu_bytes: apdu,
        });
    }

    let apdu_type = BacnetApduType::from_nibble(apdu[0] >> 4);
    let mut svc_params: &[u8] = &[];
    let service = match apdu_type {
        BacnetApduType::ConfirmedRequest => {
            let segmented = (apdu[0] & 0x08) != 0;
            let svc_idx = if segmented { 5 } else { 3 };
            if apdu.len() > svc_idx + 1 {
                svc_params = &apdu[svc_idx + 1..];
            }
            apdu.get(svc_idx)
                .copied()
                .map(BacnetService::from_confirmed)
        }
        BacnetApduType::UnconfirmedRequest => {
            apdu.get(1).copied().map(BacnetService::from_unconfirmed)
        }
        _ => None,
    };

    let (write_priority, is_relinquish_null) = match service {
        Some(BacnetService::WriteProperty) => extract_write_property_meta(svc_params),
        Some(BacnetService::WritePropertyMultiple) => (
            extract_write_property_multiple_min_priority(svc_params),
            false,
        ),
        _ => (None, false),
    };

    Ok(BacnetFrame {
        bvlc_function,
        bvlc_kind,
        bvlc_length,
        npdu_version,
        apdu_type: Some(apdu_type),
        service,
        write_priority,
        is_relinquish_null,
        forwarded_origin_ip,
        apdu_bytes: apdu,
    })
}

/// Zero-copy ASN.1 walk of BACnet `WriteProperty` (`0x0F`) parameters to extract optional
/// Context Tag 4 (`0x49 <priority>` where `priority` is `1..=16`) and detect NULL relinquish (`0x3E 0x00 0x3F`).
fn extract_write_property_meta(params: &[u8]) -> (Option<u8>, bool) {
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut is_relinquish_null = false;
    let mut priority = None;

    while i < params.len() {
        let tag = params[i];
        let tag_num = tag >> 4;
        let is_ctx = (tag & 0x08) != 0;
        let lvt = tag & 0x07;

        // Context opening tag (lvt == 6)
        if is_ctx && lvt == 6 {
            // Detect [3] propertyValue = NULL (`0x3E 0x00 0x3F`)
            if depth == 0
                && tag_num == 3
                && params.get(i + 1) == Some(&0x00)
                && params.get(i + 2) == Some(&0x3F)
            {
                is_relinquish_null = true;
            }
            depth = depth.saturating_add(1);
            i += 1;
            continue;
        }
        // Context closing tag (lvt == 7)
        if is_ctx && lvt == 7 {
            depth = depth.saturating_sub(1);
            i += 1;
            continue;
        }

        // Top-level Context Tag 4, length 1 (`0x49 <priority>`)
        if depth == 0 && is_ctx && tag_num == 4 && lvt == 1 {
            if let Some(&p) = params.get(i + 1)
                && (1..=16).contains(&p)
            {
                priority = Some(p);
            }
            break;
        }

        // Advance past tag + optional extended tag + value length
        i += 1;
        if tag_num == 15 {
            i += 1;
        }
        let val_len = if lvt < 5 {
            usize::from(lvt)
        } else if lvt == 5 {
            let Some(&ext) = params.get(i) else {
                break;
            };
            i += 1;
            if ext < 254 {
                usize::from(ext)
            } else if ext == 254 {
                let (Some(&hi), Some(&lo)) = (params.get(i), params.get(i + 1)) else {
                    break;
                };
                i += 2;
                usize::from(u16::from_be_bytes([hi, lo]))
            } else {
                break;
            }
        } else {
            0
        };
        let Some(next) = i.checked_add(val_len) else {
            break;
        };
        i = next;
    }
    (priority, is_relinquish_null)
}

/// Extract minimum (most urgent) priority encoded via Context Tag `[3]` (`0x39 <p>`)
/// inside `WritePropertyMultiple` (`0x10`) property value lists (depth 1).
fn extract_write_property_multiple_min_priority(params: &[u8]) -> Option<u8> {
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut min_prio: Option<u8> = None;

    while i < params.len() {
        let tag = params[i];
        let tag_num = tag >> 4;
        let is_ctx = (tag & 0x08) != 0;
        let lvt = tag & 0x07;

        if is_ctx && lvt == 6 {
            depth = depth.saturating_add(1);
            i += 1;
            continue;
        }
        if is_ctx && lvt == 7 {
            depth = depth.saturating_sub(1);
            i += 1;
            continue;
        }
        // Inside listOfProperties ([1] opening tag -> depth == 1), priority is Context Tag [3] (`0x39 <p>`)
        if depth == 1 && is_ctx && tag_num == 3 && lvt == 1 {
            if let Some(&p) = params.get(i + 1)
                && (1..=16).contains(&p)
            {
                min_prio = Some(min_prio.map_or(p, |cur| cur.min(p)));
            }
            i += 2;
            continue;
        }

        i += 1;
        if tag_num == 15 {
            i += 1;
        }
        let val_len = if lvt < 5 {
            usize::from(lvt)
        } else if lvt == 5 {
            let Some(&ext) = params.get(i) else {
                break;
            };
            i += 1;
            if ext < 254 {
                usize::from(ext)
            } else {
                break;
            }
        } else {
            0
        };
        let Some(next) = i.checked_add(val_len) else {
            break;
        };
        i = next;
    }
    min_prio
}

/// Encode a BACnet/IP `WriteProperty (0x0F)` packet with optional Command Priority (`1..=16`).
pub fn encode_bacnet_write_property(
    invoke_id: u8,
    object_id: u32,
    property_id: u8,
    app_value: &[u8],
    priority: Option<u8>,
) -> Vec<u8> {
    let mut params = Vec::with_capacity(16 + app_value.len());
    params.push(0x0C); // [0] objectIdentifier (len 4)
    params.extend_from_slice(&object_id.to_be_bytes());
    params.push(0x19); // [1] propertyIdentifier (len 1)
    params.push(property_id);
    params.push(0x3E); // [3] opening tag
    params.extend_from_slice(app_value);
    params.push(0x3F); // [3] closing tag
    if let Some(p) = priority {
        params.push(0x49); // [4] priority (len 1)
        params.push(p);
    }
    encode_bacnet_confirmed(invoke_id, 0x0F, &params)
}

/// Encode a BACnet/IP BVLC `Write-Broadcast-Distribution-Table` (`0x01`) packet (BBMD hijack).
pub fn encode_bacnet_write_bdt(entries: &[([u8; 4], u16, [u8; 4])]) -> Vec<u8> {
    let len = (4 + entries.len() * 10) as u16;
    let mut out = Vec::with_capacity(len as usize);
    out.extend_from_slice(&[0x81, 0x01]);
    out.extend_from_slice(&len.to_be_bytes());
    for &(ip, port, mask) in entries {
        out.extend_from_slice(&ip);
        out.extend_from_slice(&port.to_be_bytes());
        out.extend_from_slice(&mask);
    }
    out
}

/// Encode a BACnet/IP BVLC `Register-Foreign-Device` (`0x05`) packet.
pub fn encode_bacnet_register_foreign_device(ttl_secs: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(6);
    out.extend_from_slice(&[0x81, 0x05, 0x00, 0x06]);
    out.extend_from_slice(&ttl_secs.to_be_bytes());
    out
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
