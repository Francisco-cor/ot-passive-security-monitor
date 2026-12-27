//! Zero-copy DNP3 over TCP (`TCP/20000`, IEEE 1815-2012) decoder.
//!
//! Validates Data Link Layer start bytes (`0x05 0x64`), `LEN` (`5..=255`),
//! CRC-16/DNP (poly `0xA6BC` reflected, init `0x0000`, xorout `0xFFFF`),
//! Transport Layer (`FIN=bit7`, `FIR=bit6`), and Application Layer
//! (`FIR=bit7`, `FIN=bit6`, Function Code) without heap allocation.

use ot_proto_modbus::Operation;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Compute IEEE 1815 CRC-16/DNP (reflected poly `0xA6BC`, init `0x0000`, xorout `0xFFFF`).
/// Standard check value: `crc16_dnp(b"123456789") == 0xEA82`.
pub fn crc16_dnp(data: &[u8]) -> u16 {
    let mut crc: u16 = 0x0000;
    for &b in data {
        crc ^= u16::from(b);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xA6BC;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

/// Security-relevant IEEE 1815 DNP3 Application Layer function codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Dnp3AppFunction {
    Read,
    Write,
    Select,
    Operate,
    DirectOperate,
    DirectOperateNoAck,
    ColdRestart,
    WarmRestart,
    StopApplication,
    DisableUnsolicited,
    Response,
    UnsolicitedResponse,
    Unknown(u8),
}

impl Dnp3AppFunction {
    pub const fn from_code(code: u8) -> Self {
        match code {
            0x01 => Self::Read,
            0x02 => Self::Write,
            0x03 => Self::Select,
            0x04 => Self::Operate,
            0x05 => Self::DirectOperate,
            0x06 => Self::DirectOperateNoAck,
            0x0D => Self::ColdRestart,
            0x0E => Self::WarmRestart,
            0x12 => Self::StopApplication,
            0x15 => Self::DisableUnsolicited,
            0x81 => Self::Response,
            0x82 => Self::UnsolicitedResponse,
            other => Self::Unknown(other),
        }
    }

    pub const fn operation(self) -> Operation {
        match self {
            Self::Read | Self::Response | Self::UnsolicitedResponse => Operation::Read,
            Self::Write
            | Self::Select
            | Self::Operate
            | Self::DirectOperate
            | Self::DirectOperateNoAck
            | Self::ColdRestart
            | Self::WarmRestart
            | Self::StopApplication
            | Self::DisableUnsolicited => Operation::Write,
            Self::Unknown(_) => Operation::Other,
        }
    }

    pub const fn attack_technique(self) -> Option<&'static str> {
        match self {
            Self::Write => Some("T0836"),
            Self::Select | Self::Operate | Self::DirectOperate | Self::DirectOperateNoAck => {
                Some("T0855")
            }
            Self::ColdRestart | Self::WarmRestart => Some("T0816"),
            Self::StopApplication | Self::DisableUnsolicited => Some("T0813"),
            _ => None,
        }
    }

    pub const fn is_critical_control(self) -> bool {
        matches!(
            self,
            Self::Operate
                | Self::DirectOperate
                | Self::DirectOperateNoAck
                | Self::ColdRestart
                | Self::WarmRestart
                | Self::StopApplication
                | Self::DisableUnsolicited
        )
    }
}

/// Zero-copy parsed DNP3 Data Link + Transport + Application header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dnp3Frame<'a> {
    pub length: u8,
    pub control: u8,
    pub dir_master_to_outstation: bool,
    pub dst_addr: u16,
    pub src_addr: u16,
    pub transport_fir: bool,
    pub transport_fin: bool,
    pub transport_seq: u8,
    pub app_function: Option<Dnp3AppFunction>,
    pub raw_app_fc: Option<u8>,
    pub first_block_payload: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum Dnp3Error {
    #[error("truncated DNP3 frame")]
    Truncated,
    #[error("invalid DNP3 start bytes (expected 0x0564)")]
    InvalidStartBytes,
    #[error("invalid DNP3 length {0} (must be >= 5)")]
    InvalidLength(u8),
    #[error("DNP3 header CRC-16 mismatch")]
    InvalidHeaderCrc,
    #[error("DNP3 user data block CRC-16 mismatch")]
    InvalidDataCrc,
}

/// Parse a DNP3 FT3 frame zero-copy, verifying header CRC-16/DNP and Block 0 CRC-16/DNP.
pub fn parse_dnp3(input: &[u8]) -> Result<Dnp3Frame<'_>, Dnp3Error> {
    if input.len() < 10 {
        return Err(Dnp3Error::Truncated);
    }
    if input[0] != 0x05 || input[1] != 0x64 {
        return Err(Dnp3Error::InvalidStartBytes);
    }
    let length = input[2];
    if length < 5 {
        return Err(Dnp3Error::InvalidLength(length));
    }
    let expected_hdr_crc = crc16_dnp(&input[0..8]);
    let actual_hdr_crc = u16::from_le_bytes([input[8], input[9]]);
    if expected_hdr_crc != actual_hdr_crc {
        return Err(Dnp3Error::InvalidHeaderCrc);
    }

    let control = input[3];
    let dir_master_to_outstation = (control & 0x80) != 0;
    let dst_addr = u16::from_le_bytes([input[4], input[5]]);
    let src_addr = u16::from_le_bytes([input[6], input[7]]);
    let user_data_len = usize::from(length - 5);

    if user_data_len == 0 {
        return Ok(Dnp3Frame {
            length,
            control,
            dir_master_to_outstation,
            dst_addr,
            src_addr,
            transport_fir: false,
            transport_fin: false,
            transport_seq: 0,
            app_function: None,
            raw_app_fc: None,
            first_block_payload: &[],
        });
    }

    // First user-data block (up to 16 bytes) + 2-byte LE CRC-16/DNP
    let block0_len = user_data_len.min(16);
    if input.len() < 10 + block0_len + 2 {
        return Err(Dnp3Error::Truncated);
    }
    let block0 = &input[10..10 + block0_len];
    let expected_b0_crc = crc16_dnp(block0);
    let actual_b0_crc = u16::from_le_bytes([input[10 + block0_len], input[10 + block0_len + 1]]);
    if expected_b0_crc != actual_b0_crc {
        return Err(Dnp3Error::InvalidDataCrc);
    }

    // Transport Layer header (offset 0 of block0): bit 7 = FIN, bit 6 = FIR, bits 5..0 = SEQ
    let th = block0[0];
    let transport_fin = (th & 0x80) != 0;
    let transport_fir = (th & 0x40) != 0;
    let transport_seq = th & 0x3F;

    // Application Layer header is present ONLY when transport FIR == 1 and block0 has >= 3 bytes
    let (app_function, raw_app_fc) = if transport_fir && block0.len() >= 3 {
        let fc = block0[2];
        (Some(Dnp3AppFunction::from_code(fc)), Some(fc))
    } else {
        (None, None)
    };

    Ok(Dnp3Frame {
        length,
        control,
        dir_master_to_outstation,
        dst_addr,
        src_addr,
        transport_fir,
        transport_fin,
        transport_seq,
        app_function,
        raw_app_fc,
        first_block_payload: block0,
    })
}

/// Encode a single-fragment DNP3 master-to-outstation request frame with valid CRC-16/DNP.
pub fn encode_dnp3_request(src: u16, dst: u16, app_fc: u8, objects: &[u8]) -> Vec<u8> {
    // User data = Transport (FIN|FIR|0 = 0xC0) + AppCtrl (FIR|FIN|0 = 0xC0) + AppFC + objects
    let mut user = Vec::with_capacity(3 + objects.len());
    user.push(0xC0); // Transport: FIN=1, FIR=1, SEQ=0
    user.push(0xC0); // Application: FIR=1, FIN=1, SEQ=0
    user.push(app_fc);
    user.extend_from_slice(objects);

    let len = (5 + user.len().min(250)) as u8;
    let mut hdr = [0u8; 8];
    hdr[0] = 0x05;
    hdr[1] = 0x64;
    hdr[2] = len;
    hdr[3] = 0xC4; // DIR=1 (Master->Outstation), PRM=1, Unconfirmed User Data (0x04)
    hdr[4..6].copy_from_slice(&dst.to_le_bytes());
    hdr[6..8].copy_from_slice(&src.to_le_bytes());
    let hdr_crc = crc16_dnp(&hdr);

    let mut out = Vec::with_capacity(10 + user.len() + 4);
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&hdr_crc.to_le_bytes());
    for chunk in user[..usize::from(len - 5)].chunks(16) {
        out.extend_from_slice(chunk);
        let c = crc16_dnp(chunk);
        out.extend_from_slice(&c.to_le_bytes());
    }
    out
}

/// Encode a single-fragment DNP3 outstation-to-master response frame (`FC 0x81`).
pub fn encode_dnp3_response(src: u16, dst: u16, objects: &[u8]) -> Vec<u8> {
    let mut user = Vec::with_capacity(5 + objects.len());
    user.push(0xC0); // Transport: FIN=1, FIR=1
    user.push(0xC0); // AppCtrl: FIR=1, FIN=1
    user.push(0x81); // Response
    user.extend_from_slice(&[0x00, 0x00]); // IIN1, IIN2
    user.extend_from_slice(objects);

    let len = (5 + user.len().min(250)) as u8;
    let mut hdr = [0u8; 8];
    hdr[0] = 0x05;
    hdr[1] = 0x64;
    hdr[2] = len;
    hdr[3] = 0x44; // DIR=0 (Outstation->Master), PRM=1, Unconfirmed User Data
    hdr[4..6].copy_from_slice(&dst.to_le_bytes());
    hdr[6..8].copy_from_slice(&src.to_le_bytes());
    let hdr_crc = crc16_dnp(&hdr);

    let mut out = Vec::with_capacity(10 + user.len() + 4);
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&hdr_crc.to_le_bytes());
    for chunk in user[..usize::from(len - 5)].chunks(16) {
        out.extend_from_slice(chunk);
        let c = crc16_dnp(chunk);
        out.extend_from_slice(&c.to_le_bytes());
    }
    out
}
