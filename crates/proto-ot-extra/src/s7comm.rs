//! Zero-copy Siemens S7comm decoder over TPKT (RFC 1006) + COTP (ISO 8073) on TCP port 102.

use ot_proto_modbus::Operation;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// S7comm ROSCTR (Remote Operating Service Control) message type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum S7Rosctr {
    Job,
    Ack,
    AckData,
    UserData,
    Unknown(u8),
}

impl S7Rosctr {
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0x01 => Self::Job,
            0x02 => Self::Ack,
            0x03 => Self::AckData,
            0x07 => Self::UserData,
            other => Self::Unknown(other),
        }
    }
}

/// Security-relevant S7comm parameter function codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum S7Function {
    CpuServices,
    SetupCommunication,
    ReadVar,
    WriteVar,
    RequestDownload,
    DownloadBlock,
    DownloadEnded,
    StartUpload,
    Upload,
    EndUpload,
    PlcControl,
    PlcStop,
    Unknown(u8),
}

impl S7Function {
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0x00 => Self::CpuServices,
            0xF0 => Self::SetupCommunication,
            0x04 => Self::ReadVar,
            0x05 => Self::WriteVar,
            0x1A => Self::RequestDownload,
            0x1B => Self::DownloadBlock,
            0x1C => Self::DownloadEnded,
            0x1D => Self::StartUpload,
            0x1E => Self::Upload,
            0x1F => Self::EndUpload,
            0x28 => Self::PlcControl,
            0x29 => Self::PlcStop,
            other => Self::Unknown(other),
        }
    }

    pub const fn operation(self) -> Operation {
        match self {
            Self::ReadVar | Self::StartUpload | Self::Upload | Self::EndUpload => Operation::Read,
            Self::WriteVar
            | Self::RequestDownload
            | Self::DownloadBlock
            | Self::DownloadEnded
            | Self::PlcControl
            | Self::PlcStop => Operation::Write,
            Self::CpuServices | Self::SetupCommunication => Operation::Diag,
            Self::Unknown(_) => Operation::Other,
        }
    }

    /// Map critical S7comm operations to MITRE ATT&CK for ICS technique IDs.
    pub const fn attack_technique(self) -> Option<&'static str> {
        match self {
            Self::PlcStop => Some("T0816"),
            Self::PlcControl => Some("T0858"),
            Self::RequestDownload | Self::DownloadBlock | Self::DownloadEnded => Some("T0843"),
            Self::StartUpload | Self::Upload | Self::EndUpload => Some("T0845"),
            Self::WriteVar => Some("T0836"),
            _ => None,
        }
    }
}

/// Zero-copy parsed S7comm frame inside TPKT/COTP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S7Frame<'a> {
    pub tpkt_length: u16,
    pub cotp_pdu_type: u8,
    pub rosctr: S7Rosctr,
    pub pdu_ref: u16,
    pub param_len: u16,
    pub data_len: u16,
    pub function: Option<S7Function>,
    pub raw_function: Option<u8>,
    pub params: &'a [u8],
    pub data: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum S7Error {
    #[error("truncated TPKT/COTP/S7 frame")]
    Truncated,
    #[error("invalid TPKT version {0} (expected 3)")]
    InvalidTpktVersion(u8),
    #[error("invalid TPKT length {0}")]
    InvalidTpktLength(u16),
    #[error("COTP PDU is not DT Data (type 0x{0:02X})")]
    NotCotpData(u8),
    #[error("invalid S7 protocol ID 0x{0:02X} (expected 0x32)")]
    InvalidProtocolId(u8),
    #[error("S7 parameter/data length exceeds TPKT payload")]
    LengthOverflow,
}

/// Parse a single TPKT + COTP DT + S7comm PDU zero-copy.
pub fn parse_s7_tpkt(input: &[u8]) -> Result<S7Frame<'_>, S7Error> {
    if input.len() < 7 {
        return Err(S7Error::Truncated);
    }
    if input[0] != 0x03 {
        return Err(S7Error::InvalidTpktVersion(input[0]));
    }
    let tpkt_length = u16::from_be_bytes([input[2], input[3]]);
    if (tpkt_length as usize) < 7 || (tpkt_length as usize) > input.len() {
        return Err(S7Error::InvalidTpktLength(tpkt_length));
    }
    let body = &input[4..tpkt_length as usize];
    let cotp_len = usize::from(body[0]);
    if body.len() < 1 + cotp_len || cotp_len < 2 {
        return Err(S7Error::Truncated);
    }
    let cotp_pdu_type = body[1] & 0xF0;
    if cotp_pdu_type != 0xF0 {
        return Err(S7Error::NotCotpData(cotp_pdu_type));
    }

    let s7 = &body[1 + cotp_len..];
    if s7.len() < 10 {
        return Err(S7Error::Truncated);
    }
    if s7[0] != 0x32 {
        return Err(S7Error::InvalidProtocolId(s7[0]));
    }
    let rosctr = S7Rosctr::from_u8(s7[1]);
    let pdu_ref = u16::from_be_bytes([s7[4], s7[5]]);
    let param_len = u16::from_be_bytes([s7[6], s7[7]]);
    let data_len = u16::from_be_bytes([s7[8], s7[9]]);

    // Ack (0x02) and AckData (0x03) carry 2 extra error bytes in the S7 header (12 bytes total)
    let hdr_len = match rosctr {
        S7Rosctr::Ack | S7Rosctr::AckData => 12usize,
        _ => 10usize,
    };
    let param_end = hdr_len
        .checked_add(usize::from(param_len))
        .ok_or(S7Error::LengthOverflow)?;
    let data_end = param_end
        .checked_add(usize::from(data_len))
        .ok_or(S7Error::LengthOverflow)?;
    if data_end > s7.len() {
        return Err(S7Error::LengthOverflow);
    }

    let params = &s7[hdr_len..param_end];
    let data = &s7[param_end..data_end];
    let raw_function = params.first().copied();
    let function = raw_function.map(S7Function::from_u8);

    Ok(S7Frame {
        tpkt_length,
        cotp_pdu_type,
        rosctr,
        pdu_ref,
        param_len,
        data_len,
        function,
        raw_function,
        params,
        data,
    })
}

/// Build a valid TPKT + COTP DT + S7 Job frame for tests and fixture generation.
pub fn encode_s7_job(pdu_ref: u16, params: &[u8], data: &[u8]) -> Vec<u8> {
    let mut s7 = Vec::with_capacity(10 + params.len() + data.len());
    s7.push(0x32);
    s7.push(0x01); // Job
    s7.extend_from_slice(&0u16.to_be_bytes());
    s7.extend_from_slice(&pdu_ref.to_be_bytes());
    s7.extend_from_slice(&(params.len() as u16).to_be_bytes());
    s7.extend_from_slice(&(data.len() as u16).to_be_bytes());
    s7.extend_from_slice(params);
    s7.extend_from_slice(data);

    let cotp = [0x02u8, 0xF0, 0x80];
    let tpkt_len = (4 + cotp.len() + s7.len()) as u16;
    let mut out = Vec::with_capacity(tpkt_len as usize);
    out.extend_from_slice(&[0x03, 0x00]);
    out.extend_from_slice(&tpkt_len.to_be_bytes());
    out.extend_from_slice(&cotp);
    out.extend_from_slice(&s7);
    out
}
