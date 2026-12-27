use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Fixed 8-byte OPC UA Binary Transport (UACP) header length.
pub const UACP_HEADER_LEN: usize = 8;
/// Safety cap on single UACP chunk size (16 MiB).
pub const MAX_UACP_CHUNK_LEN: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MessageType {
    Hel,
    Ack,
    Err,
    Rhe,
    Opn,
    Msg,
    Clo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ChunkType {
    /// Final chunk (`'F'`).
    Final,
    /// Intermediate chunk (`'C'`).
    Intermediate,
    /// Aborted chunk (`'A'`).
    Abort,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UacpHeader {
    pub msg_type: MessageType,
    pub chunk_type: ChunkType,
    pub message_size: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityMode {
    Invalid,
    None,
    Sign,
    SignAndEncrypt,
}

impl SecurityMode {
    pub const fn from_u32(v: u32) -> Self {
        match v {
            1 => Self::None,
            2 => Self::Sign,
            3 => Self::SignAndEncrypt,
            _ => Self::Invalid,
        }
    }
}

/// Classification of OPC UA SecurityPolicy URIs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityPolicy {
    None,
    Basic128Rsa15,
    Basic256,
    Basic256Sha256,
    Aes128Sha256RsaOaep,
    Aes256Sha256RsaPss,
    Unknown,
}

impl SecurityPolicy {
    pub fn from_uri(uri: &str) -> Self {
        let suffix = uri.rsplit('#').next().unwrap_or(uri);
        match suffix {
            "None" => Self::None,
            "Basic128Rsa15" => Self::Basic128Rsa15,
            "Basic256" => Self::Basic256,
            "Basic256Sha256" => Self::Basic256Sha256,
            "Aes128_Sha256_RsaOaep" => Self::Aes128Sha256RsaOaep,
            "Aes256_Sha256_RsaPss" => Self::Aes256Sha256RsaPss,
            _ => Self::Unknown,
        }
    }

    pub const fn is_deprecated(self) -> bool {
        matches!(self, Self::Basic128Rsa15 | Self::Basic256)
    }

    pub const fn is_unencrypted(self) -> bool {
        matches!(self, Self::None)
    }
}

/// Decoded OPC UA binary service NodeId (observable only when channel is unencrypted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpcUaService {
    OpenSecureChannelRequest,
    OpenSecureChannelResponse,
    CloseSecureChannelRequest,
    CreateSessionRequest,
    CreateSessionResponse,
    ActivateSessionRequest,
    ActivateSessionResponse,
    BrowseRequest,
    BrowseResponse,
    ReadRequest,
    ReadResponse,
    WriteRequest,
    WriteResponse,
    CallRequest,
    CallResponse,
    Unknown(u32),
}

impl OpcUaService {
    pub const fn from_node_id(id: u32) -> Self {
        match id {
            446 => Self::OpenSecureChannelRequest,
            449 => Self::OpenSecureChannelResponse,
            452 => Self::CloseSecureChannelRequest,
            461 => Self::CreateSessionRequest,
            464 => Self::CreateSessionResponse,
            467 => Self::ActivateSessionRequest,
            470 => Self::ActivateSessionResponse,
            527 => Self::BrowseRequest,
            530 => Self::BrowseResponse,
            631 => Self::ReadRequest,
            634 => Self::ReadResponse,
            673 => Self::WriteRequest,
            676 => Self::WriteResponse,
            712 => Self::CallRequest,
            715 => Self::CallResponse,
            other => Self::Unknown(other),
        }
    }

    pub const fn is_write_or_call(self) -> bool {
        matches!(self, Self::WriteRequest | Self::CallRequest)
    }
}

/// Zero-copy parsed OPC UA UACP chunk borrowing from the input slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpcUaChunk<'a> {
    pub header: UacpHeader,
    pub payload: OpcUaPayload<'a>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpcUaPayload<'a> {
    Hello {
        protocol_version: u32,
        receive_buffer_size: u32,
        send_buffer_size: u32,
        max_message_size: u32,
        max_chunk_count: u32,
        endpoint_url: &'a str,
    },
    Acknowledge {
        protocol_version: u32,
        receive_buffer_size: u32,
        send_buffer_size: u32,
        max_message_size: u32,
        max_chunk_count: u32,
    },
    Error {
        error_code: u32,
        reason: &'a str,
    },
    ReverseHello {
        server_uri: &'a str,
        endpoint_url: &'a str,
    },
    OpenSecureChannel {
        secure_channel_id: u32,
        security_policy_uri: &'a str,
        security_policy: SecurityPolicy,
        sender_certificate: Option<&'a [u8]>,
        receiver_cert_thumbprint: Option<&'a [u8]>,
        /// Parsed only when `security_policy == SecurityPolicy::None`.
        cleartext_security_mode: Option<SecurityMode>,
    },
    Message {
        secure_channel_id: u32,
        token_id: u32,
        /// Present only if the channel is unencrypted (`SecurityPolicy::None`).
        sequence_number: Option<u32>,
        request_id: Option<u32>,
        service: Option<OpcUaService>,
        body_len: usize,
        encrypted: bool,
    },
    CloseSecureChannel {
        secure_channel_id: u32,
        token_id: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Error, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OpcUaMalformedReason {
    #[error("truncated UACP header: got {actual} bytes")]
    TruncatedHeader { actual: usize },
    #[error("unknown UACP message type: {raw:?}")]
    UnknownMessageType { raw: [u8; 3] },
    #[error("invalid UACP chunk type byte: 0x{byte:02X}")]
    InvalidChunkType { byte: u8 },
    #[error("invalid UACP message_size: {size}")]
    InvalidMessageSize { size: u32 },
    #[error("truncated UACP body: declared {declared}, got {actual}")]
    TruncatedBody { declared: usize, actual: usize },
    #[error("invalid UTF-8 string in UACP field")]
    InvalidUtf8,
    #[error("malformed binary string/bytestring length")]
    InvalidBinaryLength,
}
