#![forbid(unsafe_code)]

//! Zero-copy OPC UA Binary Transport (UACP) decoder and security analyzer (F4).
//!
//! Decodes `HEL`, `ACK`, `ERR`, `RHE`, `OPN`, `MSG`, and `CLO` chunks.
//! Explicitly models the OT monitoring visibility trade-off:
//! - When `SignAndEncrypt` is enabled, only metadata (endpoints, channel, policy,
//!   certificate thumbprint, chunk sizes, timing) is observable.
//! - Weak configurations (`SecurityMode::None`, deprecated `Basic128Rsa15` / `Basic256`,
//!   certificate changes, unauthorized clients) are flagged.
//! - When unencrypted (`SecurityMode::None`), service NodeIds (`Read`, `Write`, `Call`,
//!   `Browse`, `CreateSession`, `ActivateSession`) are decoded and checked by write rules.

pub mod analyzer;
pub mod codec;
pub mod types;

pub use analyzer::{
    OpcUaAlert, OpcUaAnalyzer, OpcUaChannelState, OpcUaPolicyConfig, build_minimal_x509_der,
    extract_x509_validity_epoch_secs,
};
pub use codec::{
    OpcUaStreamDecoder, encode_ack, encode_clo, encode_hel, encode_msg_cleartext, encode_opn,
    parse_chunk,
};
pub use types::{
    ChunkType, MessageType, OpcUaChunk, OpcUaMalformedReason, OpcUaPayload, OpcUaService,
    SecurityMode, SecurityPolicy, UacpHeader,
};
