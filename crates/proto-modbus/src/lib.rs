#![forbid(unsafe_code)]

//! Zero-copy Modbus/TCP (MBAP + PDU) decoder in safe Rust.
//!
//! Covers 100% of public function codes from the Modbus Application Protocol
//! Specification V1.1b3 plus exception responses. Malformed frames are returned
//! as structured errors rather than silently discarded (ADR-404).

pub mod codec;
pub mod framer;
pub mod types;

pub use codec::{parse_frame, parse_mbap, parse_pdu};
pub use framer::{FrameEvent, ModbusStreamDecoder};
pub use types::{
    AddressRange, Direction, ExceptionCode, MalformedReason, MbapHeader, MeiType, ModbusFrame,
    ModbusPdu, Operation, PduBody,
};
