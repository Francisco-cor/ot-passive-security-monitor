use std::borrow::Cow;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Minimum MBAP header size in bytes (tx_id:2 + proto_id:2 + length:2 + unit_id:1).
pub const MBAP_HEADER_LEN: usize = 7;
/// Maximum Modbus PDU length per specification (253 bytes).
pub const MAX_PDU_LEN: usize = 253;
/// Minimum valid MBAP `length` field (unit_id:1 + function_code:1).
pub const MIN_MBAP_LENGTH_FIELD: u16 = 2;
/// Maximum valid MBAP `length` field (unit_id:1 + MAX_PDU_LEN:253).
pub const MAX_MBAP_LENGTH_FIELD: u16 = 254;
/// Maximum total Modbus/TCP ADU size (6 + 254 = 260 bytes).
pub const MAX_ADU_LEN: usize = 260;

/// Modbus/TCP direction relative to the server (typically TCP port 502).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Request,
    Response,
}

/// High-level security classification of a Modbus function code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Operation {
    Read,
    Write,
    Diag,
    Other,
}

/// Address range referenced by a Modbus PDU (start address + item count).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AddressRange {
    pub start: u16,
    pub count: u16,
}

impl AddressRange {
    pub const fn new(start: u16, count: u16) -> Self {
        Self { start, count }
    }
}

/// Modbus Application Protocol (MBAP) 7-byte header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MbapHeader {
    pub transaction_id: u16,
    pub protocol_id: u16,
    pub length: u16,
    pub unit_id: u8,
}

impl MbapHeader {
    /// Total frame length on the wire (`6 + length`).
    pub const fn frame_len(&self) -> usize {
        6 + (self.length as usize)
    }

    /// PDU length in bytes (`length - 1` for unit_id).
    pub const fn pdu_len(&self) -> usize {
        (self.length as usize).saturating_sub(1)
    }
}

/// Standard Modbus exception codes (V1.1b3 Section 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExceptionCode {
    IllegalFunction,
    IllegalDataAddress,
    IllegalDataValue,
    ServerDeviceFailure,
    Acknowledge,
    ServerDeviceBusy,
    MemoryParityError,
    GatewayPathUnavailable,
    GatewayTargetDeviceFailedToRespond,
    Unknown(u8),
}

impl ExceptionCode {
    pub const fn from_u8(code: u8) -> Self {
        match code {
            0x01 => Self::IllegalFunction,
            0x02 => Self::IllegalDataAddress,
            0x03 => Self::IllegalDataValue,
            0x04 => Self::ServerDeviceFailure,
            0x05 => Self::Acknowledge,
            0x06 => Self::ServerDeviceBusy,
            0x08 => Self::MemoryParityError,
            0x0A => Self::GatewayPathUnavailable,
            0x0B => Self::GatewayTargetDeviceFailedToRespond,
            other => Self::Unknown(other),
        }
    }

    pub const fn as_u8(self) -> u8 {
        match self {
            Self::IllegalFunction => 0x01,
            Self::IllegalDataAddress => 0x02,
            Self::IllegalDataValue => 0x03,
            Self::ServerDeviceFailure => 0x04,
            Self::Acknowledge => 0x05,
            Self::ServerDeviceBusy => 0x06,
            Self::MemoryParityError => 0x08,
            Self::GatewayPathUnavailable => 0x0A,
            Self::GatewayTargetDeviceFailedToRespond => 0x0B,
            Self::Unknown(v) => v,
        }
    }
}

/// MEI (Modbus Encapsulated Interface) type for FC 0x2B (43).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MeiType {
    CanopenGeneralReference,
    ReadDeviceIdentification,
    Other(u8),
}

impl MeiType {
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0x0D => Self::CanopenGeneralReference,
            0x0E => Self::ReadDeviceIdentification,
            other => Self::Other(other),
        }
    }

    pub const fn as_u8(self) -> u8 {
        match self {
            Self::CanopenGeneralReference => 0x0D,
            Self::ReadDeviceIdentification => 0x0E,
            Self::Other(v) => v,
        }
    }
}

/// Zero-copy parsed Modbus/TCP frame borrowing directly from the wire slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModbusFrame<'a> {
    pub mbap: MbapHeader,
    pub direction: Direction,
    pub pdu: ModbusPdu<'a>,
}

/// Zero-copy Modbus Protocol Data Unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModbusPdu<'a> {
    pub function_code: u8,
    pub body: PduBody<'a>,
}

impl<'a> ModbusPdu<'a> {
    /// Security operation classification (`READ | WRITE | DIAG | OTHER`).
    pub fn operation(&self) -> Operation {
        match &self.body {
            PduBody::Exception { original_fc, .. } => operation_for_fc(*original_fc),
            _ => operation_for_fc(self.function_code),
        }
    }

    /// Primary address range referenced by this PDU, if present.
    pub fn address_range(&self) -> Option<AddressRange> {
        match &self.body {
            PduBody::ReadCoilsRequest {
                start_addr,
                quantity,
            }
            | PduBody::ReadDiscreteInputsRequest {
                start_addr,
                quantity,
            }
            | PduBody::ReadHoldingRegistersRequest {
                start_addr,
                quantity,
            }
            | PduBody::ReadInputRegistersRequest {
                start_addr,
                quantity,
            }
            | PduBody::WriteMultipleCoilsRequest {
                start_addr,
                quantity,
                ..
            }
            | PduBody::WriteMultipleCoilsResponse {
                start_addr,
                quantity,
            }
            | PduBody::WriteMultipleRegistersRequest {
                start_addr,
                quantity,
                ..
            }
            | PduBody::WriteMultipleRegistersResponse {
                start_addr,
                quantity,
            } => Some(AddressRange::new(*start_addr, *quantity)),
            PduBody::WriteSingleCoil { output_addr, .. } => {
                Some(AddressRange::new(*output_addr, 1))
            }
            PduBody::WriteSingleRegister { register_addr, .. } => {
                Some(AddressRange::new(*register_addr, 1))
            }
            PduBody::MaskWriteRegister { reference_addr, .. } => {
                Some(AddressRange::new(*reference_addr, 1))
            }
            PduBody::ReadWriteMultipleRegistersRequest {
                write_start_addr,
                write_quantity,
                ..
            } => Some(AddressRange::new(*write_start_addr, *write_quantity)),
            PduBody::ReadFifoQueueRequest { fifo_pointer_addr } => {
                Some(AddressRange::new(*fifo_pointer_addr, 1))
            }
            _ => None,
        }
    }

    /// Exception code if this PDU is an exception response.
    pub fn exception_code(&self) -> Option<ExceptionCode> {
        match &self.body {
            PduBody::Exception { exception_code, .. } => Some(*exception_code),
            _ => None,
        }
    }

    /// Sub-function or MEI type when applicable (FC 0x08 Diagnostics or FC 0x2B MEI).
    pub fn sub_function(&self) -> Option<u16> {
        match &self.body {
            PduBody::Diagnostics { sub_function, .. } => Some(*sub_function),
            PduBody::MeiReadDeviceIdRequest { .. } | PduBody::MeiReadDeviceIdResponse { .. } => {
                Some(u16::from(MeiType::ReadDeviceIdentification.as_u8()))
            }
            PduBody::MeiOther { mei_type, .. } => Some(u16::from(mei_type.as_u8())),
            _ => None,
        }
    }
}

/// Classify a non-exception Modbus function code into `Operation`.
pub const fn operation_for_fc(fc: u8) -> Operation {
    match fc {
        0x01 | 0x02 | 0x03 | 0x04 | 0x14 | 0x18 => Operation::Read,
        0x05 | 0x06 | 0x0F | 0x10 | 0x15 | 0x16 | 0x17 => Operation::Write,
        0x07 | 0x08 | 0x0B | 0x0C | 0x11 | 0x2B => Operation::Diag,
        _ => Operation::Other,
    }
}

/// Zero-copy parsed PDU body covering 100% of Modbus V1.1b3 public function codes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PduBody<'a> {
    // 0x01 Read Coils
    ReadCoilsRequest {
        start_addr: u16,
        quantity: u16,
    },
    ReadCoilsResponse {
        coil_status: &'a [u8],
    },

    // 0x02 Read Discrete Inputs
    ReadDiscreteInputsRequest {
        start_addr: u16,
        quantity: u16,
    },
    ReadDiscreteInputsResponse {
        input_status: &'a [u8],
    },

    // 0x03 Read Holding Registers
    ReadHoldingRegistersRequest {
        start_addr: u16,
        quantity: u16,
    },
    ReadHoldingRegistersResponse {
        register_bytes: &'a [u8],
    },

    // 0x04 Read Input Registers
    ReadInputRegistersRequest {
        start_addr: u16,
        quantity: u16,
    },
    ReadInputRegistersResponse {
        register_bytes: &'a [u8],
    },

    // 0x05 Write Single Coil (Request and Response share identical wire layout)
    WriteSingleCoil {
        output_addr: u16,
        output_value: u16,
    },

    // 0x06 Write Single Register (Request and Response share identical wire layout)
    WriteSingleRegister {
        register_addr: u16,
        register_value: u16,
    },

    // 0x07 Read Exception Status
    ReadExceptionStatusRequest,
    ReadExceptionStatusResponse {
        output_data: u8,
    },

    // 0x08 Diagnostics
    Diagnostics {
        sub_function: u16,
        data: &'a [u8],
    },

    // 0x0B Get Comm Event Counter
    GetCommEventCounterRequest,
    GetCommEventCounterResponse {
        status: u16,
        event_count: u16,
    },

    // 0x0C Get Comm Event Log
    GetCommEventLogRequest,
    GetCommEventLogResponse {
        status: u16,
        event_count: u16,
        message_count: u16,
        events: &'a [u8],
    },

    // 0x0F Write Multiple Coils
    WriteMultipleCoilsRequest {
        start_addr: u16,
        quantity: u16,
        output_values: &'a [u8],
    },
    WriteMultipleCoilsResponse {
        start_addr: u16,
        quantity: u16,
    },

    // 0x10 Write Multiple Registers
    WriteMultipleRegistersRequest {
        start_addr: u16,
        quantity: u16,
        register_bytes: &'a [u8],
    },
    WriteMultipleRegistersResponse {
        start_addr: u16,
        quantity: u16,
    },

    // 0x11 Report Server ID
    ReportServerIdRequest,
    ReportServerIdResponse {
        data: &'a [u8],
    },

    // 0x14 Read File Record
    ReadFileRecordRequest {
        sub_requests: &'a [u8],
    },
    ReadFileRecordResponse {
        sub_responses: &'a [u8],
    },

    // 0x15 Write File Record
    WriteFileRecord {
        sub_records: &'a [u8],
    },

    // 0x16 Mask Write Register
    MaskWriteRegister {
        reference_addr: u16,
        and_mask: u16,
        or_mask: u16,
    },

    // 0x17 Read/Write Multiple Registers
    ReadWriteMultipleRegistersRequest {
        read_start_addr: u16,
        read_quantity: u16,
        write_start_addr: u16,
        write_quantity: u16,
        write_register_bytes: &'a [u8],
    },
    ReadWriteMultipleRegistersResponse {
        read_register_bytes: &'a [u8],
    },

    // 0x18 Read FIFO Queue
    ReadFifoQueueRequest {
        fifo_pointer_addr: u16,
    },
    ReadFifoQueueResponse {
        fifo_count: u16,
        fifo_register_bytes: &'a [u8],
    },

    // 0x2B Encapsulated Interface Transport (MEI)
    MeiReadDeviceIdRequest {
        read_device_id_code: u8,
        object_id: u8,
    },
    MeiReadDeviceIdResponse {
        read_device_id_code: u8,
        conformity_level: u8,
        more_follows: u8,
        next_object_id: u8,
        number_of_objects: u8,
        objects_raw: &'a [u8],
    },
    MeiOther {
        mei_type: MeiType,
        data: &'a [u8],
    },

    // Exception response (function_code >= 0x80)
    Exception {
        original_fc: u8,
        exception_code: ExceptionCode,
    },

    // User-defined function codes (65..=72, 100..=110)
    UserDefined {
        data: &'a [u8],
    },

    // Other non-standard/reserved function codes (1..=127 not covered above)
    Unknown {
        data: &'a [u8],
    },
}

/// Structured reason why a Modbus/TCP frame or PDU is malformed (ADR-404).
#[derive(Debug, Clone, PartialEq, Eq, Error, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MalformedReason {
    #[error("MBAP header truncated: got {actual} bytes, need at least {MBAP_HEADER_LEN}")]
    TruncatedMbap { actual: usize },

    #[error("invalid MBAP protocol_id: expected 0x0000, got 0x{protocol_id:04X}")]
    InvalidProtocolId { protocol_id: u16 },

    #[error("invalid MBAP length field: {length} (valid range 2..=254)")]
    InvalidMbapLength { length: u16 },

    #[error("frame length mismatch: MBAP declares {declared} total bytes, got {actual}")]
    FrameLengthMismatch { declared: usize, actual: usize },

    #[error("empty PDU (missing function code)")]
    EmptyPdu,

    #[error("invalid function code 0x{function_code:02X}")]
    InvalidFunctionCode { function_code: u8 },

    #[error("invalid PDU length for FC 0x{function_code:02X}: expected {expected}, got {actual}")]
    InvalidPduLength {
        function_code: u8,
        expected: Cow<'static, str>,
        actual: usize,
    },

    #[error(
        "byte_count mismatch for FC 0x{function_code:02X}: declared {declared}, payload has {actual} bytes"
    )]
    ByteCountMismatch {
        function_code: u8,
        declared: usize,
        actual: usize,
    },

    #[error(
        "value out of range for FC 0x{function_code:02X} field '{field}': got {value} (expected {expected})"
    )]
    ValueOutOfRange {
        function_code: u8,
        field: Cow<'static, str>,
        value: u16,
        expected: Cow<'static, str>,
    },

    #[error("invalid coil value 0x{value:04X} for FC 0x05 (must be 0x0000 or 0xFF00)")]
    InvalidCoilValue { value: u16 },

    #[error("invalid file record structure in FC 0x{function_code:02X}: {detail}")]
    InvalidFileRecord {
        function_code: u8,
        detail: Cow<'static, str>,
    },

    #[error("exception response received in Request direction for FC 0x{function_code:02X}")]
    UnexpectedExceptionDirection { function_code: u8 },

    #[error("stream resynchronization discarded {discarded_bytes} malformed bytes")]
    StreamResync { discarded_bytes: usize },
}
