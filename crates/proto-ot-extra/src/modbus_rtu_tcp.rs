//! Zero-copy Modbus RTU-over-TCP (Serial Tunneling without 7-byte MBAP header,
//! Modbus.org Serial Line Specification V1.02) decoder.
//!
//! Deployed widely on Moxa NPort and serial-to-Ethernet gateways in water
//! treatment plants and legacy manufacturing lines. Strict structural length
//! plus CRC-16/MODBUS validation cleanly disambiguates RTU-over-TCP from
//! standard Modbus/TCP MBAP and eliminates false-positive `R-MOD-008` alerts.

use ot_proto_modbus::{AddressRange, Operation};
use thiserror::Error;

/// Compute CRC-16/MODBUS (reflected poly `0xA001`, init `0xFFFF`, xorout `0x0000`).
/// Standard check value: `crc16_modbus(b"123456789") == 0x4B37`.
pub fn crc16_modbus(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &b in data {
        crc ^= u16::from(b);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xA001;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

/// Zero-copy parsed Modbus RTU-over-TCP frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModbusRtuFrame<'a> {
    pub unit_id: u8,
    pub function_code: u8,
    pub is_exception: bool,
    pub exception_code: Option<u8>,
    pub operation: Operation,
    pub address_range: Option<AddressRange>,
    pub pdu: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ModbusRtuError {
    #[error("truncated Modbus RTU frame")]
    Truncated,
    #[error("Modbus RTU frame exceeds 256 bytes")]
    TooLong,
    #[error("invalid Modbus RTU function code 0x{0:02X}")]
    InvalidFunctionCode(u8),
    #[error("Modbus RTU PDU length mismatch")]
    LengthMismatch,
    #[error("Modbus RTU CRC-16 mismatch")]
    InvalidCrc,
}

/// Validate and parse a complete Modbus RTU-over-TCP frame zero-copy.
pub fn parse_modbus_rtu_over_tcp(
    input: &[u8],
    is_request: bool,
) -> Result<ModbusRtuFrame<'_>, ModbusRtuError> {
    if input.len() < 4 {
        return Err(ModbusRtuError::Truncated);
    }
    if input.len() > 256 {
        return Err(ModbusRtuError::TooLong);
    }

    let unit_id = input[0];
    let fc = input[1];
    let payload_without_crc = &input[..input.len() - 2];
    let actual_crc = u16::from_le_bytes([input[input.len() - 2], input[input.len() - 1]]);
    if crc16_modbus(payload_without_crc) != actual_crc {
        return Err(ModbusRtuError::InvalidCrc);
    }

    // Exception response: [unit_id, fc|0x80, exc_code, crc_lo, crc_hi]
    if fc & 0x80 != 0 {
        if input.len() != 5 || !(0x01..=0x0B).contains(&input[2]) {
            return Err(ModbusRtuError::LengthMismatch);
        }
        return Ok(ModbusRtuFrame {
            unit_id,
            function_code: fc,
            is_exception: true,
            exception_code: Some(input[2]),
            operation: op_from_fc(fc & 0x7F),
            address_range: None,
            pdu: &payload_without_crc[1..],
        });
    }

    if fc == 0 || fc > 0x7F {
        return Err(ModbusRtuError::InvalidFunctionCode(fc));
    }

    // Structural length consistency for standard public FCs (prevents random CRC collisions)
    let mut address_range = None;
    match (is_request, fc) {
        (true, 0x01..=0x04) => {
            if input.len() != 8 {
                return Err(ModbusRtuError::LengthMismatch);
            }
            let start = u16::from_be_bytes([input[2], input[3]]);
            let count = u16::from_be_bytes([input[4], input[5]]);
            address_range = Some(AddressRange::new(start, count));
        }
        (true, 0x05 | 0x06) | (false, 0x05 | 0x06) => {
            if input.len() != 8 {
                return Err(ModbusRtuError::LengthMismatch);
            }
            let start = u16::from_be_bytes([input[2], input[3]]);
            address_range = Some(AddressRange::new(start, 1));
        }
        (false, 0x01..=0x04) => {
            let bc = usize::from(input[2]);
            if input.len() != 5 + bc {
                return Err(ModbusRtuError::LengthMismatch);
            }
        }
        (true, 0x0F | 0x10) => {
            if input.len() < 9 {
                return Err(ModbusRtuError::LengthMismatch);
            }
            let bc = usize::from(input[6]);
            if input.len() != 9 + bc {
                return Err(ModbusRtuError::LengthMismatch);
            }
            let start = u16::from_be_bytes([input[2], input[3]]);
            let count = u16::from_be_bytes([input[4], input[5]]);
            address_range = Some(AddressRange::new(start, count));
        }
        (false, 0x0F | 0x10) if input.len() != 8 => {
            return Err(ModbusRtuError::LengthMismatch);
        }
        _ => {}
    }

    Ok(ModbusRtuFrame {
        unit_id,
        function_code: fc,
        is_exception: false,
        exception_code: None,
        operation: op_from_fc(fc),
        address_range,
        pdu: &payload_without_crc[1..],
    })
}

const fn op_from_fc(fc: u8) -> Operation {
    match fc {
        0x01..=0x04 | 0x14 | 0x18 => Operation::Read,
        0x05 | 0x06 | 0x0F | 0x10 | 0x15 | 0x16 | 0x17 => Operation::Write,
        0x07 | 0x08 | 0x0B | 0x0C | 0x11 | 0x2B => Operation::Diag,
        _ => Operation::Other,
    }
}

/// Encode a Modbus RTU-over-TCP frame (`[unit_id, pdu..., crc16_le]`).
pub fn encode_modbus_rtu(unit_id: u8, pdu: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + pdu.len() + 2);
    out.push(unit_id);
    out.extend_from_slice(pdu);
    let crc = crc16_modbus(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}
