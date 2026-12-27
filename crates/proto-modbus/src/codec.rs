use std::borrow::Cow;

use crate::types::{
    Direction, ExceptionCode, MAX_MBAP_LENGTH_FIELD, MBAP_HEADER_LEN, MIN_MBAP_LENGTH_FIELD,
    MalformedReason, MbapHeader, MeiType, ModbusFrame, ModbusPdu, PduBody,
};

#[inline]
fn read_be_u16(slice: &[u8], offset: usize) -> Option<u16> {
    let bytes = slice.get(offset..offset + 2)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

/// Parse the 7-byte MBAP header without validating `protocol_id` or `length`.
/// Useful for diagnostics when emitting malformed events.
pub fn parse_mbap_raw(input: &[u8]) -> Result<MbapHeader, MalformedReason> {
    if input.len() < MBAP_HEADER_LEN {
        return Err(MalformedReason::TruncatedMbap {
            actual: input.len(),
        });
    }
    Ok(MbapHeader {
        transaction_id: u16::from_be_bytes([input[0], input[1]]),
        protocol_id: u16::from_be_bytes([input[2], input[3]]),
        length: u16::from_be_bytes([input[4], input[5]]),
        unit_id: input[6],
    })
}

/// Parse and validate a 7-byte Modbus/TCP MBAP header.
pub fn parse_mbap(input: &[u8]) -> Result<MbapHeader, MalformedReason> {
    let mbap = parse_mbap_raw(input)?;
    if mbap.protocol_id != 0x0000 {
        return Err(MalformedReason::InvalidProtocolId {
            protocol_id: mbap.protocol_id,
        });
    }
    if !(MIN_MBAP_LENGTH_FIELD..=MAX_MBAP_LENGTH_FIELD).contains(&mbap.length) {
        return Err(MalformedReason::InvalidMbapLength {
            length: mbap.length,
        });
    }
    Ok(mbap)
}

/// Parse a complete Modbus/TCP frame (MBAP + PDU) zero-copy from `input`.
/// `input.len()` must exactly match `6 + mbap.length`.
pub fn parse_frame<'a>(
    input: &'a [u8],
    direction: Direction,
) -> Result<ModbusFrame<'a>, MalformedReason> {
    let mbap = parse_mbap(input)?;
    let declared = mbap.frame_len();
    if input.len() != declared {
        return Err(MalformedReason::FrameLengthMismatch {
            declared,
            actual: input.len(),
        });
    }
    let pdu_slice = &input[MBAP_HEADER_LEN..declared];
    let pdu = parse_pdu(pdu_slice, direction)?;
    Ok(ModbusFrame {
        mbap,
        direction,
        pdu,
    })
}

/// Parse a Modbus PDU zero-copy from `pdu_bytes` given its `Direction`.
pub fn parse_pdu<'a>(
    pdu_bytes: &'a [u8],
    direction: Direction,
) -> Result<ModbusPdu<'a>, MalformedReason> {
    let Some((&fc, data)) = pdu_bytes.split_first() else {
        return Err(MalformedReason::EmptyPdu);
    };

    if fc == 0x00 {
        return Err(MalformedReason::InvalidFunctionCode { function_code: fc });
    }

    // Exception response (MSB set: 0x81..=0xFF; 0x80 is invalid since orig FC cannot be 0)
    if fc & 0x80 != 0 {
        let orig_fc = fc & 0x7F;
        if orig_fc == 0x00 {
            return Err(MalformedReason::InvalidFunctionCode { function_code: fc });
        }
        if direction == Direction::Request {
            return Err(MalformedReason::UnexpectedExceptionDirection { function_code: fc });
        }
        if data.len() != 1 {
            return Err(MalformedReason::InvalidPduLength {
                function_code: fc,
                expected: Cow::Borrowed("2 bytes (exception_fc + exception_code)"),
                actual: pdu_bytes.len(),
            });
        }
        return Ok(ModbusPdu {
            function_code: fc,
            body: PduBody::Exception {
                original_fc: orig_fc,
                exception_code: ExceptionCode::from_u8(data[0]),
            },
        });
    }

    let body = match (fc, direction) {
        // 0x01 Read Coils
        (0x01, Direction::Request) => {
            let (start_addr, quantity) = parse_addr_qty(fc, data, 1, 2000)?;
            PduBody::ReadCoilsRequest {
                start_addr,
                quantity,
            }
        }
        (0x01, Direction::Response) => {
            let coil_status = parse_byte_count_slice(fc, data, 1, 250)?;
            PduBody::ReadCoilsResponse { coil_status }
        }

        // 0x02 Read Discrete Inputs
        (0x02, Direction::Request) => {
            let (start_addr, quantity) = parse_addr_qty(fc, data, 1, 2000)?;
            PduBody::ReadDiscreteInputsRequest {
                start_addr,
                quantity,
            }
        }
        (0x02, Direction::Response) => {
            let input_status = parse_byte_count_slice(fc, data, 1, 250)?;
            PduBody::ReadDiscreteInputsResponse { input_status }
        }

        // 0x03 Read Holding Registers
        (0x03, Direction::Request) => {
            let (start_addr, quantity) = parse_addr_qty(fc, data, 1, 125)?;
            PduBody::ReadHoldingRegistersRequest {
                start_addr,
                quantity,
            }
        }
        (0x03, Direction::Response) => {
            let register_bytes = parse_even_register_response(fc, data, 2, 250)?;
            PduBody::ReadHoldingRegistersResponse { register_bytes }
        }

        // 0x04 Read Input Registers
        (0x04, Direction::Request) => {
            let (start_addr, quantity) = parse_addr_qty(fc, data, 1, 125)?;
            PduBody::ReadInputRegistersRequest {
                start_addr,
                quantity,
            }
        }
        (0x04, Direction::Response) => {
            let register_bytes = parse_even_register_response(fc, data, 2, 250)?;
            PduBody::ReadInputRegistersResponse { register_bytes }
        }

        // 0x05 Write Single Coil
        (0x05, _) => {
            if data.len() != 4 {
                return Err(MalformedReason::InvalidPduLength {
                    function_code: fc,
                    expected: Cow::Borrowed("5 bytes"),
                    actual: pdu_bytes.len(),
                });
            }
            let output_addr = read_be_u16(data, 0).unwrap();
            let output_value = read_be_u16(data, 2).unwrap();
            if output_value != 0x0000 && output_value != 0xFF00 {
                return Err(MalformedReason::InvalidCoilValue {
                    value: output_value,
                });
            }
            PduBody::WriteSingleCoil {
                output_addr,
                output_value,
            }
        }

        // 0x06 Write Single Register
        (0x06, _) => {
            if data.len() != 4 {
                return Err(MalformedReason::InvalidPduLength {
                    function_code: fc,
                    expected: Cow::Borrowed("5 bytes"),
                    actual: pdu_bytes.len(),
                });
            }
            let register_addr = read_be_u16(data, 0).unwrap();
            let register_value = read_be_u16(data, 2).unwrap();
            PduBody::WriteSingleRegister {
                register_addr,
                register_value,
            }
        }

        // 0x07 Read Exception Status
        (0x07, Direction::Request) => {
            if !data.is_empty() {
                return Err(MalformedReason::InvalidPduLength {
                    function_code: fc,
                    expected: Cow::Borrowed("1 byte"),
                    actual: pdu_bytes.len(),
                });
            }
            PduBody::ReadExceptionStatusRequest
        }
        (0x07, Direction::Response) => {
            if data.len() != 1 {
                return Err(MalformedReason::InvalidPduLength {
                    function_code: fc,
                    expected: Cow::Borrowed("2 bytes"),
                    actual: pdu_bytes.len(),
                });
            }
            PduBody::ReadExceptionStatusResponse {
                output_data: data[0],
            }
        }

        // 0x08 Diagnostics (sub_function: u16 + N*2 bytes of data, N >= 1)
        (0x08, _) => {
            if data.len() < 4 || (data.len() - 2) % 2 != 0 {
                return Err(MalformedReason::InvalidPduLength {
                    function_code: fc,
                    expected: Cow::Borrowed(">= 5 bytes with even data length"),
                    actual: pdu_bytes.len(),
                });
            }
            let sub_function = read_be_u16(data, 0).unwrap();
            PduBody::Diagnostics {
                sub_function,
                data: &data[2..],
            }
        }

        // 0x0B Get Comm Event Counter
        (0x0B, Direction::Request) => {
            if !data.is_empty() {
                return Err(MalformedReason::InvalidPduLength {
                    function_code: fc,
                    expected: Cow::Borrowed("1 byte"),
                    actual: pdu_bytes.len(),
                });
            }
            PduBody::GetCommEventCounterRequest
        }
        (0x0B, Direction::Response) => {
            if data.len() != 4 {
                return Err(MalformedReason::InvalidPduLength {
                    function_code: fc,
                    expected: Cow::Borrowed("5 bytes"),
                    actual: pdu_bytes.len(),
                });
            }
            PduBody::GetCommEventCounterResponse {
                status: read_be_u16(data, 0).unwrap(),
                event_count: read_be_u16(data, 2).unwrap(),
            }
        }

        // 0x0C Get Comm Event Log
        (0x0C, Direction::Request) => {
            if !data.is_empty() {
                return Err(MalformedReason::InvalidPduLength {
                    function_code: fc,
                    expected: Cow::Borrowed("1 byte"),
                    actual: pdu_bytes.len(),
                });
            }
            PduBody::GetCommEventLogRequest
        }
        (0x0C, Direction::Response) => {
            let payload = parse_byte_count_slice(fc, data, 6, 251)?;
            PduBody::GetCommEventLogResponse {
                status: read_be_u16(payload, 0).unwrap(),
                event_count: read_be_u16(payload, 2).unwrap(),
                message_count: read_be_u16(payload, 4).unwrap(),
                events: &payload[6..],
            }
        }

        // 0x0F Write Multiple Coils
        (0x0F, Direction::Request) => {
            if data.len() < 5 {
                return Err(MalformedReason::InvalidPduLength {
                    function_code: fc,
                    expected: Cow::Borrowed(">= 6 bytes"),
                    actual: pdu_bytes.len(),
                });
            }
            let start_addr = read_be_u16(data, 0).unwrap();
            let quantity = read_be_u16(data, 2).unwrap();
            if !(1..=1968).contains(&quantity) {
                return Err(MalformedReason::ValueOutOfRange {
                    function_code: fc,
                    field: Cow::Borrowed("quantity"),
                    value: quantity,
                    expected: Cow::Borrowed("1..=1968"),
                });
            }
            let byte_count = data[4] as usize;
            let expected_bytes = usize::from(quantity).div_ceil(8);
            if byte_count != expected_bytes {
                return Err(MalformedReason::ValueOutOfRange {
                    function_code: fc,
                    field: Cow::Borrowed("byte_count"),
                    value: data[4] as u16,
                    expected: Cow::Borrowed("ceil(quantity / 8)"),
                });
            }
            let output_values = &data[5..];
            if output_values.len() != byte_count {
                return Err(MalformedReason::ByteCountMismatch {
                    function_code: fc,
                    declared: byte_count,
                    actual: output_values.len(),
                });
            }
            PduBody::WriteMultipleCoilsRequest {
                start_addr,
                quantity,
                output_values,
            }
        }
        (0x0F, Direction::Response) => {
            let (start_addr, quantity) = parse_addr_qty(fc, data, 1, 1968)?;
            PduBody::WriteMultipleCoilsResponse {
                start_addr,
                quantity,
            }
        }

        // 0x10 Write Multiple Registers
        (0x10, Direction::Request) => {
            if data.len() < 5 {
                return Err(MalformedReason::InvalidPduLength {
                    function_code: fc,
                    expected: Cow::Borrowed(">= 6 bytes"),
                    actual: pdu_bytes.len(),
                });
            }
            let start_addr = read_be_u16(data, 0).unwrap();
            let quantity = read_be_u16(data, 2).unwrap();
            if !(1..=123).contains(&quantity) {
                return Err(MalformedReason::ValueOutOfRange {
                    function_code: fc,
                    field: Cow::Borrowed("quantity"),
                    value: quantity,
                    expected: Cow::Borrowed("1..=123"),
                });
            }
            let byte_count = data[4] as usize;
            if byte_count != usize::from(quantity) * 2 {
                return Err(MalformedReason::ValueOutOfRange {
                    function_code: fc,
                    field: Cow::Borrowed("byte_count"),
                    value: data[4] as u16,
                    expected: Cow::Borrowed("quantity * 2"),
                });
            }
            let register_bytes = &data[5..];
            if register_bytes.len() != byte_count {
                return Err(MalformedReason::ByteCountMismatch {
                    function_code: fc,
                    declared: byte_count,
                    actual: register_bytes.len(),
                });
            }
            PduBody::WriteMultipleRegistersRequest {
                start_addr,
                quantity,
                register_bytes,
            }
        }
        (0x10, Direction::Response) => {
            let (start_addr, quantity) = parse_addr_qty(fc, data, 1, 123)?;
            PduBody::WriteMultipleRegistersResponse {
                start_addr,
                quantity,
            }
        }

        // 0x11 Report Server ID
        (0x11, Direction::Request) => {
            if !data.is_empty() {
                return Err(MalformedReason::InvalidPduLength {
                    function_code: fc,
                    expected: Cow::Borrowed("1 byte"),
                    actual: pdu_bytes.len(),
                });
            }
            PduBody::ReportServerIdRequest
        }
        (0x11, Direction::Response) => {
            let payload = parse_byte_count_slice(fc, data, 1, 251)?;
            PduBody::ReportServerIdResponse { data: payload }
        }

        // 0x14 Read File Record
        (0x14, Direction::Request) => {
            let sub_requests = parse_byte_count_slice(fc, data, 0x07, 0xF5)?;
            if sub_requests.len() % 7 != 0 {
                return Err(MalformedReason::InvalidFileRecord {
                    function_code: fc,
                    detail: Cow::Borrowed("sub_requests length must be a multiple of 7"),
                });
            }
            for chunk in sub_requests.chunks_exact(7) {
                if chunk[0] != 0x06 {
                    return Err(MalformedReason::InvalidFileRecord {
                        function_code: fc,
                        detail: Cow::Borrowed("sub-request reference_type must be 0x06"),
                    });
                }
            }
            PduBody::ReadFileRecordRequest { sub_requests }
        }
        (0x14, Direction::Response) => {
            let sub_responses = parse_byte_count_slice(fc, data, 0x04, 0xF5)?;
            // Validate sub-response framing: [file_resp_len, ref_type=0x06, record_data...]
            let mut idx = 0usize;
            while idx < sub_responses.len() {
                let sub_len = sub_responses[idx] as usize;
                // sub_len includes ref_type (1) + record_data (even, >= 2)
                if sub_len < 3
                    || !(sub_len - 1).is_multiple_of(2)
                    || idx + 1 + sub_len > sub_responses.len()
                {
                    return Err(MalformedReason::InvalidFileRecord {
                        function_code: fc,
                        detail: Cow::Borrowed("invalid sub-response length"),
                    });
                }
                if sub_responses[idx + 1] != 0x06 {
                    return Err(MalformedReason::InvalidFileRecord {
                        function_code: fc,
                        detail: Cow::Borrowed("sub-response reference_type must be 0x06"),
                    });
                }
                idx += 1 + sub_len;
            }
            PduBody::ReadFileRecordResponse { sub_responses }
        }

        // 0x15 Write File Record (Request and Response share identical wire layout)
        (0x15, _) => {
            let sub_records = parse_byte_count_slice(fc, data, 0x09, 0xFB)?;
            let mut idx = 0usize;
            while idx < sub_records.len() {
                if idx + 7 > sub_records.len() {
                    return Err(MalformedReason::InvalidFileRecord {
                        function_code: fc,
                        detail: Cow::Borrowed("truncated write file sub-record header"),
                    });
                }
                if sub_records[idx] != 0x06 {
                    return Err(MalformedReason::InvalidFileRecord {
                        function_code: fc,
                        detail: Cow::Borrowed("write file sub-record reference_type must be 0x06"),
                    });
                }
                let rec_len = read_be_u16(sub_records, idx + 5).unwrap() as usize;
                let data_bytes = rec_len.saturating_mul(2);
                if rec_len == 0 || idx + 7 + data_bytes > sub_records.len() {
                    return Err(MalformedReason::InvalidFileRecord {
                        function_code: fc,
                        detail: Cow::Borrowed("invalid write file sub-record data length"),
                    });
                }
                idx += 7 + data_bytes;
            }
            PduBody::WriteFileRecord { sub_records }
        }

        // 0x16 Mask Write Register (Request and Response share identical wire layout)
        (0x16, _) => {
            if data.len() != 6 {
                return Err(MalformedReason::InvalidPduLength {
                    function_code: fc,
                    expected: Cow::Borrowed("7 bytes"),
                    actual: pdu_bytes.len(),
                });
            }
            PduBody::MaskWriteRegister {
                reference_addr: read_be_u16(data, 0).unwrap(),
                and_mask: read_be_u16(data, 2).unwrap(),
                or_mask: read_be_u16(data, 4).unwrap(),
            }
        }

        // 0x17 Read/Write Multiple Registers
        (0x17, Direction::Request) => {
            if data.len() < 9 {
                return Err(MalformedReason::InvalidPduLength {
                    function_code: fc,
                    expected: Cow::Borrowed(">= 10 bytes"),
                    actual: pdu_bytes.len(),
                });
            }
            let read_start_addr = read_be_u16(data, 0).unwrap();
            let read_quantity = read_be_u16(data, 2).unwrap();
            let write_start_addr = read_be_u16(data, 4).unwrap();
            let write_quantity = read_be_u16(data, 6).unwrap();
            if !(1..=125).contains(&read_quantity) {
                return Err(MalformedReason::ValueOutOfRange {
                    function_code: fc,
                    field: Cow::Borrowed("read_quantity"),
                    value: read_quantity,
                    expected: Cow::Borrowed("1..=125"),
                });
            }
            if !(1..=121).contains(&write_quantity) {
                return Err(MalformedReason::ValueOutOfRange {
                    function_code: fc,
                    field: Cow::Borrowed("write_quantity"),
                    value: write_quantity,
                    expected: Cow::Borrowed("1..=121"),
                });
            }
            let write_byte_count = data[8] as usize;
            if write_byte_count != usize::from(write_quantity) * 2 {
                return Err(MalformedReason::ValueOutOfRange {
                    function_code: fc,
                    field: Cow::Borrowed("write_byte_count"),
                    value: data[8] as u16,
                    expected: Cow::Borrowed("write_quantity * 2"),
                });
            }
            let write_register_bytes = &data[9..];
            if write_register_bytes.len() != write_byte_count {
                return Err(MalformedReason::ByteCountMismatch {
                    function_code: fc,
                    declared: write_byte_count,
                    actual: write_register_bytes.len(),
                });
            }
            PduBody::ReadWriteMultipleRegistersRequest {
                read_start_addr,
                read_quantity,
                write_start_addr,
                write_quantity,
                write_register_bytes,
            }
        }
        (0x17, Direction::Response) => {
            let read_register_bytes = parse_even_register_response(fc, data, 2, 250)?;
            PduBody::ReadWriteMultipleRegistersResponse {
                read_register_bytes,
            }
        }

        // 0x18 Read FIFO Queue
        (0x18, Direction::Request) => {
            if data.len() != 2 {
                return Err(MalformedReason::InvalidPduLength {
                    function_code: fc,
                    expected: Cow::Borrowed("3 bytes"),
                    actual: pdu_bytes.len(),
                });
            }
            PduBody::ReadFifoQueueRequest {
                fifo_pointer_addr: read_be_u16(data, 0).unwrap(),
            }
        }
        (0x18, Direction::Response) => {
            if data.len() < 4 {
                return Err(MalformedReason::InvalidPduLength {
                    function_code: fc,
                    expected: Cow::Borrowed(">= 5 bytes"),
                    actual: pdu_bytes.len(),
                });
            }
            let byte_count = read_be_u16(data, 0).unwrap() as usize;
            let fifo_count = read_be_u16(data, 2).unwrap();
            if fifo_count > 31 {
                return Err(MalformedReason::ValueOutOfRange {
                    function_code: fc,
                    field: Cow::Borrowed("fifo_count"),
                    value: fifo_count,
                    expected: Cow::Borrowed("0..=31"),
                });
            }
            let expected_byte_count = 2 + usize::from(fifo_count) * 2;
            if byte_count != expected_byte_count {
                return Err(MalformedReason::ValueOutOfRange {
                    function_code: fc,
                    field: Cow::Borrowed("byte_count"),
                    value: byte_count as u16,
                    expected: Cow::Borrowed("2 + fifo_count * 2"),
                });
            }
            let fifo_register_bytes = &data[4..];
            if fifo_register_bytes.len() != usize::from(fifo_count) * 2 {
                return Err(MalformedReason::ByteCountMismatch {
                    function_code: fc,
                    declared: usize::from(fifo_count) * 2,
                    actual: fifo_register_bytes.len(),
                });
            }
            PduBody::ReadFifoQueueResponse {
                fifo_count,
                fifo_register_bytes,
            }
        }

        // 0x2B (43) Encapsulated Interface Transport (MEI)
        (0x2B, dir) => {
            let Some((&mei_raw, mei_data)) = data.split_first() else {
                return Err(MalformedReason::InvalidPduLength {
                    function_code: fc,
                    expected: Cow::Borrowed(">= 2 bytes"),
                    actual: pdu_bytes.len(),
                });
            };
            let mei_type = MeiType::from_u8(mei_raw);
            match (mei_type, dir) {
                (MeiType::ReadDeviceIdentification, Direction::Request) => {
                    if mei_data.len() != 2 {
                        return Err(MalformedReason::InvalidPduLength {
                            function_code: fc,
                            expected: Cow::Borrowed("4 bytes for MEI 0x0E request"),
                            actual: pdu_bytes.len(),
                        });
                    }
                    let read_device_id_code = mei_data[0];
                    if !(1..=4).contains(&read_device_id_code) {
                        return Err(MalformedReason::ValueOutOfRange {
                            function_code: fc,
                            field: Cow::Borrowed("read_device_id_code"),
                            value: u16::from(read_device_id_code),
                            expected: Cow::Borrowed("1..=4"),
                        });
                    }
                    PduBody::MeiReadDeviceIdRequest {
                        read_device_id_code,
                        object_id: mei_data[1],
                    }
                }
                (MeiType::ReadDeviceIdentification, Direction::Response) => {
                    if mei_data.len() < 5 {
                        return Err(MalformedReason::InvalidPduLength {
                            function_code: fc,
                            expected: Cow::Borrowed(">= 7 bytes for MEI 0x0E response"),
                            actual: pdu_bytes.len(),
                        });
                    }
                    let read_device_id_code = mei_data[0];
                    if !(1..=4).contains(&read_device_id_code) {
                        return Err(MalformedReason::ValueOutOfRange {
                            function_code: fc,
                            field: Cow::Borrowed("read_device_id_code"),
                            value: u16::from(read_device_id_code),
                            expected: Cow::Borrowed("1..=4"),
                        });
                    }
                    let conformity_level = mei_data[1];
                    let more_follows = mei_data[2];
                    let next_object_id = mei_data[3];
                    let number_of_objects = mei_data[4];
                    let objects_raw = &mei_data[5..];
                    // Validate object TLV list: [id: u8, len: u8, value: [u8; len]]
                    let mut idx = 0usize;
                    for _ in 0..number_of_objects {
                        if idx + 2 > objects_raw.len() {
                            return Err(MalformedReason::InvalidPduLength {
                                function_code: fc,
                                expected: Cow::Borrowed("complete MEI object TLV header"),
                                actual: pdu_bytes.len(),
                            });
                        }
                        let obj_len = objects_raw[idx + 1] as usize;
                        if idx + 2 + obj_len > objects_raw.len() {
                            return Err(MalformedReason::InvalidPduLength {
                                function_code: fc,
                                expected: Cow::Borrowed("complete MEI object TLV value"),
                                actual: pdu_bytes.len(),
                            });
                        }
                        idx += 2 + obj_len;
                    }
                    if idx != objects_raw.len() {
                        return Err(MalformedReason::InvalidPduLength {
                            function_code: fc,
                            expected: Cow::Borrowed("exact MEI object TLV payload length"),
                            actual: pdu_bytes.len(),
                        });
                    }
                    PduBody::MeiReadDeviceIdResponse {
                        read_device_id_code,
                        conformity_level,
                        more_follows,
                        next_object_id,
                        number_of_objects,
                        objects_raw,
                    }
                }
                (other, _) => PduBody::MeiOther {
                    mei_type: other,
                    data: mei_data,
                },
            }
        }

        // User-defined function codes (65..=72, 100..=110)
        (65..=72 | 100..=110, _) => PduBody::UserDefined { data },

        // Any other non-standard / reserved function code (1..=127)
        (_, _) => PduBody::Unknown { data },
    };

    Ok(ModbusPdu {
        function_code: fc,
        body,
    })
}

fn parse_addr_qty(
    fc: u8,
    data: &[u8],
    min_qty: u16,
    max_qty: u16,
) -> Result<(u16, u16), MalformedReason> {
    if data.len() != 4 {
        return Err(MalformedReason::InvalidPduLength {
            function_code: fc,
            expected: Cow::Borrowed("5 bytes"),
            actual: data.len() + 1,
        });
    }
    let start_addr = read_be_u16(data, 0).unwrap();
    let quantity = read_be_u16(data, 2).unwrap();
    if quantity < min_qty || quantity > max_qty {
        return Err(MalformedReason::ValueOutOfRange {
            function_code: fc,
            field: Cow::Borrowed("quantity"),
            value: quantity,
            expected: Cow::Borrowed(match max_qty {
                2000 => "1..=2000",
                1968 => "1..=1968",
                125 => "1..=125",
                123 => "1..=123",
                _ => "valid range",
            }),
        });
    }
    Ok((start_addr, quantity))
}

fn parse_byte_count_slice(
    fc: u8,
    data: &[u8],
    min_bytes: usize,
    max_bytes: usize,
) -> Result<&[u8], MalformedReason> {
    let Some((&bc, rest)) = data.split_first() else {
        return Err(MalformedReason::InvalidPduLength {
            function_code: fc,
            expected: Cow::Borrowed(">= 2 bytes (fc + byte_count)"),
            actual: 1,
        });
    };
    let bc_usize = usize::from(bc);
    if bc_usize < min_bytes || bc_usize > max_bytes {
        return Err(MalformedReason::ValueOutOfRange {
            function_code: fc,
            field: Cow::Borrowed("byte_count"),
            value: u16::from(bc),
            expected: Cow::Borrowed("spec byte_count bounds"),
        });
    }
    if rest.len() != bc_usize {
        return Err(MalformedReason::ByteCountMismatch {
            function_code: fc,
            declared: bc_usize,
            actual: rest.len(),
        });
    }
    Ok(rest)
}

fn parse_even_register_response(
    fc: u8,
    data: &[u8],
    min_bytes: usize,
    max_bytes: usize,
) -> Result<&[u8], MalformedReason> {
    let slice = parse_byte_count_slice(fc, data, min_bytes, max_bytes)?;
    if slice.len() % 2 != 0 {
        return Err(MalformedReason::ValueOutOfRange {
            function_code: fc,
            field: Cow::Borrowed("byte_count"),
            value: slice.len() as u16,
            expected: Cow::Borrowed("even byte count for 16-bit registers"),
        });
    }
    Ok(slice)
}

/// Serialize a `ModbusFrame` to wire bytes (used for property-based round-trip testing
/// and synthetic pcap generation).
pub fn encode_frame(frame: &ModbusFrame<'_>, out: &mut Vec<u8>) {
    let mut pdu = Vec::with_capacity(16);
    encode_pdu(&frame.pdu, &mut pdu);
    let length = (1 + pdu.len()) as u16;
    out.extend_from_slice(&frame.mbap.transaction_id.to_be_bytes());
    out.extend_from_slice(&frame.mbap.protocol_id.to_be_bytes());
    out.extend_from_slice(&length.to_be_bytes());
    out.push(frame.mbap.unit_id);
    out.extend_from_slice(&pdu);
}

/// Serialize a `ModbusPdu` into wire bytes.
pub fn encode_pdu(pdu: &ModbusPdu<'_>, out: &mut Vec<u8>) {
    out.push(pdu.function_code);
    match &pdu.body {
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
        | PduBody::WriteMultipleCoilsResponse {
            start_addr,
            quantity,
        }
        | PduBody::WriteMultipleRegistersResponse {
            start_addr,
            quantity,
        } => {
            out.extend_from_slice(&start_addr.to_be_bytes());
            out.extend_from_slice(&quantity.to_be_bytes());
        }
        PduBody::ReadCoilsResponse { coil_status: bytes }
        | PduBody::ReadDiscreteInputsResponse {
            input_status: bytes,
        }
        | PduBody::ReadHoldingRegistersResponse {
            register_bytes: bytes,
        }
        | PduBody::ReadInputRegistersResponse {
            register_bytes: bytes,
        }
        | PduBody::ReportServerIdResponse { data: bytes }
        | PduBody::ReadFileRecordRequest {
            sub_requests: bytes,
        }
        | PduBody::ReadFileRecordResponse {
            sub_responses: bytes,
        }
        | PduBody::WriteFileRecord { sub_records: bytes }
        | PduBody::ReadWriteMultipleRegistersResponse {
            read_register_bytes: bytes,
        } => {
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
        }
        PduBody::WriteSingleCoil {
            output_addr,
            output_value,
        } => {
            out.extend_from_slice(&output_addr.to_be_bytes());
            out.extend_from_slice(&output_value.to_be_bytes());
        }
        PduBody::WriteSingleRegister {
            register_addr,
            register_value,
        } => {
            out.extend_from_slice(&register_addr.to_be_bytes());
            out.extend_from_slice(&register_value.to_be_bytes());
        }
        PduBody::ReadExceptionStatusRequest
        | PduBody::GetCommEventCounterRequest
        | PduBody::GetCommEventLogRequest
        | PduBody::ReportServerIdRequest => {}
        PduBody::ReadExceptionStatusResponse { output_data } => {
            out.push(*output_data);
        }
        PduBody::Diagnostics { sub_function, data } => {
            out.extend_from_slice(&sub_function.to_be_bytes());
            out.extend_from_slice(data);
        }
        PduBody::GetCommEventCounterResponse {
            status,
            event_count,
        } => {
            out.extend_from_slice(&status.to_be_bytes());
            out.extend_from_slice(&event_count.to_be_bytes());
        }
        PduBody::GetCommEventLogResponse {
            status,
            event_count,
            message_count,
            events,
        } => {
            out.push((6 + events.len()) as u8);
            out.extend_from_slice(&status.to_be_bytes());
            out.extend_from_slice(&event_count.to_be_bytes());
            out.extend_from_slice(&message_count.to_be_bytes());
            out.extend_from_slice(events);
        }
        PduBody::WriteMultipleCoilsRequest {
            start_addr,
            quantity,
            output_values,
        } => {
            out.extend_from_slice(&start_addr.to_be_bytes());
            out.extend_from_slice(&quantity.to_be_bytes());
            out.push(output_values.len() as u8);
            out.extend_from_slice(output_values);
        }
        PduBody::WriteMultipleRegistersRequest {
            start_addr,
            quantity,
            register_bytes,
        } => {
            out.extend_from_slice(&start_addr.to_be_bytes());
            out.extend_from_slice(&quantity.to_be_bytes());
            out.push(register_bytes.len() as u8);
            out.extend_from_slice(register_bytes);
        }
        PduBody::MaskWriteRegister {
            reference_addr,
            and_mask,
            or_mask,
        } => {
            out.extend_from_slice(&reference_addr.to_be_bytes());
            out.extend_from_slice(&and_mask.to_be_bytes());
            out.extend_from_slice(&or_mask.to_be_bytes());
        }
        PduBody::ReadWriteMultipleRegistersRequest {
            read_start_addr,
            read_quantity,
            write_start_addr,
            write_quantity,
            write_register_bytes,
        } => {
            out.extend_from_slice(&read_start_addr.to_be_bytes());
            out.extend_from_slice(&read_quantity.to_be_bytes());
            out.extend_from_slice(&write_start_addr.to_be_bytes());
            out.extend_from_slice(&write_quantity.to_be_bytes());
            out.push(write_register_bytes.len() as u8);
            out.extend_from_slice(write_register_bytes);
        }
        PduBody::ReadFifoQueueRequest { fifo_pointer_addr } => {
            out.extend_from_slice(&fifo_pointer_addr.to_be_bytes());
        }
        PduBody::ReadFifoQueueResponse {
            fifo_count,
            fifo_register_bytes,
        } => {
            let byte_count = (2 + fifo_register_bytes.len()) as u16;
            out.extend_from_slice(&byte_count.to_be_bytes());
            out.extend_from_slice(&fifo_count.to_be_bytes());
            out.extend_from_slice(fifo_register_bytes);
        }
        PduBody::MeiReadDeviceIdRequest {
            read_device_id_code,
            object_id,
        } => {
            out.push(MeiType::ReadDeviceIdentification.as_u8());
            out.push(*read_device_id_code);
            out.push(*object_id);
        }
        PduBody::MeiReadDeviceIdResponse {
            read_device_id_code,
            conformity_level,
            more_follows,
            next_object_id,
            number_of_objects,
            objects_raw,
        } => {
            out.push(MeiType::ReadDeviceIdentification.as_u8());
            out.push(*read_device_id_code);
            out.push(*conformity_level);
            out.push(*more_follows);
            out.push(*next_object_id);
            out.push(*number_of_objects);
            out.extend_from_slice(objects_raw);
        }
        PduBody::MeiOther { mei_type, data } => {
            out.push(mei_type.as_u8());
            out.extend_from_slice(data);
        }
        PduBody::Exception { exception_code, .. } => {
            out.push(exception_code.as_u8());
        }
        PduBody::UserDefined { data } | PduBody::Unknown { data } => {
            out.extend_from_slice(data);
        }
    }
}
