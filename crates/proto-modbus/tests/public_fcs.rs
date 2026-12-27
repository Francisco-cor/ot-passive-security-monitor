use ot_proto_modbus::{
    AddressRange, Direction, ExceptionCode, FrameEvent, MalformedReason, MbapHeader, MeiType,
    ModbusStreamDecoder, Operation, PduBody, parse_frame,
};

fn build_mbap(tx: u16, unit: u8, pdu: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(7 + pdu.len());
    buf.extend_from_slice(&tx.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&((1 + pdu.len()) as u16).to_be_bytes());
    buf.push(unit);
    buf.extend_from_slice(pdu);
    buf
}

#[test]
fn fc01_read_coils_req_and_resp() {
    let req_bytes = build_mbap(1, 1, &[0x01, 0x00, 0x13, 0x00, 0x13]);
    let req = parse_frame(&req_bytes, Direction::Request).unwrap();
    assert_eq!(req.pdu.operation(), Operation::Read);
    assert_eq!(req.pdu.address_range(), Some(AddressRange::new(19, 19)));
    assert_eq!(
        req.pdu.body,
        PduBody::ReadCoilsRequest {
            start_addr: 19,
            quantity: 19
        }
    );

    let resp_bytes = build_mbap(1, 1, &[0x01, 0x03, 0xCD, 0x6B, 0x05]);
    let resp = parse_frame(&resp_bytes, Direction::Response).unwrap();
    assert_eq!(
        resp.pdu.body,
        PduBody::ReadCoilsResponse {
            coil_status: &[0xCD, 0x6B, 0x05]
        }
    );
}

#[test]
fn fc02_read_discrete_inputs_req_and_resp() {
    let req_bytes = build_mbap(2, 1, &[0x02, 0x00, 0xC4, 0x00, 0x16]);
    let req = parse_frame(&req_bytes, Direction::Request).unwrap();
    assert_eq!(req.pdu.operation(), Operation::Read);
    assert_eq!(req.pdu.address_range(), Some(AddressRange::new(196, 22)));
    assert_eq!(
        req.pdu.body,
        PduBody::ReadDiscreteInputsRequest {
            start_addr: 196,
            quantity: 22
        }
    );

    let resp_bytes = build_mbap(2, 1, &[0x02, 0x03, 0xAC, 0xDB, 0x35]);
    let resp = parse_frame(&resp_bytes, Direction::Response).unwrap();
    assert_eq!(
        resp.pdu.body,
        PduBody::ReadDiscreteInputsResponse {
            input_status: &[0xAC, 0xDB, 0x35]
        }
    );
}

#[test]
fn fc03_read_holding_registers_req_and_resp() {
    let req_bytes = build_mbap(3, 1, &[0x03, 0x00, 0x6B, 0x00, 0x03]);
    let req = parse_frame(&req_bytes, Direction::Request).unwrap();
    assert_eq!(req.pdu.operation(), Operation::Read);
    assert_eq!(req.pdu.address_range(), Some(AddressRange::new(107, 3)));
    assert_eq!(
        req.pdu.body,
        PduBody::ReadHoldingRegistersRequest {
            start_addr: 107,
            quantity: 3
        }
    );

    let resp_bytes = build_mbap(3, 1, &[0x03, 0x06, 0x02, 0x2B, 0x00, 0x00, 0x00, 0x64]);
    let resp = parse_frame(&resp_bytes, Direction::Response).unwrap();
    assert_eq!(
        resp.pdu.body,
        PduBody::ReadHoldingRegistersResponse {
            register_bytes: &[0x02, 0x2B, 0x00, 0x00, 0x00, 0x64]
        }
    );
}

#[test]
fn fc04_read_input_registers_req_and_resp() {
    let req_bytes = build_mbap(4, 1, &[0x04, 0x00, 0x08, 0x00, 0x01]);
    let req = parse_frame(&req_bytes, Direction::Request).unwrap();
    assert_eq!(req.pdu.operation(), Operation::Read);
    assert_eq!(req.pdu.address_range(), Some(AddressRange::new(8, 1)));

    let resp_bytes = build_mbap(4, 1, &[0x04, 0x02, 0x00, 0x0A]);
    let resp = parse_frame(&resp_bytes, Direction::Response).unwrap();
    assert_eq!(
        resp.pdu.body,
        PduBody::ReadInputRegistersResponse {
            register_bytes: &[0x00, 0x0A]
        }
    );
}

#[test]
fn fc05_write_single_coil_req_and_resp() {
    let bytes_on = build_mbap(5, 1, &[0x05, 0x00, 0xAC, 0xFF, 0x00]);
    let f = parse_frame(&bytes_on, Direction::Request).unwrap();
    assert_eq!(f.pdu.operation(), Operation::Write);
    assert_eq!(f.pdu.address_range(), Some(AddressRange::new(0x00AC, 1)));
    assert_eq!(
        f.pdu.body,
        PduBody::WriteSingleCoil {
            output_addr: 0x00AC,
            output_value: 0xFF00
        }
    );

    let bytes_off = build_mbap(5, 1, &[0x05, 0x00, 0xAC, 0x00, 0x00]);
    assert!(parse_frame(&bytes_off, Direction::Response).is_ok());

    let bad = build_mbap(5, 1, &[0x05, 0x00, 0xAC, 0x12, 0x34]);
    assert_eq!(
        parse_frame(&bad, Direction::Request),
        Err(MalformedReason::InvalidCoilValue { value: 0x1234 })
    );
}

#[test]
fn fc06_write_single_register_req_and_resp() {
    let bytes = build_mbap(6, 1, &[0x06, 0x00, 0x01, 0x00, 0x03]);
    let f = parse_frame(&bytes, Direction::Request).unwrap();
    assert_eq!(f.pdu.operation(), Operation::Write);
    assert_eq!(f.pdu.address_range(), Some(AddressRange::new(1, 1)));
    assert_eq!(
        f.pdu.body,
        PduBody::WriteSingleRegister {
            register_addr: 1,
            register_value: 3
        }
    );
    assert!(parse_frame(&bytes, Direction::Response).is_ok());
}

#[test]
fn fc07_read_exception_status_req_and_resp() {
    let req_bytes = build_mbap(7, 1, &[0x07]);
    let req = parse_frame(&req_bytes, Direction::Request).unwrap();
    assert_eq!(req.pdu.operation(), Operation::Diag);
    assert_eq!(req.pdu.body, PduBody::ReadExceptionStatusRequest);

    let resp_bytes = build_mbap(7, 1, &[0x07, 0x6D]);
    let resp = parse_frame(&resp_bytes, Direction::Response).unwrap();
    assert_eq!(
        resp.pdu.body,
        PduBody::ReadExceptionStatusResponse { output_data: 0x6D }
    );
}

#[test]
fn fc08_diagnostics_restart_and_echo() {
    let bytes = build_mbap(8, 1, &[0x08, 0x00, 0x01, 0xFF, 0x00]);
    let f = parse_frame(&bytes, Direction::Request).unwrap();
    assert_eq!(f.pdu.operation(), Operation::Diag);
    assert_eq!(f.pdu.sub_function(), Some(0x0001));
    assert_eq!(
        f.pdu.body,
        PduBody::Diagnostics {
            sub_function: 0x0001,
            data: &[0xFF, 0x00]
        }
    );
    assert!(parse_frame(&bytes, Direction::Response).is_ok());
}

#[test]
fn fc0b_get_comm_event_counter_req_and_resp() {
    let req_bytes = build_mbap(11, 1, &[0x0B]);
    let req = parse_frame(&req_bytes, Direction::Request).unwrap();
    assert_eq!(req.pdu.operation(), Operation::Diag);
    assert_eq!(req.pdu.body, PduBody::GetCommEventCounterRequest);

    let resp_bytes = build_mbap(11, 1, &[0x0B, 0xFF, 0xFF, 0x01, 0x08]);
    let resp = parse_frame(&resp_bytes, Direction::Response).unwrap();
    assert_eq!(
        resp.pdu.body,
        PduBody::GetCommEventCounterResponse {
            status: 0xFFFF,
            event_count: 0x0108
        }
    );
}

#[test]
fn fc0c_get_comm_event_log_req_and_resp() {
    let req_bytes = build_mbap(12, 1, &[0x0C]);
    let req = parse_frame(&req_bytes, Direction::Request).unwrap();
    assert_eq!(req.pdu.operation(), Operation::Diag);
    assert_eq!(req.pdu.body, PduBody::GetCommEventLogRequest);

    let resp_bytes = build_mbap(
        12,
        1,
        &[0x0C, 0x08, 0x00, 0x00, 0x01, 0x08, 0x01, 0x21, 0x20, 0x00],
    );
    let resp = parse_frame(&resp_bytes, Direction::Response).unwrap();
    assert_eq!(
        resp.pdu.body,
        PduBody::GetCommEventLogResponse {
            status: 0x0000,
            event_count: 0x0108,
            message_count: 0x0121,
            events: &[0x20, 0x00]
        }
    );
}

#[test]
fn fc0f_write_multiple_coils_req_and_resp() {
    let req_bytes = build_mbap(15, 1, &[0x0F, 0x00, 0x13, 0x00, 0x0A, 0x02, 0xCD, 0x01]);
    let req = parse_frame(&req_bytes, Direction::Request).unwrap();
    assert_eq!(req.pdu.operation(), Operation::Write);
    assert_eq!(req.pdu.address_range(), Some(AddressRange::new(19, 10)));
    assert_eq!(
        req.pdu.body,
        PduBody::WriteMultipleCoilsRequest {
            start_addr: 19,
            quantity: 10,
            output_values: &[0xCD, 0x01]
        }
    );

    let resp_bytes = build_mbap(15, 1, &[0x0F, 0x00, 0x13, 0x00, 0x0A]);
    let resp = parse_frame(&resp_bytes, Direction::Response).unwrap();
    assert_eq!(
        resp.pdu.body,
        PduBody::WriteMultipleCoilsResponse {
            start_addr: 19,
            quantity: 10
        }
    );
}

#[test]
fn fc10_write_multiple_registers_req_and_resp() {
    let req_bytes = build_mbap(
        16,
        1,
        &[0x10, 0x00, 0x01, 0x00, 0x02, 0x04, 0x00, 0x0A, 0x01, 0x02],
    );
    let req = parse_frame(&req_bytes, Direction::Request).unwrap();
    assert_eq!(req.pdu.operation(), Operation::Write);
    assert_eq!(req.pdu.address_range(), Some(AddressRange::new(1, 2)));
    assert_eq!(
        req.pdu.body,
        PduBody::WriteMultipleRegistersRequest {
            start_addr: 1,
            quantity: 2,
            register_bytes: &[0x00, 0x0A, 0x01, 0x02]
        }
    );

    let resp_bytes = build_mbap(16, 1, &[0x10, 0x00, 0x01, 0x00, 0x02]);
    let resp = parse_frame(&resp_bytes, Direction::Response).unwrap();
    assert_eq!(
        resp.pdu.body,
        PduBody::WriteMultipleRegistersResponse {
            start_addr: 1,
            quantity: 2
        }
    );
}

#[test]
fn fc11_report_server_id_req_and_resp() {
    let req_bytes = build_mbap(17, 1, &[0x11]);
    let req = parse_frame(&req_bytes, Direction::Request).unwrap();
    assert_eq!(req.pdu.operation(), Operation::Diag);
    assert_eq!(req.pdu.body, PduBody::ReportServerIdRequest);

    let resp_bytes = build_mbap(17, 1, &[0x11, 0x04, 0x01, 0xFF, 0x4F, 0x54]);
    let resp = parse_frame(&resp_bytes, Direction::Response).unwrap();
    assert_eq!(
        resp.pdu.body,
        PduBody::ReportServerIdResponse {
            data: &[0x01, 0xFF, 0x4F, 0x54]
        }
    );
}

#[test]
fn fc14_read_file_record_req_and_resp() {
    let req_pdu = [
        0x14, 0x0E, 0x06, 0x00, 0x04, 0x00, 0x01, 0x00, 0x02, 0x06, 0x00, 0x03, 0x00, 0x09, 0x00,
        0x02,
    ];
    let req_bytes = build_mbap(20, 1, &req_pdu);
    let req = parse_frame(&req_bytes, Direction::Request).unwrap();
    assert_eq!(req.pdu.operation(), Operation::Read);
    assert!(matches!(
        req.pdu.body,
        PduBody::ReadFileRecordRequest { .. }
    ));

    let resp_pdu = [
        0x14, 0x0C, 0x05, 0x06, 0x0D, 0xFE, 0x00, 0x20, 0x05, 0x06, 0x33, 0xCD, 0x00, 0x40,
    ];
    let resp_bytes = build_mbap(20, 1, &resp_pdu);
    let resp = parse_frame(&resp_bytes, Direction::Response).unwrap();
    assert!(matches!(
        resp.pdu.body,
        PduBody::ReadFileRecordResponse { .. }
    ));
}

#[test]
fn fc15_write_file_record_req_and_resp() {
    let pdu = [
        0x15, 0x0D, 0x06, 0x00, 0x04, 0x00, 0x07, 0x00, 0x03, 0x06, 0xAF, 0x04, 0xBE, 0x10, 0x0D,
    ];
    let bytes = build_mbap(21, 1, &pdu);
    let req = parse_frame(&bytes, Direction::Request).unwrap();
    assert_eq!(req.pdu.operation(), Operation::Write);
    assert!(matches!(req.pdu.body, PduBody::WriteFileRecord { .. }));
    assert!(parse_frame(&bytes, Direction::Response).is_ok());
}

#[test]
fn fc16_mask_write_register_req_and_resp() {
    let pdu = [0x16, 0x00, 0x04, 0x00, 0xF2, 0x00, 0x25];
    let bytes = build_mbap(22, 1, &pdu);
    let f = parse_frame(&bytes, Direction::Request).unwrap();
    assert_eq!(f.pdu.operation(), Operation::Write);
    assert_eq!(f.pdu.address_range(), Some(AddressRange::new(4, 1)));
    assert_eq!(
        f.pdu.body,
        PduBody::MaskWriteRegister {
            reference_addr: 4,
            and_mask: 0x00F2,
            or_mask: 0x0025
        }
    );
    assert!(parse_frame(&bytes, Direction::Response).is_ok());
}

#[test]
fn fc17_read_write_multiple_registers_req_and_resp() {
    let req_pdu = [
        0x17, 0x00, 0x03, 0x00, 0x06, 0x00, 0x0E, 0x00, 0x03, 0x06, 0x00, 0xFF, 0x00, 0xFF, 0x00,
        0xFF,
    ];
    let req_bytes = build_mbap(23, 1, &req_pdu);
    let req = parse_frame(&req_bytes, Direction::Request).unwrap();
    assert_eq!(req.pdu.operation(), Operation::Write);
    assert_eq!(req.pdu.address_range(), Some(AddressRange::new(14, 3)));
    assert_eq!(
        req.pdu.body,
        PduBody::ReadWriteMultipleRegistersRequest {
            read_start_addr: 3,
            read_quantity: 6,
            write_start_addr: 14,
            write_quantity: 3,
            write_register_bytes: &[0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF],
        }
    );

    let resp_pdu = [0x17, 0x04, 0x00, 0xFE, 0x0A, 0xCD];
    let resp_bytes = build_mbap(23, 1, &resp_pdu);
    let resp = parse_frame(&resp_bytes, Direction::Response).unwrap();
    assert_eq!(
        resp.pdu.body,
        PduBody::ReadWriteMultipleRegistersResponse {
            read_register_bytes: &[0x00, 0xFE, 0x0A, 0xCD]
        }
    );
}

#[test]
fn fc18_read_fifo_queue_req_and_resp() {
    let req_bytes = build_mbap(24, 1, &[0x18, 0x04, 0xDE]);
    let req = parse_frame(&req_bytes, Direction::Request).unwrap();
    assert_eq!(req.pdu.operation(), Operation::Read);
    assert_eq!(req.pdu.address_range(), Some(AddressRange::new(0x04DE, 1)));
    assert_eq!(
        req.pdu.body,
        PduBody::ReadFifoQueueRequest {
            fifo_pointer_addr: 0x04DE
        }
    );

    let resp_bytes = build_mbap(
        24,
        1,
        &[0x18, 0x00, 0x06, 0x00, 0x02, 0x01, 0xB8, 0x12, 0x84],
    );
    let resp = parse_frame(&resp_bytes, Direction::Response).unwrap();
    assert_eq!(
        resp.pdu.body,
        PduBody::ReadFifoQueueResponse {
            fifo_count: 2,
            fifo_register_bytes: &[0x01, 0xB8, 0x12, 0x84]
        }
    );
}

#[test]
fn fc2b_mei_read_device_id_and_canopen() {
    let req_bytes = build_mbap(43, 1, &[0x2B, 0x0E, 0x01, 0x00]);
    let req = parse_frame(&req_bytes, Direction::Request).unwrap();
    assert_eq!(req.pdu.operation(), Operation::Diag);
    assert_eq!(req.pdu.sub_function(), Some(0x0E));
    assert_eq!(
        req.pdu.body,
        PduBody::MeiReadDeviceIdRequest {
            read_device_id_code: 0x01,
            object_id: 0x00
        }
    );

    let resp_pdu = [
        0x2B, 0x0E, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x07, b'O', b'p', b'e', b'n', b'P', b'L',
        b'C',
    ];
    let resp_bytes = build_mbap(43, 1, &resp_pdu);
    let resp = parse_frame(&resp_bytes, Direction::Response).unwrap();
    assert!(matches!(
        resp.pdu.body,
        PduBody::MeiReadDeviceIdResponse {
            number_of_objects: 1,
            ..
        }
    ));

    let can_bytes = build_mbap(44, 1, &[0x2B, 0x0D, 0xAA, 0xBB]);
    let can = parse_frame(&can_bytes, Direction::Request).unwrap();
    assert_eq!(
        can.pdu.body,
        PduBody::MeiOther {
            mei_type: MeiType::CanopenGeneralReference,
            data: &[0xAA, 0xBB]
        }
    );
}

#[test]
fn exception_responses_and_user_defined() {
    let ex_bytes = build_mbap(99, 1, &[0x83, 0x02]);
    let ex = parse_frame(&ex_bytes, Direction::Response).unwrap();
    assert_eq!(ex.pdu.function_code, 0x83);
    assert_eq!(ex.pdu.operation(), Operation::Read);
    assert_eq!(
        ex.pdu.exception_code(),
        Some(ExceptionCode::IllegalDataAddress)
    );

    let bad_dir = parse_frame(&ex_bytes, Direction::Request);
    assert!(matches!(
        bad_dir,
        Err(MalformedReason::UnexpectedExceptionDirection {
            function_code: 0x83
        })
    ));

    let ud_bytes = build_mbap(100, 1, &[65, 0x01, 0x02]);
    let ud = parse_frame(&ud_bytes, Direction::Request).unwrap();
    assert_eq!(ud.pdu.operation(), Operation::Other);
    assert_eq!(
        ud.pdu.body,
        PduBody::UserDefined {
            data: &[0x01, 0x02]
        }
    );
}

#[test]
fn malformed_mbap_and_stream_resync() {
    let bad_proto = [
        0x00, 0x01, 0x00, 0x01, 0x00, 0x06, 0x01, 0x03, 0x00, 0x00, 0x00, 0x01,
    ];
    let good = build_mbap(2, 1, &[0x03, 0x00, 0x0A, 0x00, 0x05]);

    let mut decoder = ModbusStreamDecoder::new(Direction::Request, 4096);
    let mut events = Vec::new();
    let mut combined = Vec::new();
    combined.extend_from_slice(&bad_proto);
    combined.extend_from_slice(&good);

    decoder.push(&combined, &mut events);
    assert_eq!(events.len(), 2);
    assert!(matches!(
        events[0],
        FrameEvent::Malformed {
            reason: MalformedReason::InvalidProtocolId { protocol_id: 1 },
            ..
        }
    ));
    assert!(matches!(
        events[1],
        FrameEvent::Valid {
            mbap: MbapHeader {
                transaction_id: 2,
                ..
            },
            function_code: 0x03,
            ..
        }
    ));
}
