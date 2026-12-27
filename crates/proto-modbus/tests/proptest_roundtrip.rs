use ot_proto_modbus::codec::encode_frame;
use ot_proto_modbus::{
    Direction, ExceptionCode, MbapHeader, MeiType, ModbusFrame, ModbusPdu, ModbusStreamDecoder,
    PduBody, parse_frame, parse_pdu,
};
use proptest::prelude::*;

#[derive(Debug, Clone)]
enum OwnedCase {
    ReadCoilsReq(u16, u16),
    ReadCoilsResp(Vec<u8>),
    ReadDiscreteInputsReq(u16, u16),
    ReadDiscreteInputsResp(Vec<u8>),
    ReadHoldingRegsReq(u16, u16),
    ReadHoldingRegsResp(Vec<u8>),
    ReadInputRegsReq(u16, u16),
    ReadInputRegsResp(Vec<u8>),
    WriteSingleCoil(Direction, u16, u16),
    WriteSingleReg(Direction, u16, u16),
    ReadExceptionStatusReq,
    ReadExceptionStatusResp(u8),
    Diagnostics(Direction, u16, Vec<u8>),
    GetCommEventCounterReq,
    GetCommEventCounterResp(u16, u16),
    GetCommEventLogReq,
    GetCommEventLogResp(u16, u16, u16, Vec<u8>),
    WriteMultipleCoilsReq(u16, u16, Vec<u8>),
    WriteMultipleCoilsResp(u16, u16),
    WriteMultipleRegsReq(u16, u16, Vec<u8>),
    WriteMultipleRegsResp(u16, u16),
    ReportServerIdReq,
    ReportServerIdResp(Vec<u8>),
    ReadFileRecordReq(Vec<u8>),
    ReadFileRecordResp(Vec<u8>),
    WriteFileRecord(Direction, Vec<u8>),
    MaskWriteReg(Direction, u16, u16, u16),
    ReadWriteMultipleRegsReq(u16, u16, u16, u16, Vec<u8>),
    ReadWriteMultipleRegsResp(Vec<u8>),
    ReadFifoQueueReq(u16),
    ReadFifoQueueResp(u16, Vec<u8>),
    MeiReadDevIdReq(u8, u8),
    MeiReadDevIdResp(u8, u8, u8, u8, u8, Vec<u8>),
    MeiCanopen(Direction, Vec<u8>),
    Exception(u8, u8),
}

fn arb_dir() -> impl Strategy<Value = Direction> {
    prop_oneof![Just(Direction::Request), Just(Direction::Response)]
}

fn arb_owned_case() -> impl Strategy<Value = OwnedCase> {
    prop_oneof![
        (any::<u16>(), 1u16..=2000).prop_map(|(a, q)| OwnedCase::ReadCoilsReq(a, q)),
        prop::collection::vec(any::<u8>(), 1..=250).prop_map(OwnedCase::ReadCoilsResp),
        (any::<u16>(), 1u16..=2000).prop_map(|(a, q)| OwnedCase::ReadDiscreteInputsReq(a, q)),
        prop::collection::vec(any::<u8>(), 1..=250).prop_map(OwnedCase::ReadDiscreteInputsResp),
        (any::<u16>(), 1u16..=125).prop_map(|(a, q)| OwnedCase::ReadHoldingRegsReq(a, q)),
        (1usize..=125)
            .prop_flat_map(|n| prop::collection::vec(any::<u8>(), n * 2))
            .prop_map(OwnedCase::ReadHoldingRegsResp),
        (any::<u16>(), 1u16..=125).prop_map(|(a, q)| OwnedCase::ReadInputRegsReq(a, q)),
        (1usize..=125)
            .prop_flat_map(|n| prop::collection::vec(any::<u8>(), n * 2))
            .prop_map(OwnedCase::ReadInputRegsResp),
        (
            arb_dir(),
            any::<u16>(),
            prop_oneof![Just(0x0000u16), Just(0xFF00u16)]
        )
            .prop_map(|(d, a, v)| OwnedCase::WriteSingleCoil(d, a, v)),
        (arb_dir(), any::<u16>(), any::<u16>())
            .prop_map(|(d, a, v)| OwnedCase::WriteSingleReg(d, a, v)),
        Just(OwnedCase::ReadExceptionStatusReq),
        any::<u8>().prop_map(OwnedCase::ReadExceptionStatusResp),
        (
            arb_dir(),
            any::<u16>(),
            (1usize..=32).prop_flat_map(|n| prop::collection::vec(any::<u8>(), n * 2))
        )
            .prop_map(|(d, sf, data)| OwnedCase::Diagnostics(d, sf, data)),
        Just(OwnedCase::GetCommEventCounterReq),
        (any::<u16>(), any::<u16>()).prop_map(|(s, c)| OwnedCase::GetCommEventCounterResp(s, c)),
        Just(OwnedCase::GetCommEventLogReq),
        (
            any::<u16>(),
            any::<u16>(),
            any::<u16>(),
            prop::collection::vec(any::<u8>(), 0..=64)
        )
            .prop_map(|(s, e, m, ev)| OwnedCase::GetCommEventLogResp(s, e, m, ev)),
        (any::<u16>(), 1u16..=1968).prop_flat_map(|(a, q)| {
            let bc = usize::from(q).div_ceil(8);
            prop::collection::vec(any::<u8>(), bc)
                .prop_map(move |v| OwnedCase::WriteMultipleCoilsReq(a, q, v))
        }),
        (any::<u16>(), 1u16..=1968).prop_map(|(a, q)| OwnedCase::WriteMultipleCoilsResp(a, q)),
        (any::<u16>(), 1u16..=123).prop_flat_map(|(a, q)| {
            prop::collection::vec(any::<u8>(), usize::from(q) * 2)
                .prop_map(move |v| OwnedCase::WriteMultipleRegsReq(a, q, v))
        }),
        (any::<u16>(), 1u16..=123).prop_map(|(a, q)| OwnedCase::WriteMultipleRegsResp(a, q)),
        Just(OwnedCase::ReportServerIdReq),
        prop::collection::vec(any::<u8>(), 1..=64).prop_map(OwnedCase::ReportServerIdResp),
        // FC 0x14 Read File Record request (1..=4 sub-requests of 7 bytes each)
        (1usize..=4).prop_flat_map(|n| {
            prop::collection::vec((any::<u16>(), any::<u16>(), 1u16..=20), n).prop_map(|subs| {
                let mut v = Vec::with_capacity(subs.len() * 7);
                for (file, rec, len) in subs {
                    v.push(0x06);
                    v.extend_from_slice(&file.to_be_bytes());
                    v.extend_from_slice(&rec.to_be_bytes());
                    v.extend_from_slice(&len.to_be_bytes());
                }
                OwnedCase::ReadFileRecordReq(v)
            })
        }),
        // FC 0x14 Read File Record response
        (1usize..=3).prop_flat_map(|n| {
            prop::collection::vec(
                (1usize..=8).prop_flat_map(|regs| prop::collection::vec(any::<u8>(), regs * 2)),
                n,
            )
            .prop_map(|subs| {
                let mut v = Vec::new();
                for data in subs {
                    v.push((1 + data.len()) as u8);
                    v.push(0x06);
                    v.extend_from_slice(&data);
                }
                OwnedCase::ReadFileRecordResp(v)
            })
        }),
        // FC 0x15 Write File Record
        (
            arb_dir(),
            any::<u16>(),
            any::<u16>(),
            (1usize..=8).prop_flat_map(|regs| prop::collection::vec(any::<u8>(), regs * 2))
        )
            .prop_map(|(d, file, rec, data)| {
                let mut v = Vec::with_capacity(7 + data.len());
                v.push(0x06);
                v.extend_from_slice(&file.to_be_bytes());
                v.extend_from_slice(&rec.to_be_bytes());
                v.extend_from_slice(&((data.len() / 2) as u16).to_be_bytes());
                v.extend_from_slice(&data);
                OwnedCase::WriteFileRecord(d, v)
            }),
        (arb_dir(), any::<u16>(), any::<u16>(), any::<u16>())
            .prop_map(|(d, a, and_m, or_m)| OwnedCase::MaskWriteReg(d, a, and_m, or_m)),
        (any::<u16>(), 1u16..=125, any::<u16>(), 1u16..=121).prop_flat_map(|(ra, rq, wa, wq)| {
            prop::collection::vec(any::<u8>(), usize::from(wq) * 2)
                .prop_map(move |v| OwnedCase::ReadWriteMultipleRegsReq(ra, rq, wa, wq, v))
        }),
        (1usize..=125)
            .prop_flat_map(|n| prop::collection::vec(any::<u8>(), n * 2))
            .prop_map(OwnedCase::ReadWriteMultipleRegsResp),
        any::<u16>().prop_map(OwnedCase::ReadFifoQueueReq),
        (0u16..=31).prop_flat_map(|cnt| {
            prop::collection::vec(any::<u8>(), usize::from(cnt) * 2)
                .prop_map(move |v| OwnedCase::ReadFifoQueueResp(cnt, v))
        }),
        (1u8..=4, any::<u8>()).prop_map(|(c, o)| OwnedCase::MeiReadDevIdReq(c, o)),
        (
            1u8..=4,
            any::<u8>(),
            prop_oneof![Just(0x00u8), Just(0xFFu8)],
            any::<u8>(),
            prop::collection::vec(
                (any::<u8>(), prop::collection::vec(any::<u8>(), 0..=16)),
                0..=5
            )
        )
            .prop_map(|(code, conf, more, next, objs)| {
                let mut raw = Vec::new();
                for (id, val) in &objs {
                    raw.push(*id);
                    raw.push(val.len() as u8);
                    raw.extend_from_slice(val);
                }
                OwnedCase::MeiReadDevIdResp(code, conf, more, next, objs.len() as u8, raw)
            }),
        (arb_dir(), prop::collection::vec(any::<u8>(), 0..=32))
            .prop_map(|(d, data)| OwnedCase::MeiCanopen(d, data)),
        (1u8..=127, any::<u8>()).prop_map(|(orig_fc, exc)| OwnedCase::Exception(orig_fc, exc)),
    ]
}

impl OwnedCase {
    fn as_frame(&self, tx_id: u16, unit_id: u8) -> (Direction, ModbusPdu<'_>, MbapHeader) {
        let (dir, fc, body) = match self {
            Self::ReadCoilsReq(start_addr, quantity) => (
                Direction::Request,
                0x01,
                PduBody::ReadCoilsRequest {
                    start_addr: *start_addr,
                    quantity: *quantity,
                },
            ),
            Self::ReadCoilsResp(v) => (
                Direction::Response,
                0x01,
                PduBody::ReadCoilsResponse { coil_status: v },
            ),
            Self::ReadDiscreteInputsReq(start_addr, quantity) => (
                Direction::Request,
                0x02,
                PduBody::ReadDiscreteInputsRequest {
                    start_addr: *start_addr,
                    quantity: *quantity,
                },
            ),
            Self::ReadDiscreteInputsResp(v) => (
                Direction::Response,
                0x02,
                PduBody::ReadDiscreteInputsResponse { input_status: v },
            ),
            Self::ReadHoldingRegsReq(start_addr, quantity) => (
                Direction::Request,
                0x03,
                PduBody::ReadHoldingRegistersRequest {
                    start_addr: *start_addr,
                    quantity: *quantity,
                },
            ),
            Self::ReadHoldingRegsResp(v) => (
                Direction::Response,
                0x03,
                PduBody::ReadHoldingRegistersResponse { register_bytes: v },
            ),
            Self::ReadInputRegsReq(start_addr, quantity) => (
                Direction::Request,
                0x04,
                PduBody::ReadInputRegistersRequest {
                    start_addr: *start_addr,
                    quantity: *quantity,
                },
            ),
            Self::ReadInputRegsResp(v) => (
                Direction::Response,
                0x04,
                PduBody::ReadInputRegistersResponse { register_bytes: v },
            ),
            Self::WriteSingleCoil(d, addr, val) => (
                *d,
                0x05,
                PduBody::WriteSingleCoil {
                    output_addr: *addr,
                    output_value: *val,
                },
            ),
            Self::WriteSingleReg(d, addr, val) => (
                *d,
                0x06,
                PduBody::WriteSingleRegister {
                    register_addr: *addr,
                    register_value: *val,
                },
            ),
            Self::ReadExceptionStatusReq => (
                Direction::Request,
                0x07,
                PduBody::ReadExceptionStatusRequest,
            ),
            Self::ReadExceptionStatusResp(b) => (
                Direction::Response,
                0x07,
                PduBody::ReadExceptionStatusResponse { output_data: *b },
            ),
            Self::Diagnostics(d, sf, data) => (
                *d,
                0x08,
                PduBody::Diagnostics {
                    sub_function: *sf,
                    data,
                },
            ),
            Self::GetCommEventCounterReq => (
                Direction::Request,
                0x0B,
                PduBody::GetCommEventCounterRequest,
            ),
            Self::GetCommEventCounterResp(status, event_count) => (
                Direction::Response,
                0x0B,
                PduBody::GetCommEventCounterResponse {
                    status: *status,
                    event_count: *event_count,
                },
            ),
            Self::GetCommEventLogReq => (Direction::Request, 0x0C, PduBody::GetCommEventLogRequest),
            Self::GetCommEventLogResp(status, event_count, message_count, events) => (
                Direction::Response,
                0x0C,
                PduBody::GetCommEventLogResponse {
                    status: *status,
                    event_count: *event_count,
                    message_count: *message_count,
                    events,
                },
            ),
            Self::WriteMultipleCoilsReq(start_addr, quantity, output_values) => (
                Direction::Request,
                0x0F,
                PduBody::WriteMultipleCoilsRequest {
                    start_addr: *start_addr,
                    quantity: *quantity,
                    output_values,
                },
            ),
            Self::WriteMultipleCoilsResp(start_addr, quantity) => (
                Direction::Response,
                0x0F,
                PduBody::WriteMultipleCoilsResponse {
                    start_addr: *start_addr,
                    quantity: *quantity,
                },
            ),
            Self::WriteMultipleRegsReq(start_addr, quantity, register_bytes) => (
                Direction::Request,
                0x10,
                PduBody::WriteMultipleRegistersRequest {
                    start_addr: *start_addr,
                    quantity: *quantity,
                    register_bytes,
                },
            ),
            Self::WriteMultipleRegsResp(start_addr, quantity) => (
                Direction::Response,
                0x10,
                PduBody::WriteMultipleRegistersResponse {
                    start_addr: *start_addr,
                    quantity: *quantity,
                },
            ),
            Self::ReportServerIdReq => (Direction::Request, 0x11, PduBody::ReportServerIdRequest),
            Self::ReportServerIdResp(data) => (
                Direction::Response,
                0x11,
                PduBody::ReportServerIdResponse { data },
            ),
            Self::ReadFileRecordReq(sub_requests) => (
                Direction::Request,
                0x14,
                PduBody::ReadFileRecordRequest { sub_requests },
            ),
            Self::ReadFileRecordResp(sub_responses) => (
                Direction::Response,
                0x14,
                PduBody::ReadFileRecordResponse { sub_responses },
            ),
            Self::WriteFileRecord(d, sub_records) => {
                (*d, 0x15, PduBody::WriteFileRecord { sub_records })
            }
            Self::MaskWriteReg(d, reference_addr, and_mask, or_mask) => (
                *d,
                0x16,
                PduBody::MaskWriteRegister {
                    reference_addr: *reference_addr,
                    and_mask: *and_mask,
                    or_mask: *or_mask,
                },
            ),
            Self::ReadWriteMultipleRegsReq(ra, rq, wa, wq, bytes) => (
                Direction::Request,
                0x17,
                PduBody::ReadWriteMultipleRegistersRequest {
                    read_start_addr: *ra,
                    read_quantity: *rq,
                    write_start_addr: *wa,
                    write_quantity: *wq,
                    write_register_bytes: bytes,
                },
            ),
            Self::ReadWriteMultipleRegsResp(read_register_bytes) => (
                Direction::Response,
                0x17,
                PduBody::ReadWriteMultipleRegistersResponse {
                    read_register_bytes,
                },
            ),
            Self::ReadFifoQueueReq(fifo_pointer_addr) => (
                Direction::Request,
                0x18,
                PduBody::ReadFifoQueueRequest {
                    fifo_pointer_addr: *fifo_pointer_addr,
                },
            ),
            Self::ReadFifoQueueResp(fifo_count, fifo_register_bytes) => (
                Direction::Response,
                0x18,
                PduBody::ReadFifoQueueResponse {
                    fifo_count: *fifo_count,
                    fifo_register_bytes,
                },
            ),
            Self::MeiReadDevIdReq(code, obj) => (
                Direction::Request,
                0x2B,
                PduBody::MeiReadDeviceIdRequest {
                    read_device_id_code: *code,
                    object_id: *obj,
                },
            ),
            Self::MeiReadDevIdResp(code, conf, more, next, num, raw) => (
                Direction::Response,
                0x2B,
                PduBody::MeiReadDeviceIdResponse {
                    read_device_id_code: *code,
                    conformity_level: *conf,
                    more_follows: *more,
                    next_object_id: *next,
                    number_of_objects: *num,
                    objects_raw: raw,
                },
            ),
            Self::MeiCanopen(d, data) => (
                *d,
                0x2B,
                PduBody::MeiOther {
                    mei_type: MeiType::CanopenGeneralReference,
                    data,
                },
            ),
            Self::Exception(orig_fc, exc) => (
                Direction::Response,
                orig_fc | 0x80,
                PduBody::Exception {
                    original_fc: *orig_fc,
                    exception_code: ExceptionCode::from_u8(*exc),
                },
            ),
        };
        let pdu = ModbusPdu {
            function_code: fc,
            body,
        };
        let mbap = MbapHeader {
            transaction_id: tx_id,
            protocol_id: 0,
            length: 0, // filled by encode_frame
            unit_id,
        };
        (dir, pdu, mbap)
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn roundtrip_all_public_function_codes(
        tx_id in any::<u16>(),
        unit_id in any::<u8>(),
        case in arb_owned_case(),
    ) {
        let (dir, pdu, mut mbap) = case.as_frame(tx_id, unit_id);
        let original = ModbusFrame { mbap, direction: dir, pdu };
        let mut wire = Vec::new();
        encode_frame(&original, &mut wire);
        mbap.length = (wire.len() - 6) as u16;
        let expected = ModbusFrame {
            mbap,
            direction: dir,
            pdu: original.pdu,
        };

        let parsed = parse_frame(&wire, dir).expect("valid encoded frame must parse");
        prop_assert_eq!(parsed, expected);
    }

    #[test]
    fn parser_never_panics_on_arbitrary_bytes(
        bytes in prop::collection::vec(any::<u8>(), 0..=300),
        dir in arb_dir(),
    ) {
        let _ = parse_frame(&bytes, dir);
        let _ = parse_pdu(&bytes, dir);
        let mut dec = ModbusStreamDecoder::new(dir, 1024);
        let mut events = Vec::new();
        dec.push(&bytes, &mut events);
        dec.finish(&mut events);
        prop_assert!(dec.buffered_bytes() <= 1024);
    }
}
