use std::path::PathBuf;

use ot_monitor::{PipelineConfig, process_pcap};
use ot_proto_modbus::{AddressRange, Direction, ExceptionCode, Operation};

fn fixture_path(name: &str) -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("tests")
        .join("fixtures")
        .join(name)
}

#[test]
fn pcap_pdu_split_across_2_segments() {
    let cfg = PipelineConfig::default();
    let mut events = Vec::new();
    let summary = process_pcap(fixture_path("modbus_split_2_segments.pcap"), &cfg, |ev| {
        events.push(ev);
    })
    .unwrap();

    assert_eq!(summary.malformed_events, 0);
    assert_eq!(events.len(), 2);

    // Request: FC 0x03 Read Holding Registers start=100, count=5
    assert_eq!(events[0].direction, Some(Direction::Request));
    assert_eq!(events[0].unit_id, Some(1));
    assert_eq!(events[0].function_code, Some(0x03));
    assert_eq!(events[0].op, Operation::Read);
    assert_eq!(events[0].address_range, Some(AddressRange::new(100, 5)));
    assert!(events[0].malformed.is_none());

    // Response: FC 0x03
    assert_eq!(events[1].direction, Some(Direction::Response));
    assert_eq!(events[1].function_code, Some(0x03));
    assert_eq!(events[1].flow_id, events[0].flow_id);
}

#[test]
fn pcap_pdu_split_across_3_segments_including_mbap_header() {
    let cfg = PipelineConfig::default();
    let mut events = Vec::new();
    let summary = process_pcap(fixture_path("modbus_split_3_segments.pcap"), &cfg, |ev| {
        events.push(ev);
    })
    .unwrap();

    assert_eq!(summary.malformed_events, 0);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].unit_id, Some(2));
    assert_eq!(events[0].function_code, Some(0x10));
    assert_eq!(events[0].op, Operation::Write);
    assert_eq!(events[0].address_range, Some(AddressRange::new(400, 2)));
}

#[test]
fn pcap_multiple_pdus_in_single_segment() {
    let cfg = PipelineConfig::default();
    let mut events = Vec::new();
    let summary = process_pcap(
        fixture_path("modbus_multi_pdu_single_segment.pcap"),
        &cfg,
        |ev| events.push(ev),
    )
    .unwrap();

    assert_eq!(summary.malformed_events, 0);
    assert_eq!(events.len(), 3);
    assert_eq!(events[0].function_code, Some(0x01));
    assert_eq!(events[0].op, Operation::Read);
    assert_eq!(events[1].function_code, Some(0x06));
    assert_eq!(events[1].op, Operation::Write);
    assert_eq!(events[1].address_range, Some(AddressRange::new(50, 1)));
    assert_eq!(events[2].function_code, Some(0x2B));
    assert_eq!(events[2].op, Operation::Diag);
    assert_eq!(events[2].sub_function, Some(0x0E));
}

#[test]
fn pcap_out_of_order_and_retransmission() {
    let cfg = PipelineConfig::default();
    let mut events = Vec::new();
    let summary = process_pcap(
        fixture_path("modbus_ooo_and_retransmission.pcap"),
        &cfg,
        |ev| events.push(ev),
    )
    .unwrap();

    assert_eq!(summary.malformed_events, 0);
    assert!(summary.flow_stats.total_retransmitted_bytes > 0);
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].function_code, Some(0x03));
    assert_eq!(events[1].function_code, Some(0x06));
    assert_eq!(events[1].address_range, Some(AddressRange::new(10, 1)));
}

#[test]
fn pcap_malformed_and_exception_events_are_reported() {
    let cfg = PipelineConfig::default();
    let mut events = Vec::new();
    let summary = process_pcap(
        fixture_path("modbus_malformed_and_exceptions.pcap"),
        &cfg,
        |ev| events.push(ev),
    )
    .unwrap();

    assert_eq!(summary.malformed_events, 2);
    assert_eq!(events.len(), 4);

    // 1. Invalid protocol_id -> malformed event
    assert!(events[0].malformed.is_some());
    assert_eq!(
        events[0].malformed.as_ref().unwrap().reason,
        "invalid_protocol_id"
    );

    // 2. Valid FC 0x03 request after resync
    assert!(events[1].malformed.is_none());
    assert_eq!(events[1].function_code, Some(0x03));

    // 3. Invalid coil value on FC 0x05 -> malformed event
    assert!(events[2].malformed.is_some());
    assert_eq!(
        events[2].malformed.as_ref().unwrap().reason,
        "invalid_coil_value"
    );

    // 4. Server exception response 0x83 (Illegal Data Address)
    assert!(events[3].malformed.is_none());
    assert_eq!(events[3].function_code, Some(0x83));
    assert_eq!(events[3].exception, Some(ExceptionCode::IllegalDataAddress));
}
