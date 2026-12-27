use ot_detect::{AlertDeduplicator, AttackMapping, OcsfAlert, Severity, TransactionCorrelator};
use ot_events::{Protocol, SecurityEvent, Timestamp};
use ot_proto_modbus::{AddressRange, Direction, ExceptionCode, Operation};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

fn mk(
    ts_s: i64,
    ts_ns: u32,
    dir: Direction,
    tx: u16,
    fc: u8,
    range: Option<AddressRange>,
) -> SecurityEvent {
    SecurityEvent {
        ts: Timestamp::new(ts_s, ts_ns),
        sensor: "s1".to_owned(),
        zone: "cell-a".to_owned(),
        flow_id: "flw_1".to_owned(),
        src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 50000),
        dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 502),
        proto: Protocol::ModbusTcp,
        direction: Some(dir),
        transaction_id: Some(tx),
        unit_id: Some(1),
        function_code: Some(fc),
        op: Operation::Read,
        address_range: range,
        sub_function: None,
        exception: if fc & 0x80 != 0 {
            Some(ExceptionCode::IllegalDataAddress)
        } else {
            None
        },
        malformed: None,
    }
}

#[test]
fn correlator_measures_latency_enriches_exceptions_and_flags_orphans() {
    let mut corr = TransactionCorrelator::new(128, 30);

    let req = mk(
        100,
        10_000_000,
        Direction::Request,
        42,
        0x03,
        Some(AddressRange::new(200, 4)),
    );
    assert!(corr.observe(&req).is_none());

    // Exception response 15.5 ms later
    let resp = mk(100, 25_500_000, Direction::Response, 42, 0x83, None);
    let r = corr.observe(&resp).unwrap();
    assert!(!r.orphaned_response);
    assert!(!r.fc_mismatch);
    assert_eq!(r.original_address_range, Some(AddressRange::new(200, 4)));
    assert!((r.latency_ms.unwrap() - 15.5).abs() < 0.01);

    // Orphaned response with unknown tx=999
    let orphan = mk(101, 0, Direction::Response, 999, 0x03, None);
    let r2 = corr.observe(&orphan).unwrap();
    assert!(r2.orphaned_response);
    assert_eq!(corr.orphaned_count, 1);

    // FC mismatch response (request FC 0x03, response FC 0x06)
    corr.observe(&mk(102, 0, Direction::Request, 77, 0x03, None));
    let mismatch = corr
        .observe(&mk(102, 5_000_000, Direction::Response, 77, 0x06, None))
        .unwrap();
    assert!(mismatch.fc_mismatch);
}

#[test]
fn alert_deduplicator_collapses_burst_and_reports_count() {
    let mut dedup = AlertDeduplicator::new(10, 128);
    let base_ev = mk(
        1000,
        0,
        Direction::Request,
        1,
        0x06,
        Some(AddressRange::new(1, 1)),
    );
    let mk_alert = |ts: i64| {
        let mut ev = base_ev.clone();
        ev.ts = Timestamp::new(ts, 0);
        OcsfAlert::from_event(
            &ev,
            "R-MOD-001",
            "Write",
            "Unauthorized write",
            Severity::High,
            vec![AttackMapping {
                technique_id: "T0855".to_owned(),
                technique_name: "Unauthorized Command Message".to_owned(),
                tactic: "Impair Process Control".to_owned(),
            }],
        )
    };

    // First fires
    assert!(dedup.filter(mk_alert(1000)).is_some());
    // Next 4 within 10s window are suppressed
    for t in 1001..=1004 {
        assert!(dedup.filter(mk_alert(t)).is_none());
    }
    assert_eq!(dedup.total_suppressed, 4);

    // After 10s window expires, fires again and notes 4 collapsed alerts
    let next = dedup.filter(mk_alert(1011)).unwrap();
    assert!(next.message.contains("4 similar alerts deduplicated"));
}
