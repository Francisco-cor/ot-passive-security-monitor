use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use ot_detect::{
    AssetRegistry, AssetRole, BaselineLearner, ChangeWindowCalendar, PassiveInventory, RuleEngine,
    RuleSet, SiemSink, lookup_oui_vendor,
};
use ot_events::{MalformedInfo, Protocol, SecurityEvent, Timestamp};
use ot_proto_modbus::{AddressRange, Direction, ExceptionCode, Operation};

const GW_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 10, 1, 5));
const ENG_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 10, 1, 10));
const PLC_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 10, 1, 20));
const OFFICE_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 10, 99, 50));

fn make_event(
    ts_secs: i64,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    dir: Direction,
    fc: u8,
    op: Operation,
    range: Option<AddressRange>,
) -> SecurityEvent {
    let (src_port, dst_port) = match dir {
        Direction::Request => (50123, 502),
        Direction::Response => (502, 50123),
    };
    SecurityEvent {
        ts: Timestamp::new(ts_secs, 0),
        sensor: "sensor-lab-01".to_owned(),
        zone: "cell-a".to_owned(),
        flow_id: "flw_test_0001".to_owned(),
        src: SocketAddr::new(src_ip, src_port),
        dst: SocketAddr::new(dst_ip, dst_port),
        proto: Protocol::ModbusTcp,
        direction: Some(dir),
        transaction_id: Some(1),
        unit_id: Some(1),
        function_code: Some(fc),
        op,
        address_range: range,
        sub_function: None,
        exception: None,
        malformed: None,
    }
}

fn lab_registry() -> AssetRegistry {
    let yaml = include_str!("../../../config/registry_lab.yaml");
    AssetRegistry::from_yaml(yaml).unwrap()
}

fn lab_rules() -> RuleSet {
    let yaml = include_str!("../../../config/rules/modbus_default.yaml");
    RuleSet::from_yaml(yaml).unwrap()
}

fn lab_calendar() -> ChangeWindowCalendar {
    let yaml = include_str!("../../../config/change_windows.yaml");
    ChangeWindowCalendar::from_yaml(yaml).unwrap()
}

fn learned_baseline() -> ot_detect::ZoneBaseline {
    let base_ts = 1_700_000_000i64;
    let mut learner = BaselineLearner::new("cell-a", base_ts + 3600);
    // Normal traffic: G3 gateway polls FC 0x03 (regs 0..10) every 10s
    for i in 0..100 {
        let req = make_event(
            base_ts + i * 10,
            GW_IP,
            PLC_IP,
            Direction::Request,
            0x03,
            Operation::Read,
            Some(AddressRange::new(0, 10)),
        );
        let resp = make_event(
            base_ts + i * 10,
            PLC_IP,
            GW_IP,
            Direction::Response,
            0x03,
            Operation::Read,
            None,
        );
        learner.observe(&req);
        learner.observe(&resp);
    }
    // Engineering station reads FC 0x03 and writes FC 0x06 during learning
    let eng_req = make_event(
        base_ts + 50,
        ENG_IP,
        PLC_IP,
        Direction::Request,
        0x03,
        Operation::Read,
        Some(AddressRange::new(0, 20)),
    );
    let eng_wr = make_event(
        base_ts + 60,
        ENG_IP,
        PLC_IP,
        Direction::Request,
        0x06,
        Operation::Write,
        Some(AddressRange::new(10, 1)),
    );
    learner.observe(&eng_req);
    learner.observe(&eng_wr);
    learner.finalize("v1.0.0", 2)
}

#[test]
fn passive_inventory_reconciles_100_percent_with_approved_registry() {
    let reg = lab_registry();
    let mut inv = PassiveInventory::new();

    inv.observe_mac(
        PLC_IP,
        "00:0E:8C:11:22:33",
        "cell-a",
        Timestamp::new(100, 0),
    );
    assert_eq!(lookup_oui_vendor("00:0E:8C:11:22:33"), Some("Siemens AG"));
    assert_eq!(
        lookup_oui_vendor("00:00:BC:AA:BB:CC"),
        Some("Rockwell Automation / Allen-Bradley")
    );

    // Gateway polls PLC, Engineering station polls PLC
    inv.observe_event(&make_event(
        100,
        GW_IP,
        PLC_IP,
        Direction::Request,
        0x03,
        Operation::Read,
        Some(AddressRange::new(0, 10)),
    ));
    inv.observe_event(&make_event(
        101,
        ENG_IP,
        PLC_IP,
        Direction::Request,
        0x03,
        Operation::Read,
        Some(AddressRange::new(0, 10)),
    ));

    let diff = inv.reconcile(&reg);
    assert!(
        diff.is_reconciled(),
        "expected 100% reconciliation, got {diff:?}"
    );

    // Now observe an unauthorized office PC -> must appear in diff
    inv.observe_event(&make_event(
        102,
        OFFICE_IP,
        PLC_IP,
        Direction::Request,
        0x03,
        Operation::Read,
        Some(AddressRange::new(0, 1)),
    ));
    let diff2 = inv.reconcile(&reg);
    assert!(!diff2.is_reconciled());
    assert_eq!(diff2.unauthorized_assets, vec![OFFICE_IP]);
}

#[test]
fn positive_and_negative_checks_for_all_modbus_rules() {
    let mut engine = RuleEngine::new(
        lab_rules(),
        lab_registry(),
        vec![learned_baseline()],
        lab_calendar(),
    );

    // 1. Negative: normal gateway read -> 0 alerts
    let normal = make_event(
        1_700_004_000,
        GW_IP,
        PLC_IP,
        Direction::Request,
        0x03,
        Operation::Read,
        Some(AddressRange::new(0, 10)),
    );
    assert!(engine.evaluate(&normal).alerts.is_empty());

    // 2. Positive R-MOD-001 + R-MOD-006: Office PC writes FC 0x06 to PLC
    let office_write = make_event(
        1_700_004_010,
        OFFICE_IP,
        PLC_IP,
        Direction::Request,
        0x06,
        Operation::Write,
        Some(AddressRange::new(10, 1)),
    );
    let d_office = engine.evaluate(&office_write);
    let ids: Vec<&str> = d_office.alerts.iter().map(|a| a.rule_id.as_str()).collect();
    assert!(ids.contains(&"R-MOD-001"), "missing R-MOD-001: {ids:?}");
    assert!(ids.contains(&"R-MOD-006"), "missing R-MOD-006: {ids:?}");

    // Verify OCSF JSON & RFC 5424 Syslog formatting
    let mut sink: Vec<ot_detect::OcsfAlert> = Vec::new();
    for a in d_office.alerts {
        assert_eq!(a.class_uid, 2004);
        assert!(a.to_syslog_rfc5424().contains(&a.rule_id));
        sink.emit(a);
    }
    assert!(!sink.is_empty());

    // 3. Positive R-G3-001: Read-only G3 gateway issues a write -> CRITICAL cross-check alert
    let gw_write = make_event(
        1_700_004_020,
        GW_IP,
        PLC_IP,
        Direction::Request,
        0x06,
        Operation::Write,
        Some(AddressRange::new(5, 1)),
    );
    let d_gw = engine.evaluate(&gw_write);
    assert!(d_gw.alerts.iter().any(|a| a.rule_id == "R-G3-001"));

    // 4. Positive R-MOD-002: New FC 0x2B (43) from baselined pair
    let mut fc43 = make_event(
        1_700_004_030,
        ENG_IP,
        PLC_IP,
        Direction::Request,
        0x2B,
        Operation::Diag,
        None,
    );
    fc43.sub_function = Some(0x0E);
    assert!(
        engine
            .evaluate(&fc43)
            .alerts
            .iter()
            .any(|a| a.rule_id == "R-MOD-002")
    );

    // 5. Positive R-MOD-003: Remote restart FC 0x08 sub-function 0x0001
    let mut restart = make_event(
        1_700_004_040,
        ENG_IP,
        PLC_IP,
        Direction::Request,
        0x08,
        Operation::Diag,
        None,
    );
    restart.sub_function = Some(0x0001);
    assert!(
        engine
            .evaluate(&restart)
            .alerts
            .iter()
            .any(|a| a.rule_id == "R-MOD-003")
    );

    // 6. R-MOD-004: Engineering write INSIDE change window (1_700_003_600..1_700_007_200) -> suppressed with audit record
    let eng_wr_in = make_event(
        1_700_005_000,
        ENG_IP,
        PLC_IP,
        Direction::Request,
        0x06,
        Operation::Write,
        Some(AddressRange::new(10, 1)),
    );
    let d_in = engine.evaluate(&eng_wr_in);
    assert!(
        d_in.alerts.is_empty(),
        "expected suppression inside window, got {:?}",
        d_in.alerts
    );
    assert_eq!(d_in.suppressions.len(), 1);
    assert_eq!(d_in.suppressions[0].ticket_id, "CHG-2026-0412");

    // 7. R-MOD-004: Engineering write OUTSIDE change window -> alert!
    let eng_wr_out = make_event(
        1_700_010_000,
        ENG_IP,
        PLC_IP,
        Direction::Request,
        0x06,
        Operation::Write,
        Some(AddressRange::new(10, 1)),
    );
    assert!(
        engine
            .evaluate(&eng_wr_out)
            .alerts
            .iter()
            .any(|a| a.rule_id == "R-MOD-004")
    );

    // 8. R-MOD-005: Burst of 5 exception responses within 10 seconds
    let mut burst_fired = false;
    for i in 0..5 {
        let mut ex = make_event(
            1_700_020_000 + i,
            PLC_IP,
            GW_IP,
            Direction::Response,
            0x83,
            Operation::Read,
            None,
        );
        ex.exception = Some(ExceptionCode::IllegalDataAddress);
        if engine
            .evaluate(&ex)
            .alerts
            .iter()
            .any(|a| a.rule_id == "R-MOD-005")
        {
            burst_fired = true;
        }
    }
    assert!(burst_fired, "R-MOD-005 exception burst must fire");

    // 9. R-MOD-007: Flood of 60 requests in 2 seconds -> DoS alert
    let mut flood_fired = false;
    for i in 0..60 {
        let req = make_event(
            1_700_030_000 + (i / 30),
            GW_IP,
            PLC_IP,
            Direction::Request,
            0x03,
            Operation::Read,
            Some(AddressRange::new(0, 10)),
        );
        if engine
            .evaluate(&req)
            .alerts
            .iter()
            .any(|a| a.rule_id == "R-MOD-007")
        {
            flood_fired = true;
        }
    }
    assert!(flood_fired, "R-MOD-007 anomalous volume must fire");

    // 10. R-MOD-008: Malformed traffic event -> alert
    let mut mal = make_event(
        1_700_040_000,
        GW_IP,
        PLC_IP,
        Direction::Request,
        0x03,
        Operation::Other,
        None,
    );
    mal.malformed = Some(MalformedInfo {
        reason: "invalid_protocol_id".to_owned(),
        detail: "bad proto".to_owned(),
    });
    assert!(
        engine
            .evaluate(&mal)
            .alerts
            .iter()
            .any(|a| a.rule_id == "R-MOD-008")
    );

    // 11. R-MOD-010: FrostyGoop / compromised-WS write outside learned baseline register bounds (0..=20)
    //     MUST alert even INSIDE the approved maintenance window (1_700_003_600..1_700_007_200)!
    let oob_write = make_event(
        1_700_005_100,
        ENG_IP,
        PLC_IP,
        Direction::Request,
        0x06,
        Operation::Write,
        Some(AddressRange::new(400, 1)),
    );
    let d_oob = engine.evaluate(&oob_write);
    assert!(
        d_oob.alerts.iter().any(|a| a.rule_id == "R-MOD-010"),
        "R-MOD-010 must catch out-of-baseline register write even inside change window: {:?}",
        d_oob.alerts
    );

    // Negative for R-MOD-011: 20 requests on the SAME flow_id must NOT trigger ConnectionExhaustion
    for i in 0..20 {
        let same_flow = make_event(
            1_700_050_000 + (i / 10),
            GW_IP,
            PLC_IP,
            Direction::Request,
            0x03,
            Operation::Read,
            Some(AddressRange::new(0, 10)),
        );
        assert!(
            !engine
                .evaluate(&same_flow)
                .alerts
                .iter()
                .any(|a| a.rule_id == "R-MOD-011"),
            "repeated requests on a single persistent flow must not trigger R-MOD-011"
        );
    }

    // 12. R-MOD-011: 9 distinct TCP flows opened to PLC within 5 seconds -> ConnectionExhaustion alert!
    let mut conn_exhaust_fired = false;
    for i in 0..9 {
        let mut distinct_flow = make_event(
            1_700_060_000 + (i / 5),
            GW_IP,
            PLC_IP,
            Direction::Request,
            0x03,
            Operation::Read,
            Some(AddressRange::new(0, 10)),
        );
        distinct_flow.flow_id = format!("flw_exhaust_{i:04}");
        if engine
            .evaluate(&distinct_flow)
            .alerts
            .iter()
            .any(|a| a.rule_id == "R-MOD-011")
        {
            conn_exhaust_fired = true;
        }
    }
    assert!(
        conn_exhaust_fired,
        "R-MOD-011 PLC TCP connection exhaustion must fire when >= 8 distinct flows open in 10s"
    );
}

#[test]
fn twenty_four_hour_normal_operations_has_zero_false_positives() {
    let mut engine = RuleEngine::new(
        lab_rules(),
        lab_registry(),
        vec![learned_baseline()],
        lab_calendar(),
    );

    let start = 1_700_000_000i64;
    let mut total_alerts = 0usize;
    let mut total_suppressions = 0usize;

    // Simulate 24 hours (86,400 seconds): gateway polls every 10s (8,640 polls)
    // plus scheduled engineering maintenance writes inside the approved change window.
    for sec_offset in (0..86_400).step_by(10) {
        let ts = start + sec_offset;
        let req = make_event(
            ts,
            GW_IP,
            PLC_IP,
            Direction::Request,
            0x03,
            Operation::Read,
            Some(AddressRange::new(0, 10)),
        );
        let resp = make_event(
            ts,
            PLC_IP,
            GW_IP,
            Direction::Response,
            0x03,
            Operation::Read,
            None,
        );
        total_alerts += engine.evaluate(&req).alerts.len();
        total_alerts += engine.evaluate(&resp).alerts.len();

        // Scheduled setpoint update during the approved change window
        if ts == 1_700_004_200 || ts == 1_700_005_400 {
            let wr = make_event(
                ts,
                ENG_IP,
                PLC_IP,
                Direction::Request,
                0x06,
                Operation::Write,
                Some(AddressRange::new(10, 1)),
            );
            let d = engine.evaluate(&wr);
            total_alerts += d.alerts.len();
            total_suppressions += d.suppressions.len();
        }
    }

    assert_eq!(
        total_alerts, 0,
        "24h normal operations must produce 0 false positives"
    );
    assert_eq!(
        total_suppressions, 2,
        "both maintenance writes must be traceably suppressed"
    );
    let _ = AssetRole::ModbusMaster;
}
