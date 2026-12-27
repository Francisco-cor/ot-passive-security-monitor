//! 24-Hour Digital Twin Plant Evaluation Gate + Live Server/Injector Integration Tests.
//!
//! 1. Synthesizes a full 24-hour realistic plant capture (~12,000+ packets across 5 OT protocols,
//!    3 production shifts, approved maintenance windows, TCP retransmissions/segmentation/OOO,
//!    operational faults, and a full MITRE ATT&CK for ICS kill-chain).
//! 2. Runs `ot-monitor`'s `run_pilot_pcap` over the entire 24h capture.
//! 3. Asserts:
//!    - 0 false positives during normal operations & approved maintenance windows
//!    - >= 0.95 recall across all 14 detectable faults & cyberattacks
//!    - MTTD <= 1.0 s
//!    - Physical plant alarms triggered by setpoint tampering & PLC stops
//! 4. Verifies live Modbus wire handler and HTTP `/sim/inject` + `/sim/reset` endpoints.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use ot_detect::{AssetRegistry, ChangeWindowCalendar, PairBaseline, RuleSet, ZoneBaseline};
use ot_flow::FlowConfig;
use ot_iec62443::NetworkModel;
use ot_monitor::{PilotEngine, PilotEngineConfig, run_pilot_pcap};
use ot_plant_sim::live_servers::{LivePlant, build_sim_router, handle_modbus_request};
use ot_plant_sim::pcap_synth::synthesize_plant_pcap;
use ot_plant_sim::{EventCategory, IncidentKind, PhysicalAlarm, PlantTimeline};
use tower::ServiceExt;

fn learned_cell_a_baseline() -> ZoneBaseline {
    let mut gw_fcs = BTreeSet::new();
    gw_fcs.insert(0x03);
    let mut eng_fcs = BTreeSet::new();
    eng_fcs.insert(0x03);
    eng_fcs.insert(0x06);

    ZoneBaseline {
        version: "v1.0.0-cell-a".to_owned(),
        zone: "cell-a".to_owned(),
        learning_closed_at_secs: 1_700_000_000,
        pairs: vec![
            PairBaseline {
                src_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 1, 5)),
                dst_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 1, 20)),
                allowed_function_codes: gw_fcs,
                min_address: Some(0),
                max_address: Some(9),
                max_events_per_minute: 20,
                active_hours_utc: (0..24).collect(),
            },
            PairBaseline {
                src_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 1, 10)),
                dst_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 1, 20)),
                allowed_function_codes: eng_fcs,
                min_address: Some(0),
                max_address: Some(20),
                max_events_per_minute: 20,
                active_hours_utc: (0..24).collect(),
            },
        ],
    }
}

#[test]
fn full_24h_emulated_plant_digital_twin_eval_gate() {
    let timeline =
        PlantTimeline::from_yaml(include_str!("../../../config/plant_timeline_24h.yaml")).unwrap();

    let dir = std::env::temp_dir().join("g4_plant_24h_eval");
    let _ = std::fs::remove_dir_all(&dir);
    let pcap_path = dir.join("plant_24h.pcap");
    let truth_path = dir.join("plant_24h.truth.jsonl");

    let synth = synthesize_plant_pcap(&timeline, 42, &pcap_path, &truth_path).unwrap();
    assert!(
        synth.packets_written >= 11_000,
        "expected >= 11k packets over 24h, got {}",
        synth.packets_written
    );
    assert!(
        synth.tcp_noise_events > 50,
        "must exercise realistic TCP noise"
    );

    // Verify physical plant alarms were triggered by the emulated attacks
    assert!(
        synth
            .final_state
            .active_alarms
            .contains(&PhysicalAlarm::Plc1Stopped)
    );
    assert!(
        synth
            .final_state
            .active_alarms
            .contains(&PhysicalAlarm::Plc2Stopped)
    );
    assert!(
        synth
            .final_state
            .active_alarms
            .contains(&PhysicalAlarm::Plc3Stopped)
    );
    assert!(
        synth
            .final_state
            .active_alarms
            .contains(&PhysicalAlarm::BmsCommsDisabled)
    );
    // Check that PressOverPressure fired right after INC-ATK-MODWRITE
    let modwrite_truth = synth
        .truth_records
        .iter()
        .find(|t| t.id == "INC-ATK-MODWRITE")
        .unwrap();
    assert!(
        modwrite_truth
            .physical_alarms_after
            .contains(&PhysicalAlarm::PressOverPressure),
        "unauthorized 290 bar write must trigger physical PressOverPressure alarm"
    );

    // Check that OvenOverTemp fired right after INC-ATK-FROSTYGOOP (registers 400..403 -> 265 C)
    let frosty_truth = synth
        .truth_records
        .iter()
        .find(|t| t.id == "INC-ATK-FROSTYGOOP")
        .unwrap();
    assert!(
        frosty_truth
            .physical_alarms_after
            .contains(&PhysicalAlarm::OvenOverTemp),
        "FrostyGoop register tamper must trigger physical OvenOverTemp alarm"
    );

    // Run ot-monitor full detection engine over the 24-hour capture
    let reg = AssetRegistry::from_yaml(include_str!("../../../config/registry_lab.yaml")).unwrap();
    let rules =
        RuleSet::from_yaml(include_str!("../../../config/rules/modbus_default.yaml")).unwrap();
    let cal = ChangeWindowCalendar::from_yaml(include_str!("../../../config/change_windows.yaml"))
        .unwrap();
    let iec = NetworkModel::from_yaml(include_str!("../../../config/iec62443_plant.yaml")).unwrap();

    let mut engine = PilotEngine::new(PilotEngineConfig {
        sensor: "sensor-twin-01".to_owned(),
        zone: "cell-a".to_owned(),
        shadow_mode: false,
        dedup_window_secs: 0,
        learning_end_secs: None,
        registry: reg,
        rules,
        baselines: vec![learned_cell_a_baseline()],
        calendar: cal,
        iec62443_model: Some(iec),
        opcua_policy: Default::default(),
        ..Default::default()
    });

    let mut alerts = Vec::new();
    let stats = run_pilot_pcap(&pcap_path, None, FlowConfig::default(), &mut engine, |a| {
        alerts.push(a);
    })
    .unwrap();

    assert!(stats.modbus_events >= 11_000);
    assert!(stats.opcua_chunks >= 4);
    assert!(stats.s7_frames >= 2);
    assert!(stats.enip_frames >= 2);
    assert!(stats.bacnet_frames >= 2);

    // 1. Verify ZERO alerts occurred during approved maintenance windows (INC-MAINT-01/02)
    //    or during normal background traffic away from injected faults/attacks.
    let incident_windows: Vec<(i64, i64)> = synth
        .truth_records
        .iter()
        .filter(|t| t.expected_rule_id.is_some())
        .map(|t| (t.ts_secs - 1, t.ts_secs + 5))
        .collect();

    let false_positives: Vec<_> = alerts
        .iter()
        .filter(|a| {
            !incident_windows
                .iter()
                .any(|(lo, hi)| a.time_epoch_secs >= *lo && a.time_epoch_secs <= *hi)
        })
        .collect();
    assert!(
        false_positives.is_empty(),
        "expected 0 false positives across 24h normal ops + maintenance + TCP noise, got {}: {:?}",
        false_positives.len(),
        false_positives.iter().take(5).collect::<Vec<_>>()
    );

    // 2. Verify recall and MTTD across every single detectable fault & cyberattack
    let detectable: Vec<_> = synth
        .truth_records
        .iter()
        .filter(|t| t.expected_rule_id.is_some())
        .collect();
    let mut detected = 0usize;
    let mut mttd_sum = 0.0f64;

    for tr in &detectable {
        let expected_rule = tr.expected_rule_id.as_deref().unwrap();
        let matched = alerts.iter().find(|a| {
            a.rule_id == expected_rule
                && a.time_epoch_secs >= tr.ts_secs
                && a.time_epoch_secs <= tr.ts_secs + 5
        });
        assert!(
            matched.is_some(),
            "MISSED incident {} ({}) expecting rule {} around ts={}",
            tr.id,
            tr.description,
            expected_rule,
            tr.ts_secs
        );
        detected += 1;
        mttd_sum += (matched.unwrap().time_epoch_secs - tr.ts_secs) as f64;
    }

    let recall = (detected as f64) / (detectable.len() as f64);
    let mttd = mttd_sum / (detected as f64);
    assert!(recall >= 0.95, "recall {recall:.2} < 0.95");
    assert!(mttd <= 1.0, "MTTD {mttd:.2}s > 1.0s");

    // 3. Verify latency spike was actually observed by Modbus TransactionCorrelator
    assert!(
        engine.correlator().avg_latency_ms() > 3.0,
        "average Modbus latency should reflect the 350ms PLC stall fault (got {:.2} ms)",
        engine.correlator().avg_latency_ms()
    );

    // 4. Verify shadow contractor laptop (10.10.1.99) is caught by passive inventory reconciliation
    let inv_diff = engine.reconcile_inventory();
    let contractor_ip = IpAddr::V4(Ipv4Addr::new(10, 10, 1, 99));
    assert!(
        inv_diff.unauthorized_assets.contains(&contractor_ip),
        "shadow contractor laptop {contractor_ip} must be flagged in unauthorized_assets: {:?}",
        inv_diff.unauthorized_assets
    );

    // 5. Verify PIPEDREAM multi-protocol sweep triggered correlated Modbus + OPC UA + S7 + IEC alerts
    let pipedream_ts = synth
        .truth_records
        .iter()
        .find(|t| t.id == "INC-ATK-PIPEDREAM")
        .unwrap()
        .ts_secs;
    let pipedream_rules: BTreeSet<&str> = alerts
        .iter()
        .filter(|a| a.time_epoch_secs >= pipedream_ts && a.time_epoch_secs <= pipedream_ts + 5)
        .map(|a| a.rule_id.as_str())
        .collect();
    for expected in ["R-MOD-006", "R-OPC-001", "R-S7-001", "R-IEC-001"] {
        assert!(
            pipedream_rules.contains(expected),
            "PIPEDREAM sweep missing expected correlated rule {expected}; got {pipedream_rules:?}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn seventy_two_hour_soak_emulation_zero_false_positives_and_full_recall() {
    let timeline =
        PlantTimeline::from_yaml(include_str!("../../../config/plant_timeline_72h_soak.yaml"))
            .unwrap();

    let dir = std::env::temp_dir().join("g4_plant_72h_soak");
    let _ = std::fs::remove_dir_all(&dir);
    let pcap_path = dir.join("plant_72h.pcap");
    let truth_path = dir.join("plant_72h.truth.jsonl");

    let synth = synthesize_plant_pcap(&timeline, 2026, &pcap_path, &truth_path).unwrap();
    assert!(
        synth.packets_written >= 50_000,
        "expected >= 50k packets over 72h soak, got {}",
        synth.packets_written
    );
    assert!(
        synth.tcp_noise_events >= 1_000,
        "expected >= 1,000 noisy TCP events at 5% noise rate, got {}",
        synth.tcp_noise_events
    );

    let reg = AssetRegistry::from_yaml(include_str!("../../../config/registry_lab.yaml")).unwrap();
    let rules =
        RuleSet::from_yaml(include_str!("../../../config/rules/modbus_default.yaml")).unwrap();
    let cal = ChangeWindowCalendar::from_yaml(include_str!("../../../config/change_windows.yaml"))
        .unwrap();
    let iec = NetworkModel::from_yaml(include_str!("../../../config/iec62443_plant.yaml")).unwrap();

    let mut engine = PilotEngine::new(PilotEngineConfig {
        sensor: "sensor-soak-72h".to_owned(),
        zone: "cell-a".to_owned(),
        shadow_mode: false,
        dedup_window_secs: 0,
        learning_end_secs: None,
        registry: reg,
        rules,
        baselines: vec![learned_cell_a_baseline()],
        calendar: cal,
        iec62443_model: Some(iec),
        opcua_policy: Default::default(),
        ..Default::default()
    });

    let mut alerts = Vec::new();
    let stats = run_pilot_pcap(&pcap_path, None, FlowConfig::default(), &mut engine, |a| {
        alerts.push(a);
    })
    .unwrap();
    assert!(stats.modbus_events >= 50_000);

    let incident_windows: Vec<(i64, i64)> = synth
        .truth_records
        .iter()
        .filter(|t| t.expected_rule_id.is_some())
        .map(|t| (t.ts_secs - 1, t.ts_secs + 5))
        .collect();

    let fps = alerts
        .iter()
        .filter(|a| {
            !incident_windows
                .iter()
                .any(|(lo, hi)| a.time_epoch_secs >= *lo && a.time_epoch_secs <= *hi)
        })
        .count();
    assert_eq!(fps, 0, "72h soak must produce 0 false positives");

    for tr in synth
        .truth_records
        .iter()
        .filter(|t| t.expected_rule_id.is_some())
    {
        let rule = tr.expected_rule_id.as_deref().unwrap();
        assert!(
            alerts.iter().any(|a| {
                a.rule_id == rule
                    && a.time_epoch_secs >= tr.ts_secs
                    && a.time_epoch_secs <= tr.ts_secs + 5
            }),
            "72h soak missed incident {} expecting {}",
            tr.id,
            rule
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn live_modbus_handler_and_http_scenario_injector_work_end_to_end() {
    let plant = LivePlant::new(1_700_000_000, 99);

    // 1. Live Modbus FC 0x03 Read Holding Registers
    let read_req = [
        0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x03, 0x00, 0x00, 0x00, 0x04,
    ];
    let resp = handle_modbus_request(&plant, &read_req).unwrap();
    assert_eq!(resp[7], 0x03);
    assert_eq!(resp[8], 8); // 4 registers = 8 bytes

    // 2. Live Modbus FC 0x06 Write Single Register (set press setpoint to 280.0 bar -> 2800)
    let write_req = [
        0x00, 0x02, 0x00, 0x00, 0x00, 0x06, 0x01, 0x06, 0x00, 0x00, 0x0A, 0xF0,
    ];
    let wresp = handle_modbus_request(&plant, &write_req).unwrap();
    assert_eq!(wresp, write_req);
    assert!((plant.state.read().unwrap().press_setpoint_bar - 280.0).abs() < 0.01);

    // 3. HTTP Scenario Injector (`POST /sim/inject`, `GET /sim/state`, `POST /sim/reset`)
    let app = build_sim_router(plant);
    let inject_body = serde_json::json!({
        "id": "LIVE-01",
        "description": "Inject S7 PLC Stop live",
        "kind": IncidentKind::S7ProgramDownloadAndStop,
    });
    let r1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/sim/inject")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&inject_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::ACCEPTED);
    let b1 = to_bytes(r1.into_body(), 1024 * 1024).await.unwrap();
    let v1: serde_json::Value = serde_json::from_slice(&b1).unwrap();
    assert_eq!(
        v1["truth"]["category"],
        serde_json::to_value(EventCategory::CyberAttack).unwrap()
    );
    assert_eq!(v1["state"]["plc2_running"], false);

    // Reset plant restores nominal state
    let r2 = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/sim/reset")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
    let b2 = to_bytes(r2.into_body(), 1024 * 1024).await.unwrap();
    let v2: serde_json::Value = serde_json::from_slice(&b2).unwrap();
    assert_eq!(v2["plc2_running"], true);
    assert!(v2["active_alarms"].as_array().unwrap().is_empty());
}
