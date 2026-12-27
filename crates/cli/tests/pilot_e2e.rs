//! End-to-end pilot integration test covering all 5 OT protocols (Modbus/TCP, OPC UA,
//! S7comm, EtherNet/IP CIP, BACnet/IP), Ethernet MAC OUI vendor inference, Ed25519 signed
//! ruleset verification, IEC 62443 conduit enforcement, shadow mode, and a 100k-packet soak test.

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;

use ed25519_dalek::SigningKey;
use ot_detect::{AssetRegistry, ChangeWindowCalendar, RuleSet};
use ot_flow::{FlowConfig, FlowTable, TcpFlags, TcpSegment};
use ot_iec62443::NetworkModel;
use ot_monitor::{PilotEngine, PilotEngineConfig, load_signed_ruleset, run_pilot_pcap};
use ot_ops::{ArtifactKind, sign_artifact};

fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("tests")
        .join("fixtures")
        .join(name)
}

#[test]
fn pilot_multi_protocol_e2e_detects_all_five_ot_protocols_and_oui_vendors() {
    let reg = AssetRegistry::from_yaml(include_str!("../../../config/registry_lab.yaml")).unwrap();
    let rules_yaml = include_str!("../../../config/rules/modbus_default.yaml");
    let cal = ChangeWindowCalendar::from_yaml(include_str!("../../../config/change_windows.yaml"))
        .unwrap();
    let iec = NetworkModel::from_yaml(include_str!("../../../config/iec62443_plant.yaml")).unwrap();

    // Sign the YAML ruleset with Ed25519 and verify it via `load_signed_ruleset`
    let sk = SigningKey::from_bytes(&[0x77u8; 32]);
    let vk_hex = hex::encode(sk.verifying_key().to_bytes());
    let bundle = sign_artifact(
        &sk,
        ArtifactKind::RuleSet,
        "1.0.0",
        1_700_100_000,
        rules_yaml.as_bytes().to_vec(),
    );
    let bundle_json = serde_json::to_string(&bundle).unwrap();
    let verified_rules: RuleSet = load_signed_ruleset(&bundle_json, &vk_hex).unwrap();

    let mut engine = PilotEngine::new(PilotEngineConfig {
        sensor: "sensor-pilot-01".to_owned(),
        zone: "cell-a".to_owned(),
        shadow_mode: false,
        dedup_window_secs: 0, // inspect every distinct alert in E2E verification
        learning_end_secs: Some(1_700_200_000),
        registry: reg,
        rules: verified_rules,
        baselines: Vec::new(),
        calendar: cal,
        iec62443_model: Some(iec),
        opcua_policy: Default::default(),
        ..Default::default()
    });

    let mut alerts = Vec::new();
    let stats = run_pilot_pcap(
        fixture_path("pilot_multi_protocol.pcap"),
        None,
        FlowConfig::default(),
        &mut engine,
        |a| alerts.push(a),
    )
    .unwrap();

    // All 5 OT protocols decoded from the single mixed pilot capture
    assert!(
        stats.modbus_events >= 3,
        "expected Modbus events, got {}",
        stats.modbus_events
    );
    assert!(
        stats.opcua_chunks >= 3,
        "expected OPC UA chunks, got {}",
        stats.opcua_chunks
    );
    assert_eq!(
        stats.s7_frames, 2,
        "expected 2 S7comm frames (PLC Stop + Download)"
    );
    assert_eq!(
        stats.enip_frames, 2,
        "expected 2 EtherNet/IP CIP frames (WriteTag + Reset)"
    );
    assert_eq!(
        stats.bacnet_frames, 1,
        "expected 1 BACnet/IP frame (ReinitializeDevice)"
    );

    // Real Ethernet MAC OUI vendor inference
    let inv = engine.inventory().assets();
    assert_eq!(
        inv[&IpAddr::V4(Ipv4Addr::new(10, 10, 1, 5))]
            .vendor
            .as_deref(),
        Some("Raspberry Pi Trading")
    );
    assert_eq!(
        inv[&IpAddr::V4(Ipv4Addr::new(10, 10, 1, 20))]
            .vendor
            .as_deref(),
        Some("Siemens AG")
    );
    assert_eq!(
        inv[&IpAddr::V4(Ipv4Addr::new(10, 10, 1, 22))]
            .vendor
            .as_deref(),
        Some("Rockwell Automation / Allen-Bradley")
    );
    assert_eq!(
        inv[&IpAddr::V4(Ipv4Addr::new(10, 10, 1, 23))]
            .vendor
            .as_deref(),
        Some("Schneider Electric / Telemecanique")
    );

    // Every protocol & IEC 62443 detection fired
    let rule_ids: Vec<&str> = alerts.iter().map(|a| a.rule_id.as_str()).collect();
    assert!(
        rule_ids.contains(&"R-MOD-001"),
        "missing Modbus write alert: {rule_ids:?}"
    );
    assert!(
        rule_ids.contains(&"R-IEC-001"),
        "missing IEC 62443 conduit alert: {rule_ids:?}"
    );
    assert!(
        rule_ids.contains(&"R-OPC-001"),
        "missing OPC UA None alert: {rule_ids:?}"
    );
    assert!(
        rule_ids.contains(&"R-OPC-005"),
        "missing OPC UA cleartext write alert: {rule_ids:?}"
    );
    assert!(
        rule_ids.contains(&"R-S7-001"),
        "missing Siemens S7comm alert: {rule_ids:?}"
    );
    assert!(
        rule_ids.contains(&"R-ENIP-001"),
        "missing Rockwell CIP alert: {rule_ids:?}"
    );
    assert!(
        rule_ids.contains(&"R-BAC-001"),
        "missing BACnet/IP alert: {rule_ids:?}"
    );

    // Modbus latency correlation observed between G3 read request (t=3ms) and response (t=5ms)
    assert!(engine.correlator().matched_count >= 1);
    assert!((engine.correlator().avg_latency_ms() - 2.0).abs() < 0.05);

    // Learned baseline export succeeds
    let learned = engine.finalize_learned_baseline("v1.0.0-pilot", 2).unwrap();
    assert!(!learned.pairs.is_empty());
}

#[test]
fn shadow_mode_learns_inventory_with_zero_emitted_alerts() {
    let reg = AssetRegistry::from_yaml(include_str!("../../../config/registry_lab.yaml")).unwrap();
    let rules =
        RuleSet::from_yaml(include_str!("../../../config/rules/modbus_default.yaml")).unwrap();
    let mut engine = PilotEngine::new(PilotEngineConfig {
        shadow_mode: true,
        registry: reg,
        rules,
        ..PilotEngineConfig::default()
    });
    let mut alerts = Vec::new();
    let stats = run_pilot_pcap(
        fixture_path("pilot_multi_protocol.pcap"),
        None,
        FlowConfig::default(),
        &mut engine,
        |a| alerts.push(a),
    )
    .unwrap();
    assert!(stats.packets_read > 0);
    assert!(alerts.is_empty(), "shadow mode must emit 0 alerts");
    assert!(engine.inventory().assets().len() >= 5);
}

#[test]
fn soak_stress_100k_segments_across_64_flows_stays_strictly_bounded() {
    const MAX_FLOW: usize = 8 * 1024;
    const MAX_GLOBAL: usize = 64 * 1024;
    let mut table = FlowTable::new(FlowConfig {
        max_bytes_per_flow: MAX_FLOW,
        max_global_bytes: MAX_GLOBAL,
        max_flows: 64,
        idle_timeout_secs: 300,
        server_port_hint: 502,
    });
    let payload: [u8; 12] = [
        0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x03, 0x00, 0x00, 0x00, 0x05,
    ];
    let psh_ack = TcpFlags {
        psh: true,
        ack: true,
        ..Default::default()
    };
    let mut seqs = [1000u32; 64];
    let mut out = Vec::with_capacity(8);

    // 102,400 segments across 64 flows (1,600 segments per flow, mixing in-order + OOO + retransmits)
    for iter in 0u32..1_600 {
        for (f_idx, seq) in seqs.iter_mut().enumerate() {
            let src_port = 40_000 + f_idx as u16;
            let seg_seq = if iter % 10 == 3 {
                // Out-of-order ahead by 12 bytes
                seq.wrapping_add(12)
            } else if iter % 10 == 4 {
                // Fill previous gap
                *seq
            } else if iter % 17 == 0 && iter > 0 {
                // Retransmission
                seq.wrapping_sub(12)
            } else {
                *seq
            };
            let seg = TcpSegment {
                src_mac: None,
                dst_mac: None,
                src_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 1, 5)),
                dst_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 1, 20)),
                src_port,
                dst_port: 502,
                seq: seg_seq,
                ack: 1,
                flags: psh_ack,
                payload: &payload,
            };
            out.clear();
            table.ingest_segment(1_700_000_000 + i64::from(iter), &seg, &mut out);
            if iter % 10 != 3 && iter % 17 != 0 {
                *seq = seq.wrapping_add(if iter % 10 == 4 { 24 } else { 12 });
            }
        }
    }

    let st = table.stats();
    assert_eq!(st.segments_ingested, 102_400);
    assert!(
        st.peak_buffered_bytes <= MAX_GLOBAL,
        "peak memory {} exceeded global cap {}",
        st.peak_buffered_bytes,
        MAX_GLOBAL
    );
    assert!(st.total_retransmitted_bytes > 0);
}
