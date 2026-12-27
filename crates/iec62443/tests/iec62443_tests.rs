use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use ot_detect::{AssetRole, AttackMapping, OcsfAlert, Severity};
use ot_events::{Protocol, SecurityEvent, Timestamp};
use ot_iec62443::{
    AssetExposure, AssetRiskInput, ConduitEvaluator, ConduitViolationKind, FlowObservation,
    G1AssetDto, G1SecurityFinding, G2AlertExplanationContext, NetworkModel, RiskTier,
    iec62443_3_3_mappings, import_g1_registry, score_asset_risk,
};
use ot_proto_modbus::{Direction, Operation};

#[test]
fn iec62443_conduit_evaluator_enforces_zones_encryption_and_read_only_conduits() {
    let model =
        NetworkModel::from_yaml(include_str!("../../../config/iec62443_plant.yaml")).unwrap();
    let eval = ConduitEvaluator::new(model);

    let office_ip = IpAddr::V4(Ipv4Addr::new(10, 10, 99, 50));
    let dmz_gw = IpAddr::V4(Ipv4Addr::new(10, 10, 2, 10));
    let plc_ip = IpAddr::V4(Ipv4Addr::new(10, 10, 1, 20));
    let eng_ip = IpAddr::V4(Ipv4Addr::new(10, 10, 1, 10));

    // 1. Intra-zone (Cell A eng -> PLC): no conduit crossed -> 0 violations
    let intra = eval.evaluate(&FlowObservation {
        src_ip: eng_ip,
        dst_ip: plc_ip,
        protocol: "modbus_tcp".to_owned(),
        encrypted: false,
        is_write: true,
        flow_id: "flw_1".to_owned(),
    });
    assert!(intra.is_empty());

    // 2. Enterprise IT -> Cell A PLC directly: NO conduit defined -> UndefinedConduit
    let direct = eval.evaluate(&FlowObservation {
        src_ip: office_ip,
        dst_ip: plc_ip,
        protocol: "modbus_tcp".to_owned(),
        encrypted: false,
        is_write: false,
        flow_id: "flw_2".to_owned(),
    });
    assert_eq!(direct.len(), 1);
    assert_eq!(direct[0].kind, ConduitViolationKind::UndefinedConduit);

    // 3. DMZ G3 Gateway -> Cell A read-only Modbus poll: ALLOWED
    let g3_read = eval.evaluate(&FlowObservation {
        src_ip: dmz_gw,
        dst_ip: plc_ip,
        protocol: "modbus_tcp".to_owned(),
        encrypted: false,
        is_write: false,
        flow_id: "flw_3".to_owned(),
    });
    assert!(g3_read.is_empty());

    // 4. DMZ G3 Gateway -> Cell A WRITE: WriteProhibitedOnConduit!
    let g3_write = eval.evaluate(&FlowObservation {
        src_ip: dmz_gw,
        dst_ip: plc_ip,
        protocol: "modbus_tcp".to_owned(),
        encrypted: false,
        is_write: true,
        flow_id: "flw_4".to_owned(),
    });
    assert_eq!(g3_write.len(), 1);
    assert_eq!(
        g3_write[0].kind,
        ConduitViolationKind::WriteProhibitedOnConduit
    );

    // 5. Cell A -> DMZ unencrypted OPC UA: EncryptionRequired!
    let opc_clear = eval.evaluate(&FlowObservation {
        src_ip: plc_ip,
        dst_ip: dmz_gw,
        protocol: "opcua".to_owned(),
        encrypted: false,
        is_write: false,
        flow_id: "flw_5".to_owned(),
    });
    assert_eq!(opc_clear.len(), 1);
    assert_eq!(opc_clear[0].kind, ConduitViolationKind::EncryptionRequired);

    // Verify IEC 62443-3-3 compliance mappings cover SR 2.8, SR 6.2, SR 7.8
    let mappings = iec62443_3_3_mappings();
    assert!(mappings.iter().any(|m| m.sr_id == "SR 2.8"));
    assert!(mappings.iter().any(|m| m.sr_id == "SR 6.2"));
    assert!(mappings.iter().any(|m| m.sr_id == "SR 7.8"));
}

#[test]
fn asset_risk_scoring_prioritizes_critical_exposed_plc_over_low_risk_sensor() {
    let plc_score = score_asset_risk(&AssetRiskInput {
        asset_id: "PLC-CELL-A-01".to_owned(),
        ip: IpAddr::V4(Ipv4Addr::new(10, 10, 1, 20)),
        zone: "cell-a-control".to_owned(),
        criticality: 5,
        exposure: AssetExposure {
            peer_count: 5,
            uses_cleartext_modbus: true,
            uses_opcua_none: true,
            uses_deprecated_opcua_policy: false,
            conduit_violations: 2,
        },
        recent_critical_alerts: 1,
        recent_high_alerts: 1,
        recent_medium_alerts: 0,
    });

    let low_score = score_asset_risk(&AssetRiskInput {
        asset_id: "HIST-READER-01".to_owned(),
        ip: IpAddr::V4(Ipv4Addr::new(10, 10, 2, 15)),
        zone: "ot-dmz".to_owned(),
        criticality: 2,
        exposure: AssetExposure {
            peer_count: 1,
            uses_cleartext_modbus: false,
            uses_opcua_none: false,
            uses_deprecated_opcua_policy: false,
            conduit_violations: 0,
        },
        recent_critical_alerts: 0,
        recent_high_alerts: 0,
        recent_medium_alerts: 0,
    });

    assert_eq!(plc_score.tier, RiskTier::Critical);
    assert!(plc_score.score >= 85);
    assert_eq!(low_score.tier, RiskTier::Low);
    assert!(plc_score.score > low_score.score);
}

#[test]
fn g1_and_g2_integration_contracts_enforce_read_only_boundaries() {
    let plc_ip = IpAddr::V4(Ipv4Addr::new(10, 10, 1, 20));
    let mut allowed = BTreeSet::new();
    allowed.insert(3);
    let g1_asset = G1AssetDto {
        asset_id: "AST-PLC-001".to_owned(),
        ip: plc_ip,
        name: "OpenPLC Press Line 1".to_owned(),
        zone: "cell-a-control".to_owned(),
        role: AssetRole::ModbusSlave,
        criticality: 5,
        doc_url: Some("https://g1.local/assets/AST-PLC-001/manual.pdf".to_owned()),
        allowed_function_codes: allowed,
    };

    let registry = import_g1_registry("g1-sync-2026-12-27", std::slice::from_ref(&g1_asset));
    assert_eq!(registry.assets.len(), 1);
    assert_eq!(registry.by_ip(plc_ip).unwrap().criticality, 5);

    let ev = SecurityEvent {
        ts: Timestamp::new(1_700_000_000, 0),
        sensor: "sensor-cell-a".to_owned(),
        zone: "cell-a-control".to_owned(),
        flow_id: "flw_g1_01".to_owned(),
        src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 10, 99, 50)), 50100),
        dst: SocketAddr::new(plc_ip, 502),
        proto: Protocol::ModbusTcp,
        direction: Some(Direction::Request),
        transaction_id: Some(7),
        unit_id: Some(1),
        function_code: Some(6),
        op: Operation::Write,
        address_range: None,
        sub_function: None,
        exception: None,
        malformed: None,
    };
    let alert = OcsfAlert::from_event(
        &ev,
        "R-MOD-001",
        "Unauthorized write",
        "Office host wrote to PLC",
        Severity::High,
        vec![AttackMapping {
            technique_id: "T0855".to_owned(),
            technique_name: "Unauthorized Command Message".to_owned(),
            tactic: "Impair Process Control".to_owned(),
        }],
    );

    let g1_finding = G1SecurityFinding::from_ocsf(&g1_asset.asset_id, &alert);
    assert!(g1_finding.read_only_advisory);
    assert_eq!(g1_finding.attack_techniques, vec!["T0855"]);

    let g2_ctx = G2AlertExplanationContext::build(
        &alert,
        &g1_asset,
        vec!["IEC 62443-3-3 SR 6.2".to_owned()],
    );
    assert!(!g2_ctx.write_tools_permitted);
    assert_eq!(g2_ctx.asset_name, "OpenPLC Press Line 1");
}
