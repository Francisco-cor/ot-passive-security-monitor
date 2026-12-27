//! Multi-Vertical 24-Hour Digital Twin Evaluation Suite (`v3.0.0`).
//!
//! Validates the agnostic G4 core + 3 pluggable industry vertical packs:
//! 1. `profiles/automotive-mx` (Mexico Automotive Discrete Manufacturing)
//! 2. `profiles/water-us` (US Water & Wastewater Systems)
//! 3. `profiles/datacenter-bms-us` (US Critical Data Center BMS & EPMS)
//!
//! For EVERY vertical, asserts:
//! - VerticalProfile manifest loads cleanly from `profiles/<id>/profile.yaml`
//! - 0 false positives across all normal operations, benign protocol boot/relinquish edge cases,
//!   and approved maintenance windows
//! - 1.00 recall across every operational-health & cyber-threat incident
//! - Strict separation of `AlertPlane::OperationalHealth` vs `AlertPlane::SecurityThreat`

use std::fs;
use std::path::PathBuf;

use ot_detect::{
    AlertPlane, AssetRegistry, ChangeWindowCalendar, RuleSet, VerticalProfile, ZoneBaseline,
};
use ot_flow::FlowConfig;
use ot_iec62443::NetworkModel;
use ot_monitor::{PilotEngine, PilotEngineConfig, run_pilot_pcap};
use ot_plant_sim::PlantTimeline;
use ot_plant_sim::pcap_synth::synthesize_plant_pcap;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn run_vertical_24h(
    profile_id: &str,
    seed: u64,
) -> (Vec<ot_detect::OcsfAlert>, Vec<ot_plant_sim::TruthRecord>) {
    let root = workspace_root();
    let prof_dir = root.join("profiles").join(profile_id);
    let (profile, base_dir) = VerticalProfile::load(&prof_dir).unwrap();
    assert_eq!(profile.id, profile_id);

    let timeline_yaml = fs::read_to_string(base_dir.join("timeline_24h.yaml")).unwrap();
    let timeline = PlantTimeline::from_yaml(&timeline_yaml).unwrap();

    let tmp = std::env::temp_dir().join(format!("g4_vertical_{profile_id}"));
    let _ = fs::remove_dir_all(&tmp);
    let pcap_path = tmp.join("plant_24h.pcap");
    let truth_path = tmp.join("plant_24h.truth.jsonl");
    let synth = synthesize_plant_pcap(&timeline, seed, &pcap_path, &truth_path).unwrap();

    let reg = AssetRegistry::from_yaml(
        &fs::read_to_string(profile.resolve_file(&base_dir, &profile.registry_path)).unwrap(),
    )
    .unwrap();
    let rules = RuleSet::from_yaml(
        &fs::read_to_string(profile.resolve_file(&base_dir, &profile.rules_path)).unwrap(),
    )
    .unwrap();
    let baselines = profile
        .baseline_path
        .as_deref()
        .map(|rel| {
            vec![
                ZoneBaseline::from_yaml(
                    &fs::read_to_string(profile.resolve_file(&base_dir, rel)).unwrap(),
                )
                .unwrap(),
            ]
        })
        .unwrap_or_default();
    let cal = profile
        .change_windows_path
        .as_deref()
        .map(|rel| {
            ChangeWindowCalendar::from_yaml(
                &fs::read_to_string(profile.resolve_file(&base_dir, rel)).unwrap(),
            )
            .unwrap()
        })
        .unwrap_or_default();
    let iec = profile.iec62443_path.as_deref().map(|rel| {
        NetworkModel::from_yaml(&fs::read_to_string(profile.resolve_file(&base_dir, rel)).unwrap())
            .unwrap()
    });

    let mut engine = PilotEngine::new(PilotEngineConfig {
        sensor: format!("sensor-{profile_id}"),
        zone: profile.zone.clone(),
        shadow_mode: false,
        dedup_window_secs: 0,
        learning_end_secs: None,
        registry: reg,
        rules,
        baselines,
        calendar: cal,
        iec62443_model: iec,
        opcua_policy: Default::default(),
        watchdog_silence_secs: profile.watchdog_silence_secs,
        rtu_over_tcp_ports: profile.rtu_over_tcp_ports.clone(),
        remote_access_ports: profile.remote_access_ports.clone(),
        health_gate_gap_threshold: profile.health_gate_gap_threshold,
    });

    let mut alerts = Vec::new();
    let stats = run_pilot_pcap(&pcap_path, None, FlowConfig::default(), &mut engine, |a| {
        alerts.push(a);
    })
    .unwrap();
    assert!(stats.packets_read >= 11_000);

    // 1. Assert ZERO false positives outside scheduled detectable incident windows
    let incident_windows: Vec<(i64, i64)> = synth
        .truth_records
        .iter()
        .filter(|t| t.expected_rule_id.is_some())
        .map(|t| {
            // Liveness silence triggers after watchdog timeout (~60-120s after silence begins)
            if t.expected_rule_id.as_deref() == Some("R-HLTH-001") {
                (t.ts_secs, t.ts_secs + 180)
            } else {
                (t.ts_secs - 1, t.ts_secs + 5)
            }
        })
        .collect();

    let fps: Vec<_> = alerts
        .iter()
        .filter(|a| {
            !incident_windows
                .iter()
                .any(|(lo, hi)| a.time_epoch_secs >= *lo && a.time_epoch_secs <= *hi)
        })
        .collect();
    assert!(
        fps.is_empty(),
        "vertical '{profile_id}' produced {} false positives: {:?}",
        fps.len(),
        fps.iter().take(5).collect::<Vec<_>>()
    );

    // 2. Assert 100% recall across every detectable fault & attack in this vertical
    for tr in synth
        .truth_records
        .iter()
        .filter(|t| t.expected_rule_id.is_some())
    {
        let expected = tr.expected_rule_id.as_deref().unwrap();
        let max_delay = if expected == "R-HLTH-001" { 180 } else { 5 };
        // Health-gated SPAN gap rewrites R-MOD-008 -> R-HLTH-003 when threshold is met
        let matched = alerts.iter().any(|a| {
            let rule_ok =
                a.rule_id == expected || (expected == "R-MOD-008" && a.rule_id == "R-HLTH-003");
            rule_ok
                && a.time_epoch_secs >= tr.ts_secs
                && a.time_epoch_secs <= tr.ts_secs + max_delay
        });
        assert!(
            matched,
            "vertical '{profile_id}' MISSED {} ({}) expecting {expected} around ts={}",
            tr.id, tr.description, tr.ts_secs
        );
    }

    let _ = fs::remove_dir_all(&tmp);
    (alerts, synth.truth_records)
}

#[test]
fn vertical_automotive_mx_24h_zero_fp_and_full_recall() {
    let (alerts, _truth) = run_vertical_24h("automotive-mx", 101);
    // Verify two-plane separation: X.509 expiry & socket exhaustion -> OperationalHealth; PROFINET Reset & FrostyGoop -> SecurityThreat
    assert!(
        alerts.iter().any(|a| {
            a.rule_id == "R-HLTH-002" && a.alert_plane == AlertPlane::OperationalHealth
        })
    );
    assert!(
        alerts.iter().any(|a| {
            a.rule_id == "R-MOD-011" && a.alert_plane == AlertPlane::OperationalHealth
        })
    );
    assert!(
        alerts
            .iter()
            .any(|a| { a.rule_id == "R-PN-001" && a.alert_plane == AlertPlane::SecurityThreat })
    );
    assert!(
        alerts
            .iter()
            .any(|a| { a.rule_id == "R-MOD-010" && a.alert_plane == AlertPlane::SecurityThreat })
    );
}

#[test]
fn vertical_water_us_24h_zero_fp_and_full_recall() {
    let (alerts, _truth) = run_vertical_24h("water-us", 202);
    // Verify RTU-over-TCP normal poll produced ZERO R-MOD-008 malformed false positives
    assert!(
        !alerts.iter().any(|a| a.rule_id == "R-MOD-008"),
        "Modbus RTU-over-TCP via Moxa gateway must never trigger R-MOD-008!"
    );
    // Verify LivenessWatchdog -> OperationalHealth; VNC breach & DNP3 DirectOperate -> SecurityThreat
    assert!(
        alerts.iter().any(|a| {
            a.rule_id == "R-HLTH-001" && a.alert_plane == AlertPlane::OperationalHealth
        })
    );
    assert!(
        alerts
            .iter()
            .any(|a| { a.rule_id == "R-REM-001" && a.alert_plane == AlertPlane::SecurityThreat })
    );
    assert!(
        alerts
            .iter()
            .any(|a| { a.rule_id == "R-DNP3-001" && a.alert_plane == AlertPlane::SecurityThreat })
    );
}

#[test]
fn vertical_datacenter_bms_us_24h_zero_fp_and_full_recall() {
    let (alerts, _truth) = run_vertical_24h("datacenter-bms-us", 303);
    // Verify Health-Gated SPAN gap -> R-HLTH-003 OperationalHealth (NOT R-MOD-008 SecurityThreat!)
    assert!(
        alerts.iter().any(|a| {
            a.rule_id == "R-HLTH-003" && a.alert_plane == AlertPlane::OperationalHealth
        })
    );
    assert!(
        alerts.iter().any(|a| {
            a.rule_id == "R-HLTH-001" && a.alert_plane == AlertPlane::OperationalHealth
        })
    );
    // Verify BBMD Hijack (R-BAC-002) & Life Safety Priority 1 override (R-BAC-003) -> SecurityThreat
    assert!(
        alerts
            .iter()
            .any(|a| { a.rule_id == "R-BAC-002" && a.alert_plane == AlertPlane::SecurityThreat })
    );
    assert!(
        alerts
            .iter()
            .any(|a| { a.rule_id == "R-BAC-003" && a.alert_plane == AlertPlane::SecurityThreat })
    );
}
