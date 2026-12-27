use ed25519_dalek::SigningKey;
use ot_ops::{
    ArtifactKind, FleetRegistry, PilotDestructionCertificate, RetentionError, RetentionPolicy,
    SensorHealthStatus, SensorHeartbeat, SigningError, UpdateManager, sign_artifact, verify_bundle,
};

fn test_signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

#[test]
fn signed_update_verify_tamper_reject_and_rollback() {
    let key = test_signing_key(0x42);
    let wrong_key = test_signing_key(0x99);
    let vk = key.verifying_key();

    let v1 = sign_artifact(
        &key,
        ArtifactKind::RuleSet,
        "1.0.0",
        1_700_000_000,
        b"rules: v1".to_vec(),
    );
    assert!(verify_bundle(&vk, &v1).is_ok());

    // Wrong verifying key fails
    assert_eq!(
        verify_bundle(&wrong_key.verifying_key(), &v1),
        Err(SigningError::InvalidSignature)
    );

    // Tampered payload fails digest verification
    let mut tampered = v1.clone();
    tampered.payload.push(b'!');
    assert_eq!(
        verify_bundle(&vk, &tampered),
        Err(SigningError::DigestMismatch)
    );

    // Exercise UpdateManager staged update + automatic rollback on failed health check
    let mut mgr = UpdateManager::new(vk, v1).unwrap();
    let v2_bad = sign_artifact(
        &key,
        ArtifactKind::RuleSet,
        "2.0.0-bad",
        1_700_001_000,
        b"broken-config".to_vec(),
    );
    let committed = mgr
        .apply_with_health_check(v2_bad, |candidate| candidate.payload != b"broken-config")
        .unwrap();
    assert!(
        !committed,
        "failed health check must trigger automatic rollback"
    );
    assert_eq!(mgr.active().version, "1.0.0");

    // Successful update followed by explicit manual rollback
    let v2_good = sign_artifact(
        &key,
        ArtifactKind::RuleSet,
        "2.0.0",
        1_700_002_000,
        b"rules: v2".to_vec(),
    );
    let committed_ok = mgr.apply_with_health_check(v2_good, |_| true).unwrap();
    assert!(committed_ok);
    assert_eq!(mgr.active().version, "2.0.0");

    mgr.rollback().unwrap();
    assert_eq!(mgr.active().version, "1.0.0");
}

#[test]
fn fleet_telemetry_flags_drops_clock_drift_and_stale_sensors() {
    let mut fleet = FleetRegistry::new(60, 50.0);
    let now = 1_700_010_000i64;

    fleet.ingest_heartbeat(SensorHeartbeat {
        sensor_id: "sensor-cell-a".to_owned(),
        zone: "cell-a".to_owned(),
        version: "0.5.0".to_owned(),
        timestamp_secs: now - 5,
        uptime_secs: 259_200, // 72h soak
        kernel_drops: 0,
        interface_drops: 0,
        app_drops: 0,
        active_flows: 12,
        memory_bytes: 24 * 1024 * 1024,
        ntp_offset_ms: 1.8,
        ntp_authenticated: true,
    });
    fleet.ingest_heartbeat(SensorHeartbeat {
        sensor_id: "sensor-cell-b".to_owned(),
        zone: "cell-b".to_owned(),
        version: "0.5.0".to_owned(),
        timestamp_secs: now - 10,
        uptime_secs: 3600,
        kernel_drops: 14,
        interface_drops: 0,
        app_drops: 0,
        active_flows: 4,
        memory_bytes: 18 * 1024 * 1024,
        ntp_offset_ms: 2.0,
        ntp_authenticated: true,
    });
    fleet.ingest_heartbeat(SensorHeartbeat {
        sensor_id: "sensor-cell-c".to_owned(),
        zone: "cell-c".to_owned(),
        version: "0.5.0".to_owned(),
        timestamp_secs: now - 10,
        uptime_secs: 3600,
        kernel_drops: 0,
        interface_drops: 0,
        app_drops: 0,
        active_flows: 2,
        memory_bytes: 16 * 1024 * 1024,
        ntp_offset_ms: 250.0, // clock drift!
        ntp_authenticated: true,
    });
    fleet.ingest_heartbeat(SensorHeartbeat {
        sensor_id: "sensor-cell-d".to_owned(),
        zone: "cell-d".to_owned(),
        version: "0.5.0".to_owned(),
        timestamp_secs: now - 300, // stale/offline!
        uptime_secs: 100,
        kernel_drops: 0,
        interface_drops: 0,
        app_drops: 0,
        active_flows: 0,
        memory_bytes: 12 * 1024 * 1024,
        ntp_offset_ms: 0.5,
        ntp_authenticated: true,
    });

    let summary = fleet.evaluate_health(now);
    assert_eq!(summary.total_sensors, 4);
    assert_eq!(summary.healthy, 1);
    assert_eq!(summary.degraded, 2);
    assert_eq!(summary.offline, 1);
    assert_eq!(
        summary.sensor_statuses["sensor-cell-a"],
        SensorHealthStatus::Healthy
    );
    assert_eq!(
        summary.sensor_statuses["sensor-cell-b"],
        SensorHealthStatus::DegradedDrops
    );
    assert_eq!(
        summary.sensor_statuses["sensor-cell-c"],
        SensorHealthStatus::DegradedClockDrift
    );
    assert_eq!(
        summary.sensor_statuses["sensor-cell-d"],
        SensorHealthStatus::OfflineStale
    );
}

#[test]
fn retention_policy_and_pilot_destruction_certificate() {
    let ok = RetentionPolicy::default_pilot();
    assert!(ok.validate().is_ok());

    let bad_raw = RetentionPolicy {
        store_raw_payloads: true,
        ..ok.clone()
    };
    assert_eq!(
        bad_raw.validate(),
        Err(RetentionError::RawPayloadsProhibited)
    );

    let bad_enc = RetentionPolicy {
        encrypt_at_rest: false,
        ..ok
    };
    assert_eq!(bad_enc.validate(), Err(RetentionError::EncryptionRequired));

    let cert = PilotDestructionCertificate::issue(
        "PILOT-2026-01",
        "Planta Monterrey Celda A",
        1_701_209_600,
        vec!["events-hot".to_owned(), "events-archive".to_owned()],
        "francisco.cordero",
    );
    assert_eq!(cert.certificate_sha256.len(), 64);
}
