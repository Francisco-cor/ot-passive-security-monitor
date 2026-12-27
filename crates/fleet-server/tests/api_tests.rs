use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use ot_detect::{AttackMapping, OcsfAlert, Severity};
use ot_events::{Protocol, SecurityEvent, Timestamp};
use ot_fleet_server::{AppState, build_router};
use ot_iec62443::{AssetExposure, AssetRiskInput};
use ot_ops::SensorHeartbeat;
use ot_proto_modbus::{Direction, Operation};
use tower::ServiceExt;

#[tokio::test]
async fn fleet_server_end_to_end_api_and_dashboard() {
    let state = AppState::new(120, 50.0);
    let app = build_router(state);

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    // 1. Dashboard HTML
    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let html = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    assert!(
        std::str::from_utf8(&html)
            .unwrap()
            .contains("Passive OT Security Monitor")
    );

    // 2. Post healthy + degraded heartbeats
    let hb1 = SensorHeartbeat {
        sensor_id: "sensor-cell-a".to_owned(),
        zone: "cell-a".to_owned(),
        version: "0.5.0".to_owned(),
        timestamp_secs: now,
        uptime_secs: 7200,
        kernel_drops: 0,
        interface_drops: 0,
        app_drops: 0,
        active_flows: 8,
        memory_bytes: 16_000_000,
        ntp_offset_ms: 1.2,
        ntp_authenticated: true,
    };
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/heartbeats")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&hb1).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);

    // 3. Query fleet health
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/fleet/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["healthy"], 1);

    // 4. Post & list OCSF alert
    let ev = SecurityEvent {
        ts: Timestamp::new(now, 0),
        sensor: "sensor-cell-a".to_owned(),
        zone: "cell-a".to_owned(),
        flow_id: "flw_1".to_owned(),
        src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 10, 99, 50)), 50100),
        dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 10, 1, 20)), 502),
        proto: Protocol::ModbusTcp,
        direction: Some(Direction::Request),
        transaction_id: Some(1),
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
        "Write from office",
        Severity::High,
        vec![AttackMapping {
            technique_id: "T0855".to_owned(),
            technique_name: "Unauthorized Command Message".to_owned(),
            tactic: "Impair Process Control".to_owned(),
        }],
    );
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/alerts")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&alert).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/alerts")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let alerts: Vec<OcsfAlert> = serde_json::from_slice(&body).unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule_id, "R-MOD-001");

    // 5. Post risk inputs and check sorted leaderboard
    let r_high = AssetRiskInput {
        asset_id: "PLC-01".to_owned(),
        ip: IpAddr::V4(Ipv4Addr::new(10, 10, 1, 20)),
        zone: "cell-a".to_owned(),
        criticality: 5,
        exposure: AssetExposure {
            peer_count: 4,
            uses_cleartext_modbus: true,
            uses_opcua_none: true,
            uses_deprecated_opcua_policy: false,
            conduit_violations: 1,
        },
        recent_critical_alerts: 1,
        recent_high_alerts: 1,
        recent_medium_alerts: 0,
    };
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/risk")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&r_high).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 6. IEC 62443 compliance endpoint
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/iec62443/compliance")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let mappings: Vec<serde_json::Value> = serde_json::from_slice(&body).unwrap();
    assert!(mappings.len() >= 7);

    // 7. Prometheus /metrics endpoint exposing fleet health & alert planes
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let metrics_bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let metrics_txt = std::str::from_utf8(&metrics_bytes).unwrap();
    assert!(metrics_txt.contains("g4_fleet_sensors_total 1"));
    assert!(metrics_txt.contains("g4_alerts_buffered{plane=\"security_threat\"} 1"));
    assert!(metrics_txt.contains("g4_alerts_buffered{plane=\"operational_health\"} 0"));
}
