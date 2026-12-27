#![forbid(unsafe_code)]

//! Lightweight Fleet Control Plane & OT Security Operations Console (`axum`).
//!
//! Strictly passive management-plane server: receives heartbeats and OCSF alerts
//! from deployed sensors over the dedicated management NIC and exposes read-only
//! dashboards, asset risk prioritization, and IEC 62443 compliance mappings.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Html;
use axum::routing::{get, post};
use axum::{Json, Router};
use ot_detect::OcsfAlert;
use ot_iec62443::{
    AssetRiskInput, AssetRiskScore, RequirementMapping, iec62443_3_3_mappings, score_asset_risk,
};
use ot_ops::{FleetHealthSummary, FleetRegistry, SensorHeartbeat};
use serde::Serialize;

const MAX_RECENT_ALERTS: usize = 500;

/// Shared in-memory state of the fleet control plane.
pub struct AppState {
    fleet: RwLock<FleetRegistry>,
    alerts: RwLock<VecDeque<OcsfAlert>>,
    risk_scores: RwLock<BTreeMap<String, AssetRiskScore>>,
}

impl AppState {
    pub fn new(stale_after_secs: i64, max_ntp_offset_ms: f64) -> Arc<Self> {
        Arc::new(Self {
            fleet: RwLock::new(FleetRegistry::new(stale_after_secs, max_ntp_offset_ms)),
            alerts: RwLock::new(VecDeque::with_capacity(MAX_RECENT_ALERTS)),
            risk_scores: RwLock::new(BTreeMap::new()),
        })
    }
}

#[derive(Debug, Serialize)]
struct HealthzResponse {
    status: &'static str,
    service: &'static str,
}

/// Build the `axum::Router` for the G4 Fleet Control Plane.
pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(dashboard_html))
        .route("/healthz", get(healthz))
        .route("/api/v1/heartbeats", post(ingest_heartbeat))
        .route("/api/v1/fleet/health", get(get_fleet_health))
        .route("/api/v1/alerts", post(ingest_alert).get(list_alerts))
        .route(
            "/api/v1/risk",
            post(ingest_risk_input).get(list_risk_scores),
        )
        .route("/api/v1/iec62443/compliance", get(get_compliance))
        .with_state(state)
}

async fn healthz() -> Json<HealthzResponse> {
    Json(HealthzResponse {
        status: "ok",
        service: "ot-fleet-server",
    })
}

async fn ingest_heartbeat(
    State(state): State<Arc<AppState>>,
    Json(hb): Json<SensorHeartbeat>,
) -> StatusCode {
    if let Ok(mut reg) = state.fleet.write() {
        reg.ingest_heartbeat(hb);
        StatusCode::ACCEPTED
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    }
}

async fn get_fleet_health(
    State(state): State<Arc<AppState>>,
) -> Result<Json<FleetHealthSummary>, StatusCode> {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let reg = state
        .fleet
        .read()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(reg.evaluate_health(now_secs)))
}

async fn ingest_alert(
    State(state): State<Arc<AppState>>,
    Json(alert): Json<OcsfAlert>,
) -> StatusCode {
    if let Ok(mut alerts) = state.alerts.write() {
        if alerts.len() >= MAX_RECENT_ALERTS {
            alerts.pop_front();
        }
        alerts.push_back(alert);
        StatusCode::ACCEPTED
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    }
}

async fn list_alerts(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<OcsfAlert>>, StatusCode> {
    let alerts = state
        .alerts
        .read()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(alerts.iter().rev().cloned().collect()))
}

async fn ingest_risk_input(
    State(state): State<Arc<AppState>>,
    Json(input): Json<AssetRiskInput>,
) -> Result<Json<AssetRiskScore>, StatusCode> {
    let score = score_asset_risk(&input);
    let mut map = state
        .risk_scores
        .write()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    map.insert(score.asset_id.clone(), score.clone());
    Ok(Json(score))
}

async fn list_risk_scores(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<AssetRiskScore>>, StatusCode> {
    let map = state
        .risk_scores
        .read()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let mut ranked: Vec<AssetRiskScore> = map.values().cloned().collect();
    ranked.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.asset_id.cmp(&b.asset_id))
    });
    Ok(Json(ranked))
}

async fn get_compliance() -> Json<Vec<RequirementMapping>> {
    Json(iec62443_3_3_mappings())
}

async fn dashboard_html() -> Html<&'static str> {
    Html(DASHBOARD_HTML)
}

const DASHBOARD_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>G4 · Passive OT Security Monitor — Fleet Console</title>
<style>
  body { font-family: ui-sans-serif, system-ui, sans-serif; background:#0b1220; color:#e2e8f0; margin:0; padding:24px; }
  h1 { margin:0 0 4px; font-size:1.5rem; }
  .sub { color:#94a3b8; margin-bottom:20px; font-size:0.9rem; }
  .grid { display:grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap:16px; margin-bottom:24px; }
  .card { background:#111b2e; border:1px solid #1e293b; border-radius:10px; padding:16px; }
  .card h2 { margin:0 0 12px; font-size:1rem; color:#38bdf8; }
  table { width:100%; border-collapse:collapse; font-size:0.85rem; }
  th, td { text-align:left; padding:8px; border-bottom:1px solid #1e293b; }
  th { color:#94a3b8; font-weight:600; }
  .badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:0.75rem; font-weight:600; }
  .healthy, .low { background:#064e3b; color:#6ee7b7; }
  .medium { background:#78350f; color:#fcd34d; }
  .high, .degraded_drops, .degraded_clock_drift { background:#7c2d12; color:#fdba74; }
  .critical, .offline_stale { background:#7f1d1d; color:#fca5a5; }
</style>
</head>
<body>
  <h1>G4 · Passive OT Security Monitor</h1>
  <div class="sub">Strictly passive TAP/SPAN sensor fleet · MITRE ATT&amp;CK for ICS · IEC 62443-3-2 / 3-3</div>
  <div class="grid">
    <div class="card"><h2>Fleet Health</h2><div id="fleet">Loading...</div></div>
    <div class="card"><h2>Asset Risk Leaderboard</h2><div id="risk">Loading...</div></div>
  </div>
  <div class="card" style="margin-bottom:16px"><h2>Recent OCSF Detection Findings</h2><div id="alerts">Loading...</div></div>
  <div class="card"><h2>IEC 62443-3-3 Coverage</h2><div id="iec">Loading...</div></div>
<script>
async function refresh() {
  const [fleet, risk, alerts, iec] = await Promise.all([
    fetch('/api/v1/fleet/health').then(r => r.json()),
    fetch('/api/v1/risk').then(r => r.json()),
    fetch('/api/v1/alerts').then(r => r.json()),
    fetch('/api/v1/iec62443/compliance').then(r => r.json()),
  ]);
  document.getElementById('fleet').innerHTML =
    `<p>Total: <b>${fleet.total_sensors}</b> · Healthy: <b>${fleet.healthy}</b> · Degraded: <b>${fleet.degraded}</b> · Offline: <b>${fleet.offline}</b></p>` +
    `<table><tr><th>Sensor</th><th>Status</th></tr>` +
    Object.entries(fleet.sensor_statuses).map(([k,v]) => `<tr><td>${k}</td><td><span class="badge ${v}">${v}</span></td></tr>`).join('') + `</table>`;
  document.getElementById('risk').innerHTML =
    `<table><tr><th>Asset</th><th>Zone</th><th>Score</th><th>Tier</th></tr>` +
    risk.map(a => `<tr><td>${a.asset_id}</td><td>${a.zone}</td><td><b>${a.score}</b></td><td><span class="badge ${a.tier}">${a.tier}</span></td></tr>`).join('') + `</table>`;
  document.getElementById('alerts').innerHTML =
    `<table><tr><th>Time</th><th>Rule</th><th>Severity</th><th>Src → Dst</th><th>Message</th></tr>` +
    alerts.slice(0, 20).map(a => `<tr><td>${a.time}</td><td>${a.rule_id}</td><td><span class="badge ${a.severity}">${a.severity}</span></td><td>${a.src} → ${a.dst}</td><td>${a.message}</td></tr>`).join('') + `</table>`;
  document.getElementById('iec').innerHTML =
    `<table><tr><th>SR</th><th>Requirement</th><th>G4 Control</th></tr>` +
    iec.map(m => `<tr><td><b>${m.sr_id}</b></td><td>${m.title}</td><td>${m.g4_capability}</td></tr>`).join('') + `</table>`;
}
refresh(); setInterval(refresh, 5000);
</script>
</body>
</html>
"#;
