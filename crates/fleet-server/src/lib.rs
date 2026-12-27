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
use ot_detect::{AlertPlane, OcsfAlert};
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
        .route("/metrics", get(prometheus_metrics))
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

async fn prometheus_metrics(State(state): State<Arc<AppState>>) -> String {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let fleet = state
        .fleet
        .read()
        .map(|r| r.evaluate_health(now_secs))
        .unwrap_or(FleetHealthSummary {
            evaluated_at_secs: now_secs,
            total_sensors: 0,
            healthy: 0,
            degraded: 0,
            offline: 0,
            sensor_statuses: BTreeMap::new(),
        });
    let (sec_alerts, hlth_alerts) = state
        .alerts
        .read()
        .map(|al| {
            let sec = al
                .iter()
                .filter(|a| a.alert_plane == AlertPlane::SecurityThreat)
                .count();
            let hlth = al
                .iter()
                .filter(|a| a.alert_plane == AlertPlane::OperationalHealth)
                .count();
            (sec, hlth)
        })
        .unwrap_or((0, 0));
    let risk_assets = state.risk_scores.read().map(|m| m.len()).unwrap_or(0);

    format!(
        concat!(
            "# HELP g4_fleet_sensors_total Total registered passive OT sensors.\n",
            "# TYPE g4_fleet_sensors_total gauge\n",
            "g4_fleet_sensors_total {}\n",
            "# HELP g4_fleet_sensors_healthy Healthy sensors.\n",
            "# TYPE g4_fleet_sensors_healthy gauge\n",
            "g4_fleet_sensors_healthy {}\n",
            "# HELP g4_fleet_sensors_degraded Degraded sensors (drops or NTP drift).\n",
            "# TYPE g4_fleet_sensors_degraded gauge\n",
            "g4_fleet_sensors_degraded {}\n",
            "# HELP g4_fleet_sensors_offline Offline stale sensors.\n",
            "# TYPE g4_fleet_sensors_offline gauge\n",
            "g4_fleet_sensors_offline {}\n",
            "# HELP g4_alerts_buffered Recent buffered OCSF findings by alert plane.\n",
            "# TYPE g4_alerts_buffered gauge\n",
            "g4_alerts_buffered{{plane=\"security_threat\"}} {}\n",
            "g4_alerts_buffered{{plane=\"operational_health\"}} {}\n",
            "# HELP g4_risk_assets_tracked Tracked OT assets with IEC 62443 risk scores.\n",
            "# TYPE g4_risk_assets_tracked gauge\n",
            "g4_risk_assets_tracked {}\n"
        ),
        fleet.total_sensors,
        fleet.healthy,
        fleet.degraded,
        fleet.offline,
        sec_alerts,
        hlth_alerts,
        risk_assets,
    )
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
  .security_threat { background:#450a0a; color:#fca5a5; border:1px solid #ef4444; }
  .operational_health { background:#1e3a5f; color:#7dd3fc; border:1px solid #38bdf8; }
  button { background:#1e293b; color:#e2e8f0; border:1px solid #334155; border-radius:6px; padding:6px 10px; cursor:pointer; font-size:0.8rem; margin:4px 4px 0 0; }
  button:hover { background:#334155; }
  button.danger { border-color:#ef4444; color:#fca5a5; }
</style>
</head>
<body>
  <h1>G4 · Passive OT Security Monitor</h1>
  <div class="sub">Strictly passive TAP/SPAN sensor fleet · MITRE ATT&amp;CK for ICS · IEC 62443-3-2 / 3-3 · Digital Twin Lab</div>
  <div class="grid">
    <div class="card"><h2>Fleet Health</h2><div id="fleet">Loading...</div></div>
    <div class="card"><h2>Asset Risk Leaderboard</h2><div id="risk">Loading...</div></div>
    <div class="card">
      <h2>Digital Twin Plant (Live Lab)</h2>
      <div id="twin" style="font-size:0.85rem;color:#94a3b8;">Connect ot-plant-sim on :8090</div>
      <div style="margin-top:10px;">
        <button onclick="inject({type:'plc_latency_spike',latency_ms:350,duration_secs:120})">Inject PLC Latency</button>
        <button class="danger" onclick="inject({type:'unauthorized_modbus_write',register:0,value:2900})">Modbus Overpressure</button>
        <button class="danger" onclick="inject({type:'s7_program_download_and_stop'})">S7 PLC Stop</button>
        <button class="danger" onclick="inject({type:'opc_ua_insecure_none_write'})">OPC UA None</button>
        <button onclick="resetPlant()">Reset Plant</button>
      </div>
    </div>
  </div>
  <div class="card" style="margin-bottom:16px"><h2>Recent OCSF Detection Findings</h2><div id="alerts">Loading...</div></div>
  <div class="card"><h2>IEC 62443-3-3 Coverage</h2><div id="iec">Loading...</div></div>
<script>
const SIM_URL = 'http://127.0.0.1:8090';
async function inject(kind) {
  try {
    await fetch(`${SIM_URL}/sim/inject`, { method:'POST', headers:{'content-type':'application/json'}, body:JSON.stringify({kind}) });
    refresh();
  } catch (e) { console.warn('plant-sim not reachable', e); }
}
async function resetPlant() {
  try { await fetch(`${SIM_URL}/sim/reset`, { method:'POST' }); refresh(); } catch {}
}
async function refresh() {
  const [fleet, risk, alerts, iec] = await Promise.all([
    fetch('/api/v1/fleet/health').then(r => r.json()),
    fetch('/api/v1/risk').then(r => r.json()),
    fetch('/api/v1/alerts').then(r => r.json()),
    fetch('/api/v1/iec62443/compliance').then(r => r.json()),
  ]);
  try {
    const st = await fetch(`${SIM_URL}/sim/state`).then(r => r.json());
    const alarms = st.active_alarms.length ? st.active_alarms.map(a => `<span class="badge critical">${a}</span>`).join(' ') : '<span class="badge healthy">nominal</span>';
    document.getElementById('twin').innerHTML =
      `Shift: <b>${st.shift}</b> · Press: <b>${st.press_force_bar.toFixed(1)} bar</b> · Oven: <b>${st.oven_temp_c.toFixed(1)} °C</b> · Conveyor: <b>${st.conveyor_rpm.toFixed(0)} RPM</b> · Chiller: <b>${st.chiller_supply_temp_c.toFixed(1)} °C</b><br/>Alarms: ${alarms}`;
  } catch {}
  document.getElementById('fleet').innerHTML =
    `<p>Total: <b>${fleet.total_sensors}</b> · Healthy: <b>${fleet.healthy}</b> · Degraded: <b>${fleet.degraded}</b> · Offline: <b>${fleet.offline}</b></p>` +
    `<table><tr><th>Sensor</th><th>Status</th></tr>` +
    Object.entries(fleet.sensor_statuses).map(([k,v]) => `<tr><td>${k}</td><td><span class="badge ${v}">${v}</span></td></tr>`).join('') + `</table>`;
  document.getElementById('risk').innerHTML =
    `<table><tr><th>Asset</th><th>Zone</th><th>Score</th><th>Tier</th></tr>` +
    risk.map(a => `<tr><td>${a.asset_id}</td><td>${a.zone}</td><td><b>${a.score}</b></td><td><span class="badge ${a.tier}">${a.tier}</span></td></tr>`).join('') + `</table>`;
  document.getElementById('alerts').innerHTML =
    `<table><tr><th>Time</th><th>Plane</th><th>Rule</th><th>Severity</th><th>Src → Dst</th><th>Message</th></tr>` +
    alerts.slice(0, 20).map(a => `<tr><td>${a.time}</td><td><span class="badge ${a.alert_plane || 'security_threat'}">${a.alert_plane || 'security_threat'}</span></td><td>${a.rule_id}</td><td><span class="badge ${a.severity}">${a.severity}</span></td><td>${a.src} → ${a.dst}</td><td>${a.message}</td></tr>`).join('') + `</table>`;
  document.getElementById('iec').innerHTML =
    `<table><tr><th>SR</th><th>Requirement</th><th>G4 Control</th></tr>` +
    iec.map(m => `<tr><td><b>${m.sr_id}</b></td><td>${m.title}</td><td>${m.g4_capability}</td></tr>`).join('') + `</table>`;
}
refresh(); setInterval(refresh, 5000);
</script>
</body>
</html>
"#;
