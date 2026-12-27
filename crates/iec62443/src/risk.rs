use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// Passive network exposure indicators observed for an OT asset.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AssetExposure {
    pub peer_count: usize,
    pub uses_cleartext_modbus: bool,
    pub uses_opcua_none: bool,
    pub uses_deprecated_opcua_policy: bool,
    pub conduit_violations: usize,
}

/// Inputs combining G1 asset criticality, passive exposure, and recent alerts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssetRiskInput {
    pub asset_id: String,
    pub ip: IpAddr,
    pub zone: String,
    /// Business/safety criticality from G1 (`1` = low .. `5` = safety-critical PLC).
    pub criticality: u8,
    pub exposure: AssetExposure,
    pub recent_critical_alerts: usize,
    pub recent_high_alerts: usize,
    pub recent_medium_alerts: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskTier {
    Low,
    Medium,
    High,
    Critical,
}

/// Composite 0..=100 risk score and explainable breakdown for prioritizing plant findings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetRiskScore {
    pub asset_id: String,
    pub ip: IpAddr,
    pub zone: String,
    pub score: u8,
    pub tier: RiskTier,
    pub criticality_points: u8,
    pub exposure_points: u8,
    pub alert_points: u8,
}

/// Compute a deterministic, explainable 0..=100 risk score for an OT asset.
///
/// Breakdown:
/// - Criticality (G1): up to 35 points (`1..=5` -> `7..=35`)
/// - Exposure (passive telemetry): up to 35 points
/// - Recent alerts (SIEM findings): up to 30 points
pub fn score_asset_risk(input: &AssetRiskInput) -> AssetRiskScore {
    let crit_clamped = input.criticality.clamp(1, 5);
    let criticality_points = crit_clamped * 7; // max 35

    let mut exp: u16 = 0;
    if input.exposure.uses_cleartext_modbus {
        exp += 8;
    }
    if input.exposure.uses_opcua_none {
        exp += 12;
    } else if input.exposure.uses_deprecated_opcua_policy {
        exp += 6;
    }
    exp += (input.exposure.peer_count.saturating_sub(2) as u16).min(5) * 2;
    exp += (input.exposure.conduit_violations as u16).min(3) * 5;
    let exposure_points = exp.min(35) as u8;

    let alert_raw: usize = input.recent_critical_alerts * 15
        + input.recent_high_alerts * 8
        + input.recent_medium_alerts * 3;
    let alert_points = alert_raw.min(30) as u8;

    let score = criticality_points
        .saturating_add(exposure_points)
        .saturating_add(alert_points)
        .min(100);

    let tier = match score {
        0..=29 => RiskTier::Low,
        30..=54 => RiskTier::Medium,
        55..=74 => RiskTier::High,
        _ => RiskTier::Critical,
    };

    AssetRiskScore {
        asset_id: input.asset_id.clone(),
        ip: input.ip,
        zone: input.zone.clone(),
        score,
        tier,
        criticality_points,
        exposure_points,
        alert_points,
    }
}
