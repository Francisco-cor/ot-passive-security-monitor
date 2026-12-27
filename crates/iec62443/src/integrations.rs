//! Portfolio integration contracts for G1 (CMMS), G2 (Diagnostic AI), and G3 (IIoT Gateway).
//!
//! Strictly enforces the read-only / scoped contracts from the architecture plan:
//! - G1: `assets:read` (import approved registry) + `security-events:write` (informational only)
//! - G2: read-only explanation payload with ATT&CK + IEC 62443 citations (no write tools)
//! - G3: monitored as a read-only gateway (any write is flagged as critical cross-verification)

use std::collections::BTreeSet;
use std::net::IpAddr;

use ot_detect::{ApprovedAsset, AssetRegistry, AssetRole, AttackMapping, OcsfAlert, Severity};
use serde::{Deserialize, Serialize};

/// DTO returned by G1's read-only `assets:read` API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct G1AssetDto {
    pub asset_id: String,
    pub ip: IpAddr,
    pub name: String,
    pub zone: String,
    pub role: AssetRole,
    pub criticality: u8,
    pub doc_url: Option<String>,
    pub allowed_function_codes: BTreeSet<u8>,
}

/// Convert G1 `assets:read` payload into G4's approved `AssetRegistry`.
pub fn import_g1_registry(version: impl Into<String>, dtos: &[G1AssetDto]) -> AssetRegistry {
    AssetRegistry {
        version: version.into(),
        assets: dtos
            .iter()
            .map(|d| ApprovedAsset {
                ip: d.ip,
                name: d.name.clone(),
                zone: d.zone.clone(),
                role: d.role,
                criticality: d.criticality,
                allowed_unit_ids: BTreeSet::new(),
                allowed_function_codes: d.allowed_function_codes.clone(),
            })
            .collect(),
    }
}

/// Scoped informational finding sent to G1's `security-events:write` endpoint
/// for read-only display on the asset's maintenance page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct G1SecurityFinding {
    pub asset_id: String,
    pub timestamp: String,
    pub severity: Severity,
    pub rule_id: String,
    pub summary: String,
    pub attack_techniques: Vec<String>,
    pub flow_id: String,
    /// Always `true`: informational only; G4 never alters G1 work orders automatically.
    pub read_only_advisory: bool,
}

impl G1SecurityFinding {
    pub fn from_ocsf(asset_id: impl Into<String>, alert: &OcsfAlert) -> Self {
        Self {
            asset_id: asset_id.into(),
            timestamp: alert.time.clone(),
            severity: alert.severity,
            rule_id: alert.rule_id.clone(),
            summary: alert.message.clone(),
            attack_techniques: alert
                .attacks
                .iter()
                .map(|a| a.technique_id.clone())
                .collect(),
            flow_id: alert.flow_id.clone(),
            read_only_advisory: true,
        }
    }
}

/// Read-only context payload handed to G2 so it can explain an alert citing ATT&CK for ICS
/// and asset documentation without access to any write or control tools.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct G2AlertExplanationContext {
    pub alert_rule_id: String,
    pub alert_title: String,
    pub alert_detail: String,
    pub attacks: Vec<AttackMapping>,
    pub asset_name: String,
    pub asset_zone: String,
    pub asset_doc_url: Option<String>,
    pub iec62443_references: Vec<String>,
    /// Explicitly declares zero active/write tool permissions for the G2 assistant.
    pub write_tools_permitted: bool,
}

impl G2AlertExplanationContext {
    pub fn build(alert: &OcsfAlert, asset: &G1AssetDto, iec_refs: Vec<String>) -> Self {
        Self {
            alert_rule_id: alert.rule_id.clone(),
            alert_title: alert.title.clone(),
            alert_detail: alert.message.clone(),
            attacks: alert.attacks.clone(),
            asset_name: asset.name.clone(),
            asset_zone: asset.zone.clone(),
            asset_doc_url: asset.doc_url.clone(),
            iec62443_references: iec_refs,
            write_tools_permitted: false,
        }
    }
}
