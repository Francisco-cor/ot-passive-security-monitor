use std::net::SocketAddr;

use ot_events::SecurityEvent;
use ot_proto_modbus::AddressRange;
use serde::{Deserialize, Serialize};

/// OCSF Severity IDs (`1`=Informational .. `5`=Critical).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub const fn ocsf_id(self) -> u8 {
        match self {
            Self::Informational => 1,
            Self::Low => 2,
            Self::Medium => 3,
            Self::High => 4,
            Self::Critical => 5,
        }
    }

    pub const fn syslog_pri(self) -> u8 {
        // Local0 (16 * 8 = 128) + RFC 5424 severity
        let sev = match self {
            Self::Critical => 2,
            Self::High => 3,
            Self::Medium => 4,
            Self::Low => 5,
            Self::Informational => 6,
        };
        128 + sev
    }
}

/// MITRE ATT&CK for ICS technique metadata attached to an alert.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackMapping {
    pub technique_id: String,
    pub technique_name: String,
    pub tactic: String,
}

/// Logical alert routing plane separating SOC cyber threats from OT operational health events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertPlane {
    /// Potential adversarial activity (unauthorized writes, recon, protocol hijack, conduit breach).
    #[default]
    SecurityThreat,
    /// Non-adversarial OT reliability / sensor health signal (PLC silence, socket >80%, cert expiry, SPAN loss).
    OperationalHealth,
}

impl AlertPlane {
    /// Default plane classification for a G4 rule identifier.
    pub fn for_rule_id(rule_id: &str) -> Self {
        if rule_id.starts_with("R-HLTH-") || rule_id == "R-MOD-011" {
            Self::OperationalHealth
        } else {
            Self::SecurityThreat
        }
    }
}

/// OCSF Detection Finding (`class_uid: 2004`, `category_uid: 2`) exported to a SIEM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OcsfAlert {
    pub class_uid: u16,
    pub category_uid: u8,
    pub class_name: String,
    pub time: String,
    pub time_epoch_secs: i64,
    pub severity: Severity,
    pub severity_id: u8,
    #[serde(default)]
    pub alert_plane: AlertPlane,
    pub rule_id: String,
    pub title: String,
    pub message: String,
    pub attacks: Vec<AttackMapping>,
    pub sensor: String,
    pub zone: String,
    pub flow_id: String,
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub proto: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unit_id: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function_code: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address_range: Option<AddressRange>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub_function: Option<u16>,
}

impl OcsfAlert {
    pub fn from_event(
        ev: &SecurityEvent,
        rule_id: impl Into<String>,
        title: impl Into<String>,
        message: impl Into<String>,
        severity: Severity,
        attacks: Vec<AttackMapping>,
    ) -> Self {
        let rule_id = rule_id.into();
        let alert_plane = AlertPlane::for_rule_id(&rule_id);
        Self {
            class_uid: 2004,
            category_uid: 2,
            class_name: "Detection Finding".to_owned(),
            time: ev.ts.to_rfc3339(),
            time_epoch_secs: ev.ts.secs,
            severity,
            severity_id: severity.ocsf_id(),
            alert_plane,
            rule_id,
            title: title.into(),
            message: message.into(),
            attacks,
            sensor: ev.sensor.clone(),
            zone: ev.zone.clone(),
            flow_id: ev.flow_id.clone(),
            src: ev.src,
            dst: ev.dst,
            proto: format!("{:?}", ev.proto).to_ascii_lowercase(),
            unit_id: ev.unit_id,
            function_code: ev.function_code,
            address_range: ev.address_range,
            sub_function: ev.sub_function,
        }
    }

    pub const fn with_plane(mut self, plane: AlertPlane) -> Self {
        self.alert_plane = plane;
        self
    }

    pub fn to_json_line(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// Format as RFC 5424 Syslog message carrying the OCSF JSON payload.
    pub fn to_syslog_rfc5424(&self) -> String {
        let pri = self.severity.syslog_pri();
        let json = self.to_json_line().unwrap_or_else(|_| "{}".to_owned());
        format!(
            "<{pri}>1 {} {} ot-monitor - {} - {json}",
            self.time, self.sensor, self.rule_id
        )
    }
}

/// Sink abstraction for exporting OCSF alerts to a SIEM (OpenSearch, Wazuh, Syslog, HTTP).
pub trait SiemSink {
    fn emit(&mut self, alert: OcsfAlert);
}

impl SiemSink for Vec<OcsfAlert> {
    fn emit(&mut self, alert: OcsfAlert) {
        self.push(alert);
    }
}
