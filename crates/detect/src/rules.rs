use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;

use ot_events::SecurityEvent;
use ot_proto_modbus::{Direction, Operation};
use serde::{Deserialize, Serialize};

use crate::baseline::{ChangeWindowCalendar, SuppressionRecord, ZoneBaseline};
use crate::inventory::{AssetRegistry, AssetRole};
use crate::ocsf::{AttackMapping, OcsfAlert, Severity};

/// Declarative condition evaluated against a normalized `SecurityEvent` + stateful context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RuleCondition {
    /// Modbus write (`Operation::Write`) from a host whose approved role is not `EngineeringStation`.
    WriteFromNonEngineering,
    /// Function code never observed for `(src, dst)` in the zone baseline.
    NewFunctionCodeForPair,
    /// Remote restart or diagnostics (`FC 0x08`) matching dangerous sub-functions (e.g., `0x0001`, `0x0004`).
    RemoteDiagnosticsRestart { sub_functions: Vec<u16> },
    /// Write operation outside an approved maintenance change window.
    WriteOutsideChangeWindow,
    /// Burst of exception responses from/to a peer within a sliding window.
    ExceptionBurst { threshold: usize, window_secs: i64 },
    /// Peer IP never observed in the zone baseline communicating with a PLC.
    NewPeerForPlc,
    /// High request volume / flood towards a destination PLC within a sliding window.
    AnomalousVolume { threshold: usize, window_secs: i64 },
    /// Any malformed protocol frame or TCP stream anomaly (ADR-404).
    MalformedTraffic,
    /// Any write originating from a host whose approved role is `ReadOnlyGateway` (G3 cross-check).
    WriteFromReadOnlyGateway,
    /// Modbus operation targeting register/coil addresses outside the learned `ZoneBaseline` bounds
    /// (catches FrostyGoop / compromised-HMI setpoint tampering even from trusted peers).
    AddressOutOfBaseline {
        #[serde(default = "default_true")]
        writes_only: bool,
    },
    /// Distinct TCP flow burst targeting a single PLC within a sliding window
    /// (catches PLC TCP socket-table exhaustion, 4–16 concurrent connections, or scan sweeps).
    ConnectionExhaustion { max_flows: usize, window_secs: i64 },
}

/// Declarative YAML detection rule mapped to MITRE ATT&CK for ICS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectionRule {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub attacks: Vec<AttackMapping>,
    pub condition: RuleCondition,
}

const fn default_true() -> bool {
    true
}

/// Versioned collection of declarative YAML detection rules.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleSet {
    pub version: String,
    pub rules: Vec<DetectionRule>,
}

impl RuleSet {
    pub fn from_yaml(yaml: &str) -> Result<Self, serde_yaml_ng::Error> {
        serde_yaml_ng::from_str(yaml)
    }

    pub fn to_yaml(&self) -> Result<String, serde_yaml_ng::Error> {
        serde_yaml_ng::to_string(self)
    }

    /// Default F3 + G3 detection rule set covering all table detections in the plan.
    pub fn default_modbus_rules() -> Self {
        Self {
            version: "1.0.0".to_owned(),
            rules: vec![
                DetectionRule {
                    id: "R-MOD-001".to_owned(),
                    title: "Unauthorized Modbus write from non-engineering host".to_owned(),
                    severity: Severity::High,
                    enabled: true,
                    attacks: vec![
                        AttackMapping {
                            technique_id: "T0855".to_owned(),
                            technique_name: "Unauthorized Command Message".to_owned(),
                            tactic: "Impair Process Control".to_owned(),
                        },
                        AttackMapping {
                            technique_id: "T0836".to_owned(),
                            technique_name: "Modify Parameter".to_owned(),
                            tactic: "Impair Process Control".to_owned(),
                        },
                    ],
                    condition: RuleCondition::WriteFromNonEngineering,
                },
                DetectionRule {
                    id: "R-MOD-002".to_owned(),
                    title: "New Modbus function code observed for pair".to_owned(),
                    severity: Severity::Medium,
                    enabled: true,
                    attacks: vec![
                        AttackMapping {
                            technique_id: "T0846".to_owned(),
                            technique_name: "Remote System Discovery".to_owned(),
                            tactic: "Discovery".to_owned(),
                        },
                        AttackMapping {
                            technique_id: "T0888".to_owned(),
                            technique_name: "Remote System Information Discovery".to_owned(),
                            tactic: "Discovery".to_owned(),
                        },
                    ],
                    condition: RuleCondition::NewFunctionCodeForPair,
                },
                DetectionRule {
                    id: "R-MOD-003".to_owned(),
                    title: "Remote PLC restart or listen-only diagnostic command".to_owned(),
                    severity: Severity::Critical,
                    enabled: true,
                    attacks: vec![AttackMapping {
                        technique_id: "T0816".to_owned(),
                        technique_name: "Device Restart/Shutdown".to_owned(),
                        tactic: "Inhibit Response Function".to_owned(),
                    }],
                    condition: RuleCondition::RemoteDiagnosticsRestart {
                        sub_functions: vec![0x0001, 0x0004],
                    },
                },
                DetectionRule {
                    id: "R-MOD-004".to_owned(),
                    title: "Modbus write outside approved maintenance change window".to_owned(),
                    severity: Severity::High,
                    enabled: true,
                    attacks: vec![AttackMapping {
                        technique_id: "T0836".to_owned(),
                        technique_name: "Modify Parameter".to_owned(),
                        tactic: "Impair Process Control".to_owned(),
                    }],
                    condition: RuleCondition::WriteOutsideChangeWindow,
                },
                DetectionRule {
                    id: "R-MOD-005".to_owned(),
                    title: "Burst of Modbus exception responses".to_owned(),
                    severity: Severity::Medium,
                    enabled: true,
                    attacks: vec![AttackMapping {
                        technique_id: "T0846".to_owned(),
                        technique_name: "Remote System Discovery".to_owned(),
                        tactic: "Discovery".to_owned(),
                    }],
                    condition: RuleCondition::ExceptionBurst {
                        threshold: 5,
                        window_secs: 10,
                    },
                },
                DetectionRule {
                    id: "R-MOD-006".to_owned(),
                    title: "New peer IP communicating with PLC".to_owned(),
                    severity: Severity::High,
                    enabled: true,
                    attacks: vec![AttackMapping {
                        technique_id: "T0846".to_owned(),
                        technique_name: "Remote System Discovery".to_owned(),
                        tactic: "Discovery".to_owned(),
                    }],
                    condition: RuleCondition::NewPeerForPlc,
                },
                DetectionRule {
                    id: "R-MOD-007".to_owned(),
                    title: "Anomalous Modbus request flood towards PLC".to_owned(),
                    severity: Severity::High,
                    enabled: true,
                    attacks: vec![AttackMapping {
                        technique_id: "T0814".to_owned(),
                        technique_name: "Denial of Service".to_owned(),
                        tactic: "Inhibit Response Function".to_owned(),
                    }],
                    condition: RuleCondition::AnomalousVolume {
                        threshold: 50,
                        window_secs: 5,
                    },
                },
                DetectionRule {
                    id: "R-MOD-008".to_owned(),
                    title: "Malformed Modbus/TCP frame or TCP stream anomaly".to_owned(),
                    severity: Severity::Medium,
                    enabled: true,
                    attacks: vec![AttackMapping {
                        technique_id: "T0855".to_owned(),
                        technique_name: "Unauthorized Command Message".to_owned(),
                        tactic: "Execution".to_owned(),
                    }],
                    condition: RuleCondition::MalformedTraffic,
                },
                DetectionRule {
                    id: "R-G3-001".to_owned(),
                    title: "Write command originated from read-only IIoT gateway (G3 violation)"
                        .to_owned(),
                    severity: Severity::Critical,
                    enabled: true,
                    attacks: vec![AttackMapping {
                        technique_id: "T0855".to_owned(),
                        technique_name: "Unauthorized Command Message".to_owned(),
                        tactic: "Impair Process Control".to_owned(),
                    }],
                    condition: RuleCondition::WriteFromReadOnlyGateway,
                },
                DetectionRule {
                    id: "R-MOD-010".to_owned(),
                    title: "Modbus write targeting register/coil address outside learned baseline"
                        .to_owned(),
                    severity: Severity::High,
                    enabled: true,
                    attacks: vec![
                        AttackMapping {
                            technique_id: "T0836".to_owned(),
                            technique_name: "Modify Parameter".to_owned(),
                            tactic: "Impair Process Control".to_owned(),
                        },
                        AttackMapping {
                            technique_id: "T0855".to_owned(),
                            technique_name: "Unauthorized Command Message".to_owned(),
                            tactic: "Impair Process Control".to_owned(),
                        },
                    ],
                    condition: RuleCondition::AddressOutOfBaseline { writes_only: true },
                },
                DetectionRule {
                    id: "R-MOD-011".to_owned(),
                    title: "PLC TCP connection table exhaustion / rapid distinct flow burst"
                        .to_owned(),
                    severity: Severity::High,
                    enabled: true,
                    attacks: vec![AttackMapping {
                        technique_id: "T0814".to_owned(),
                        technique_name: "Denial of Service".to_owned(),
                        tactic: "Inhibit Response Function".to_owned(),
                    }],
                    condition: RuleCondition::ConnectionExhaustion {
                        max_flows: 8,
                        window_secs: 10,
                    },
                },
            ],
        }
    }
}

/// Output of evaluating an event against the detection engine.
#[derive(Debug, Default)]
pub struct AlertDecision {
    pub alerts: Vec<OcsfAlert>,
    pub suppressions: Vec<SuppressionRecord>,
}

/// Stateful protocol-aware OT detection engine.
pub struct RuleEngine {
    rules: RuleSet,
    registry: AssetRegistry,
    baselines: BTreeMap<String, ZoneBaseline>,
    calendar: ChangeWindowCalendar,
    exception_windows: BTreeMap<(IpAddr, IpAddr), VecDeque<i64>>,
    volume_windows: BTreeMap<IpAddr, VecDeque<i64>>,
    /// Track active flood cooldown so a 200-packet burst emits crisp alerts rather than spamming per packet.
    last_volume_alert_secs: BTreeMap<IpAddr, i64>,
    last_exception_alert_secs: BTreeMap<(IpAddr, IpAddr), i64>,
    flow_windows: BTreeMap<IpAddr, VecDeque<(i64, String)>>,
    last_conn_exhaust_alert_secs: BTreeMap<IpAddr, i64>,
}

impl RuleEngine {
    pub fn new(
        rules: RuleSet,
        registry: AssetRegistry,
        baselines: Vec<ZoneBaseline>,
        calendar: ChangeWindowCalendar,
    ) -> Self {
        let baselines = baselines.into_iter().map(|b| (b.zone.clone(), b)).collect();
        Self {
            rules,
            registry,
            baselines,
            calendar,
            exception_windows: BTreeMap::new(),
            volume_windows: BTreeMap::new(),
            last_volume_alert_secs: BTreeMap::new(),
            last_exception_alert_secs: BTreeMap::new(),
            flow_windows: BTreeMap::new(),
            last_conn_exhaust_alert_secs: BTreeMap::new(),
        }
    }

    /// Evaluate a single normalized `SecurityEvent` against all enabled rules.
    pub fn evaluate(&mut self, ev: &SecurityEvent) -> AlertDecision {
        let mut decision = AlertDecision::default();
        let src_ip = ev.src.ip();
        let dst_ip = ev.dst.ip();
        let is_request = ev.direction == Some(Direction::Request);
        let baseline = self.baselines.get(&ev.zone);

        for rule in &self.rules.rules {
            if !rule.enabled {
                continue;
            }
            match &rule.condition {
                RuleCondition::WriteFromNonEngineering => {
                    if is_request && ev.op == Operation::Write && ev.malformed.is_none() {
                        let role = self.registry.by_ip(src_ip).map(|a| a.role);
                        if role != Some(AssetRole::EngineeringStation) {
                            decision.alerts.push(OcsfAlert::from_event(
                                ev,
                                &rule.id,
                                &rule.title,
                                format!(
                                    "Modbus write FC {:?} from non-engineering host {src_ip} (role={role:?}) to {dst_ip}",
                                    ev.function_code
                                ),
                                rule.severity,
                                rule.attacks.clone(),
                            ));
                        }
                    }
                }
                RuleCondition::WriteFromReadOnlyGateway => {
                    if is_request && ev.op == Operation::Write && ev.malformed.is_none() {
                        let role = self.registry.by_ip(src_ip).map(|a| a.role);
                        if role == Some(AssetRole::ReadOnlyGateway) {
                            decision.alerts.push(OcsfAlert::from_event(
                                ev,
                                &rule.id,
                                &rule.title,
                                format!(
                                    "Read-only gateway {src_ip} issued Modbus write FC {:?} to {dst_ip}",
                                    ev.function_code
                                ),
                                rule.severity,
                                rule.attacks.clone(),
                            ));
                        }
                    }
                }
                RuleCondition::NewFunctionCodeForPair => {
                    if is_request
                        && ev.malformed.is_none()
                        && let Some(fc) = ev.function_code
                        && let Some(zb) = baseline
                        && let Some(pair) = zb.find_pair(src_ip, dst_ip)
                        && !pair.allowed_function_codes.contains(&fc)
                    {
                        decision.alerts.push(OcsfAlert::from_event(
                            ev,
                            &rule.id,
                            &rule.title,
                            format!(
                                "Function code 0x{fc:02X} ({fc}) never seen in baseline for {src_ip} -> {dst_ip}"
                            ),
                            rule.severity,
                            rule.attacks.clone(),
                        ));
                    }
                }
                RuleCondition::RemoteDiagnosticsRestart { sub_functions } => {
                    if is_request
                        && ev.function_code == Some(0x08)
                        && let Some(sf) = ev.sub_function
                        && sub_functions.contains(&sf)
                    {
                        decision.alerts.push(OcsfAlert::from_event(
                            ev,
                            &rule.id,
                            &rule.title,
                            format!(
                                "Modbus Diagnostics FC 0x08 sub-function 0x{sf:04X} sent from {src_ip} to {dst_ip}"
                            ),
                            rule.severity,
                            rule.attacks.clone(),
                        ));
                    }
                }
                RuleCondition::WriteOutsideChangeWindow => {
                    if is_request && ev.op == Operation::Write && ev.malformed.is_none() {
                        let role = self.registry.by_ip(src_ip).map(|a| a.role);
                        // Only apply change-window policy to authorized engineering stations
                        // (unauthorized hosts are already caught by WriteFromNonEngineering).
                        if role == Some(AssetRole::EngineeringStation) {
                            if let Some(win) = self
                                .calendar
                                .active_window_for(&ev.zone, src_ip, ev.ts.secs)
                            {
                                decision.suppressions.push(SuppressionRecord {
                                    ts_secs: ev.ts.secs,
                                    ticket_id: win.ticket_id.clone(),
                                    rule_id: rule.id.clone(),
                                    src_ip,
                                    dst_ip,
                                    flow_id: ev.flow_id.clone(),
                                });
                            } else {
                                decision.alerts.push(OcsfAlert::from_event(
                                    ev,
                                    &rule.id,
                                    &rule.title,
                                    format!(
                                        "Engineering write FC {:?} from {src_ip} to {dst_ip} outside any approved maintenance window",
                                        ev.function_code
                                    ),
                                    rule.severity,
                                    rule.attacks.clone(),
                                ));
                            }
                        }
                    }
                }
                RuleCondition::ExceptionBurst {
                    threshold,
                    window_secs,
                } => {
                    if ev.exception.is_some() {
                        let key = (src_ip, dst_ip);
                        let q = self.exception_windows.entry(key).or_default();
                        q.push_back(ev.ts.secs);
                        while let Some(&front) = q.front() {
                            if ev.ts.secs - front > *window_secs {
                                q.pop_front();
                            } else {
                                break;
                            }
                        }
                        let cooled = self
                            .last_exception_alert_secs
                            .get(&key)
                            .is_none_or(|&t| ev.ts.secs - t >= *window_secs);
                        if q.len() >= *threshold && cooled {
                            self.last_exception_alert_secs.insert(key, ev.ts.secs);
                            decision.alerts.push(OcsfAlert::from_event(
                                ev,
                                &rule.id,
                                &rule.title,
                                format!(
                                    "{} Modbus exception responses within {}s between {src_ip} and {dst_ip}",
                                    q.len(),
                                    window_secs
                                ),
                                rule.severity,
                                rule.attacks.clone(),
                            ));
                        }
                    }
                }
                RuleCondition::NewPeerForPlc => {
                    if is_request
                        && let Some(zb) = baseline
                        && zb.find_pair(src_ip, dst_ip).is_none()
                    {
                        let dst_is_plc = self
                            .registry
                            .by_ip(dst_ip)
                            .is_some_and(|a| a.role == AssetRole::ModbusSlave);
                        if dst_is_plc {
                            decision.alerts.push(OcsfAlert::from_event(
                                ev,
                                &rule.id,
                                &rule.title,
                                format!(
                                    "Unbaselined peer {src_ip} initiated communication with PLC {dst_ip}"
                                ),
                                rule.severity,
                                rule.attacks.clone(),
                            ));
                        }
                    }
                }
                RuleCondition::AnomalousVolume {
                    threshold,
                    window_secs,
                } => {
                    if is_request {
                        let q = self.volume_windows.entry(dst_ip).or_default();
                        q.push_back(ev.ts.secs);
                        while let Some(&front) = q.front() {
                            if ev.ts.secs - front > *window_secs {
                                q.pop_front();
                            } else {
                                break;
                            }
                        }
                        let cooled = self
                            .last_volume_alert_secs
                            .get(&dst_ip)
                            .is_none_or(|&t| ev.ts.secs - t >= *window_secs);
                        if q.len() >= *threshold && cooled {
                            self.last_volume_alert_secs.insert(dst_ip, ev.ts.secs);
                            decision.alerts.push(OcsfAlert::from_event(
                                ev,
                                &rule.id,
                                &rule.title,
                                format!(
                                    "High request rate ({} requests in {}s) targeting {dst_ip}",
                                    q.len(),
                                    window_secs
                                ),
                                rule.severity,
                                rule.attacks.clone(),
                            ));
                        }
                    }
                }
                RuleCondition::MalformedTraffic => {
                    if let Some(ref info) = ev.malformed {
                        decision.alerts.push(OcsfAlert::from_event(
                            ev,
                            &rule.id,
                            &rule.title,
                            format!("Malformed traffic ({}): {}", info.reason, info.detail),
                            rule.severity,
                            rule.attacks.clone(),
                        ));
                    }
                }
                RuleCondition::AddressOutOfBaseline { writes_only } => {
                    if is_request
                        && ev.malformed.is_none()
                        && (!*writes_only || ev.op == Operation::Write)
                        && let Some(range) = ev.address_range
                        && let Some(zb) = baseline
                        && let Some(pair) = zb.find_pair(src_ip, dst_ip)
                        && !ZoneBaseline::address_within_baseline(pair, range)
                    {
                        decision.alerts.push(OcsfAlert::from_event(
                            ev,
                            &rule.id,
                            &rule.title,
                            format!(
                                "Modbus address range {}..={} from {src_ip} to {dst_ip} exceeds learned baseline {:?}..={:?}",
                                range.start,
                                range.start.saturating_add(range.count).saturating_sub(1),
                                pair.min_address,
                                pair.max_address
                            ),
                            rule.severity,
                            rule.attacks.clone(),
                        ));
                    }
                }
                RuleCondition::ConnectionExhaustion {
                    max_flows,
                    window_secs,
                } => {
                    if is_request {
                        let q = self.flow_windows.entry(dst_ip).or_default();
                        while let Some((front_ts, _)) = q.front() {
                            if ev.ts.secs - *front_ts > *window_secs {
                                q.pop_front();
                            } else {
                                break;
                            }
                        }
                        if !q.iter().any(|(_, fid)| fid == &ev.flow_id) {
                            let cap = (*max_flows).saturating_mul(4).max(64);
                            if q.len() >= cap {
                                q.pop_front();
                            }
                            q.push_back((ev.ts.secs, ev.flow_id.clone()));
                        }
                        let cooled = self
                            .last_conn_exhaust_alert_secs
                            .get(&dst_ip)
                            .is_none_or(|&t| ev.ts.secs - t >= *window_secs);
                        if q.len() >= *max_flows && cooled {
                            self.last_conn_exhaust_alert_secs.insert(dst_ip, ev.ts.secs);
                            decision.alerts.push(OcsfAlert::from_event(
                                ev,
                                &rule.id,
                                &rule.title,
                                format!(
                                    "{} distinct TCP flows opened to PLC {dst_ip} within {}s (threshold={})",
                                    q.len(),
                                    window_secs,
                                    max_flows
                                ),
                                rule.severity,
                                rule.attacks.clone(),
                            ));
                        }
                    }
                }
            }
        }

        decision
    }
}
