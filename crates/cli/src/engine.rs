//! Unified pilot-ready OT security engine wiring all workspace crates together:
//! - Passive capture + L2 MAC OUI inventory (`ot-flow`, `ot-detect`)
//! - Multi-protocol decoding (Modbus/TCP + OPC UA, and extensible to S7/ENIP/BACnet)
//! - Stateful Modbus transaction correlation (`TransactionCorrelator`)
//! - Declarative MITRE ATT&CK for ICS rules + sliding-window deduplication (`RuleEngine`, `AlertDeduplicator`)
//! - OPC UA secure-channel & policy analysis (`OpcUaAnalyzer`)
//! - IEC 62443-3-2 zones & conduits enforcement (`ConduitEvaluator`)
//! - Shadow/learning mode (`BaselineLearner`) & OCSF alert export (`RotatedJsonlSink`, `SyslogSiemClient`)

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};

use ed25519_dalek::VerifyingKey;
use ot_detect::{
    AlertDeduplicator, AlertPlane, AssetRegistry, BaselineLearner, ChangeWindowCalendar,
    InventoryDiff, LivenessWatchdog, OcsfAlert, PassiveInventory, RuleEngine, RuleSet, Severity,
    SuppressionRecord, TransactionCorrelator, ZoneBaseline,
};
use ot_events::{Protocol, SecurityEvent, Timestamp};
use ot_iec62443::{ConduitEvaluator, ConduitViolation, FlowObservation, NetworkModel};
use ot_ops::{SensorHeartbeat, SignedBundle, SigningError, query_local_chrony, verify_bundle};
use ot_proto_modbus::Operation;
use ot_proto_opcua::{OpcUaAlert, OpcUaAnalyzer, OpcUaChunk, OpcUaPolicyConfig};

/// Configuration for the unified pilot security engine.
#[derive(Debug, Clone)]
pub struct PilotEngineConfig {
    pub sensor: String,
    pub zone: String,
    /// When `true`, learns baseline & inventory without emitting active SIEM alerts (first-week calibration).
    pub shadow_mode: bool,
    /// Alert deduplication window in seconds (`0` disables deduplication).
    pub dedup_window_secs: i64,
    /// Optional learning cutoff timestamp for `BaselineLearner`.
    pub learning_end_secs: Option<i64>,
    pub registry: AssetRegistry,
    pub rules: RuleSet,
    pub baselines: Vec<ZoneBaseline>,
    pub calendar: ChangeWindowCalendar,
    pub iec62443_model: Option<NetworkModel>,
    pub opcua_policy: OpcUaPolicyConfig,
    /// Optional passive PLC/RTU silence watchdog timeout in seconds (`R-HLTH-001`).
    pub watchdog_silence_secs: Option<i64>,
    /// TCP ports serving Modbus RTU-over-TCP serial tunneling (e.g., Moxa NPort 4001/5001).
    pub rtu_over_tcp_ports: Vec<u16>,
    /// TCP ports monitored for unauthorized IT->OT remote access (`VNC`/`RDP`/`TeamViewer`, `R-REM-001`).
    pub remote_access_ports: Vec<u16>,
    /// Number of stream gaps before health-gating routes `tcp_stream_gap` to `OperationalHealth` (`R-HLTH-003`).
    pub health_gate_gap_threshold: usize,
}

impl Default for PilotEngineConfig {
    fn default() -> Self {
        Self {
            sensor: "sensor-lab-01".to_owned(),
            zone: "cell-a".to_owned(),
            shadow_mode: false,
            dedup_window_secs: 30,
            learning_end_secs: None,
            registry: AssetRegistry::default(),
            rules: RuleSet::default_modbus_rules(),
            baselines: Vec::new(),
            calendar: ChangeWindowCalendar::default(),
            iec62443_model: None,
            opcua_policy: OpcUaPolicyConfig::default(),
            watchdog_silence_secs: None,
            rtu_over_tcp_ports: Vec::new(),
            remote_access_ports: vec![3389, 5900, 5901, 5902, 5938],
            health_gate_gap_threshold: 5,
        }
    }
}

/// Output emitted by `PilotEngine` for each processed event or OPC UA chunk.
#[derive(Debug, Default)]
pub struct EngineOutput {
    pub alerts: Vec<OcsfAlert>,
    pub opcua_alerts: Vec<OpcUaAlert>,
    pub conduit_violations: Vec<ConduitViolation>,
    pub suppressions: Vec<SuppressionRecord>,
    pub avg_modbus_latency_ms: f64,
}

/// Verify and load a `RuleSet` from an Ed25519-signed JSON bundle (F5).
pub fn load_signed_ruleset(bundle_json: &str, verifying_key_hex: &str) -> Result<RuleSet, String> {
    let key_bytes = hex::decode(verifying_key_hex.trim())
        .map_err(|e| format!("invalid verifying key hex: {e}"))?;
    let key_arr: [u8; 32] = key_bytes
        .try_into()
        .map_err(|_| "verifying key must be exactly 32 bytes (64 hex chars)".to_owned())?;
    let vk = VerifyingKey::from_bytes(&key_arr)
        .map_err(|e| format!("invalid Ed25519 verifying key: {e}"))?;
    let bundle: SignedBundle = serde_json::from_str(bundle_json)
        .map_err(|e| format!("invalid signed bundle JSON: {e}"))?;
    verify_bundle(&vk, &bundle).map_err(|e: SigningError| e.to_string())?;
    let yaml = std::str::from_utf8(&bundle.payload)
        .map_err(|e| format!("signed ruleset payload is not UTF-8: {e}"))?;
    RuleSet::from_yaml(yaml).map_err(|e| format!("signed ruleset YAML error: {e}"))
}

/// Unified stateful engine used by `ot-monitor` in both offline pilot evaluation and live TAP mode.
pub struct PilotEngine {
    sensor: String,
    zone: String,
    shadow_mode: bool,
    registry: AssetRegistry,
    inventory: PassiveInventory,
    learner: Option<BaselineLearner>,
    correlator: TransactionCorrelator,
    rule_engine: RuleEngine,
    dedup: Option<AlertDeduplicator>,
    conduit_eval: Option<ConduitEvaluator>,
    opcua_analyzer: OpcUaAnalyzer,
    watchdog: Option<LivenessWatchdog>,
    rtu_over_tcp_ports: Vec<u16>,
    remote_access_ports: Vec<u16>,
    health_gate_gap_threshold: usize,
    stream_gap_count: usize,
    pub total_events: u64,
    pub total_alerts_emitted: u64,
    pub total_conduit_violations: u64,
}

impl PilotEngine {
    pub fn new(config: PilotEngineConfig) -> Self {
        let learner = config
            .learning_end_secs
            .map(|end| BaselineLearner::new(&config.zone, end));
        let dedup = if config.dedup_window_secs > 0 {
            Some(AlertDeduplicator::new(config.dedup_window_secs, 4096))
        } else {
            None
        };
        let conduit_eval = config.iec62443_model.map(ConduitEvaluator::new);
        let mut opc_cfg = config.opcua_policy;
        if opc_cfg.approved_clients.is_empty() && !config.registry.assets.is_empty() {
            opc_cfg.approved_clients = config
                .registry
                .assets
                .iter()
                .map(|a| a.ip)
                .collect::<BTreeSet<IpAddr>>();
        }
        if opc_cfg.engineering_clients.is_empty() {
            opc_cfg.engineering_clients = config
                .registry
                .assets
                .iter()
                .filter(|a| a.role == ot_detect::AssetRole::EngineeringStation)
                .map(|a| a.ip)
                .collect();
        }
        if opc_cfg.zone.is_empty() {
            opc_cfg.zone = config.zone.clone();
        }
        if opc_cfg.sensor.is_empty() {
            opc_cfg.sensor = config.sensor.clone();
        }

        let rule_engine = RuleEngine::new(
            config.rules,
            config.registry.clone(),
            config.baselines,
            config.calendar,
        );
        let watchdog = config.watchdog_silence_secs.map(|timeout| {
            let monitored: BTreeSet<IpAddr> = config
                .registry
                .assets
                .iter()
                .filter(|a| a.role == ot_detect::AssetRole::ModbusSlave)
                .map(|a| a.ip)
                .collect();
            LivenessWatchdog::new(timeout, 3, monitored)
        });

        Self {
            sensor: config.sensor,
            zone: config.zone,
            shadow_mode: config.shadow_mode,
            registry: config.registry,
            inventory: PassiveInventory::new(),
            learner,
            correlator: TransactionCorrelator::new(4096, 60),
            rule_engine,
            dedup,
            conduit_eval,
            opcua_analyzer: OpcUaAnalyzer::new(opc_cfg),
            watchdog,
            rtu_over_tcp_ports: config.rtu_over_tcp_ports,
            remote_access_ports: config.remote_access_ports,
            health_gate_gap_threshold: config.health_gate_gap_threshold,
            stream_gap_count: 0,
            total_events: 0,
            total_alerts_emitted: 0,
            total_conduit_violations: 0,
        }
    }

    pub fn sensor_name(&self) -> &str {
        &self.sensor
    }

    pub fn zone_name(&self) -> &str {
        &self.zone
    }

    pub fn rtu_over_tcp_ports(&self) -> &[u16] {
        &self.rtu_over_tcp_ports
    }

    pub fn remote_access_ports(&self) -> &[u16] {
        &self.remote_access_ports
    }

    /// Record a valid response from a PLC/RTU to keep its passive liveness watchdog armed & healthy.
    pub fn observe_controller_response(&mut self, ip: IpAddr, port: u16, ts_secs: i64) {
        if let Some(ref mut wd) = self.watchdog {
            wd.observe_response(ip, port, ts_secs);
        }
    }

    /// Poll the passive PLC/RTU liveness watchdog as of `now_secs`, emitting `R-HLTH-001` on silence.
    pub fn poll_watchdog(&mut self, now_secs: i64) -> Vec<OcsfAlert> {
        if self.shadow_mode {
            return Vec::new();
        }
        let raw = match self.watchdog {
            Some(ref mut wd) => wd.check_silence(now_secs, &self.sensor, &self.zone),
            None => Vec::new(),
        };
        let mut out = Vec::new();
        for a in raw {
            self.push_alert(a, &mut out);
        }
        out
    }

    /// Record Ethernet MAC observed on the wire for OUI vendor inference.
    pub fn observe_mac(&mut self, ip: IpAddr, mac: &str, ts: Timestamp) {
        self.inventory.observe_mac(ip, mac, &self.zone, ts);
    }

    /// Process a normalized `SecurityEvent` (Modbus/TCP or other OT protocol) through
    /// inventory, baseline learning, transaction correlation, ATT&CK rules, dedup, and IEC 62443 conduits.
    pub fn process_event(&mut self, mut ev: SecurityEvent) -> EngineOutput {
        self.total_events += 1;
        let mut out = EngineOutput::default();

        // 1. Passive inventory, baseline learning & passive controller liveness watchdog
        self.inventory.observe_event(&ev);
        if let Some(ref mut learner) = self.learner {
            learner.observe(&ev);
        }
        if ev.direction == Some(ot_proto_modbus::Direction::Response)
            && ev.malformed.is_none()
            && let Some(ref mut wd) = self.watchdog
        {
            wd.observe_response(ev.src.ip(), ev.src.port(), ev.ts.secs);
        }
        let is_stream_gap = ev.malformed.as_ref().is_some_and(|m| {
            m.reason == "tcp_stream_gap" || m.reason == "tcp_buffer_limit_exceeded"
        });
        if is_stream_gap {
            self.stream_gap_count = self.stream_gap_count.saturating_add(1);
        }

        // 2. Request <-> Response correlation (Modbus)
        if ev.proto == Protocol::ModbusTcp
            && let Some(corr) = self.correlator.observe(&ev)
        {
            if ev.address_range.is_none() && corr.original_address_range.is_some() {
                ev.address_range = corr.original_address_range;
            }
            if corr.fc_mismatch && !self.shadow_mode {
                let alert = OcsfAlert::from_event(
                    &ev,
                    "R-MOD-009",
                    "Modbus response function code mismatch (possible spoofing)",
                    format!(
                        "Response tx={} unit={} FC {:?} did not match in-flight request FC",
                        ev.transaction_id.unwrap_or(0),
                        ev.unit_id.unwrap_or(0),
                        ev.function_code
                    ),
                    Severity::High,
                    vec![ot_detect::AttackMapping {
                        technique_id: "T0856".to_owned(),
                        technique_name: "Spoof Reporting Message".to_owned(),
                        tactic: "Impair Process Control".to_owned(),
                    }],
                );
                self.push_alert(alert, &mut out.alerts);
            }
        }
        out.avg_modbus_latency_ms = self.correlator.avg_latency_ms();

        // 3. IEC 62443-3-2 conduit boundary check
        if let Some(ref eval) = self.conduit_eval {
            let proto_name = protocol_to_conduit_name(ev.proto);
            let violations = eval.evaluate(&FlowObservation {
                src_ip: ev.src.ip(),
                dst_ip: ev.dst.ip(),
                protocol: proto_name.to_owned(),
                encrypted: false,
                is_write: ev.op == Operation::Write,
                flow_id: ev.flow_id.clone(),
            });
            for v in violations {
                self.total_conduit_violations += 1;
                if !self.shadow_mode {
                    let alert = OcsfAlert::from_event(
                        &ev,
                        "R-IEC-001",
                        "IEC 62443-3-2 Conduit Policy Violation",
                        v.detail.clone(),
                        Severity::High,
                        vec![ot_detect::AttackMapping {
                            technique_id: "T0886".to_owned(),
                            technique_name: "Remote Services".to_owned(),
                            tactic: "Lateral Movement".to_owned(),
                        }],
                    );
                    self.push_alert(alert, &mut out.alerts);
                }
                out.conduit_violations.push(v);
            }
        }

        // 4. ATT&CK for ICS detection rules (suppressed from emitting in shadow mode)
        let decision = self.rule_engine.evaluate(&ev);
        out.suppressions = decision.suppressions;
        if !self.shadow_mode {
            for mut alert in decision.alerts {
                // Health-Gated Detection: under repeated SPAN/capture gaps, route gap anomalies
                // to OperationalHealth (`R-HLTH-003`) so sensor drops do not flood the SOC as cyber attacks.
                if is_stream_gap
                    && alert.rule_id == "R-MOD-008"
                    && self.stream_gap_count >= self.health_gate_gap_threshold
                {
                    alert.rule_id = "R-HLTH-003".to_owned();
                    alert.alert_plane = AlertPlane::OperationalHealth;
                    alert.title =
                        "Passive capture SPAN/stream gap threshold exceeded (sensor health)"
                            .to_owned();
                }
                self.push_alert(alert, &mut out.alerts);
            }
        }

        out
    }

    /// Process a decoded S7comm, EtherNet/IP, BACnet/IP, DNP3, PROFINET DCP, or RemoteAccess event
    /// through inventory, IEC 62443 conduit checks, and ATT&CK for ICS alerting.
    pub fn process_extra_protocol_event(
        &mut self,
        ev: SecurityEvent,
        rule_id: &str,
        title: &str,
        detail: &str,
        technique_id: Option<&str>,
        severity: Severity,
    ) -> EngineOutput {
        self.total_events += 1;
        let mut out = EngineOutput::default();
        self.inventory.observe_event(&ev);

        if let Some(ref eval) = self.conduit_eval {
            let proto_name = protocol_to_conduit_name(ev.proto);
            let violations = eval.evaluate(&FlowObservation {
                src_ip: ev.src.ip(),
                dst_ip: ev.dst.ip(),
                protocol: proto_name.to_owned(),
                encrypted: false,
                is_write: ev.op == Operation::Write,
                flow_id: ev.flow_id.clone(),
            });
            for v in violations {
                self.total_conduit_violations += 1;
                if !self.shadow_mode {
                    let alert = OcsfAlert::from_event(
                        &ev,
                        "R-IEC-001",
                        "IEC 62443-3-2 Conduit Policy Violation",
                        v.detail.clone(),
                        Severity::High,
                        vec![ot_detect::AttackMapping {
                            technique_id: "T0886".to_owned(),
                            technique_name: "Remote Services".to_owned(),
                            tactic: "Lateral Movement".to_owned(),
                        }],
                    );
                    self.push_alert(alert, &mut out.alerts);
                }
                out.conduit_violations.push(v);
            }
        }

        if let Some(tech) = technique_id
            && !self.shadow_mode
        {
            let is_eng = self
                .registry
                .by_ip(ev.src.ip())
                .is_some_and(|a| a.role == ot_detect::AssetRole::EngineeringStation);
            // Critical control actions (PLC Stop / Program Download / Reset / Reinitialize /
            // DNP3 DirectOperate / PROFINET Reset / BACnet BBMD & Life Safety / Remote VNC)
            // always alert; regular writes alert if from non-engineering hosts.
            let always_alert = matches!(
                tech,
                "T0816" | "T0843" | "T0858" | "T0813" | "T0830" | "T0886"
            ) || matches!(
                rule_id,
                "R-DNP3-001" | "R-PN-001" | "R-BAC-002" | "R-BAC-003" | "R-REM-001"
            );
            if always_alert || !is_eng {
                let alert = OcsfAlert::from_event(
                    &ev,
                    rule_id,
                    title,
                    detail,
                    severity,
                    vec![ot_detect::AttackMapping {
                        technique_id: tech.to_owned(),
                        technique_name: title.to_owned(),
                        tactic: "Impair Process Control".to_owned(),
                    }],
                );
                self.push_alert(alert, &mut out.alerts);
            }
        }

        out
    }

    /// Process a decoded OPC UA chunk through `OpcUaAnalyzer` and IEC 62443 conduit checks.
    pub fn process_opcua_chunk(
        &mut self,
        ts: Timestamp,
        src: SocketAddr,
        dst: SocketAddr,
        flow_id: &str,
        chunk: &OpcUaChunk<'_>,
        encrypted: bool,
    ) -> EngineOutput {
        self.total_events += 1;
        let mut out = EngineOutput::default();

        if let Some(ref eval) = self.conduit_eval {
            let is_write = matches!(
                chunk.payload,
                ot_proto_opcua::OpcUaPayload::Message {
                    service: Some(svc),
                    ..
                } if svc.is_write_or_call()
            );
            let violations = eval.evaluate(&FlowObservation {
                src_ip: src.ip(),
                dst_ip: dst.ip(),
                protocol: "opcua".to_owned(),
                encrypted,
                is_write,
                flow_id: flow_id.to_owned(),
            });
            self.total_conduit_violations += violations.len() as u64;
            out.conduit_violations = violations;
        }

        let alerts = self.opcua_analyzer.observe(ts, src, dst, flow_id, chunk);
        if !self.shadow_mode {
            for oa in alerts {
                let ocsf = OcsfAlert {
                    class_uid: 2004,
                    category_uid: 2,
                    class_name: "Detection Finding".to_owned(),
                    time: oa.ts.clone(),
                    time_epoch_secs: oa.ts_secs,
                    severity: oa.severity,
                    severity_id: oa.severity.ocsf_id(),
                    alert_plane: oa.alert_plane,
                    rule_id: oa.rule_id.clone(),
                    title: oa.title.clone(),
                    message: oa.detail.clone(),
                    attacks: oa.attacks.clone(),
                    sensor: self.sensor.clone(),
                    zone: self.zone.clone(),
                    flow_id: oa.flow_id.clone(),
                    src: oa.src,
                    dst: oa.dst,
                    proto: "opcua".to_owned(),
                    unit_id: None,
                    function_code: None,
                    address_range: None,
                    sub_function: None,
                };
                self.push_alert(ocsf, &mut out.alerts);
                out.opcua_alerts.push(oa);
            }
        }
        out
    }

    fn push_alert(&mut self, alert: OcsfAlert, dest: &mut Vec<OcsfAlert>) {
        let maybe = match self.dedup {
            Some(ref mut d) => d.filter(alert),
            None => Some(alert),
        };
        if let Some(a) = maybe {
            self.total_alerts_emitted += 1;
            dest.push(a);
        }
    }

    pub fn inventory(&self) -> &PassiveInventory {
        &self.inventory
    }

    pub fn reconcile_inventory(&self) -> InventoryDiff {
        self.inventory.reconcile(&self.registry)
    }

    pub fn finalize_learned_baseline(
        &mut self,
        version: impl Into<String>,
        headroom: u64,
    ) -> Option<ZoneBaseline> {
        self.learner.take().map(|l| l.finalize(version, headroom))
    }

    pub fn deduplicated_count(&self) -> u64 {
        self.dedup.as_ref().map_or(0, |d| d.total_suppressed)
    }

    pub fn correlator(&self) -> &TransactionCorrelator {
        &self.correlator
    }

    /// Build a live `SensorHeartbeat` combining flow stats, drops, and real `chronyc` time sync.
    pub fn build_heartbeat(
        &self,
        now_secs: i64,
        uptime_secs: u64,
        drops: ot_capture::CaptureDropStats,
        active_flows: usize,
        memory_bytes: usize,
    ) -> SensorHeartbeat {
        let time_sync = query_local_chrony();
        SensorHeartbeat {
            sensor_id: self.sensor.clone(),
            zone: self.zone.clone(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            timestamp_secs: now_secs,
            uptime_secs,
            kernel_drops: drops.kernel_dropped,
            interface_drops: drops.interface_dropped,
            app_drops: drops.app_dropped,
            active_flows,
            memory_bytes,
            ntp_offset_ms: time_sync.as_ref().map_or(0.0, |t| t.ntp_offset_ms),
            ntp_authenticated: time_sync.as_ref().is_some_and(|t| t.ntp_authenticated),
        }
    }
}

fn protocol_to_conduit_name(proto: Protocol) -> &'static str {
    match proto {
        Protocol::ModbusTcp => "modbus_tcp",
        Protocol::ModbusRtuTcp => "modbus_rtu_tcp",
        Protocol::OpcUa => "opcua",
        Protocol::S7Comm => "s7comm",
        Protocol::EtherNetIp => "ethernet_ip",
        Protocol::BacnetIp => "bacnet_ip",
        Protocol::Dnp3 => "dnp3",
        Protocol::ProfinetDcp => "profinet_dcp",
        Protocol::RemoteAccess => "remote_access",
    }
}
