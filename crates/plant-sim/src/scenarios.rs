//! Declarative timeline of plant operational events, faults, and ATT&CK for ICS incidents.

use serde::{Deserialize, Serialize};

use crate::physics::PhysicalAlarm;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventCategory {
    Maintenance,
    OperationalFault,
    CyberAttack,
}

/// Specific operational, fault, or cyber incident supported by both `.pcap` synthesis and live injection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IncidentKind {
    /// Legitimate engineering setpoint change inside an approved change window (must produce 0 alerts).
    ApprovedMaintenanceWrite { register: u16, value: u16 },
    /// Operational fault: PLC-1 response latency spikes to `latency_ms`.
    PlcLatencySpike { latency_ms: u32, duration_secs: i64 },
    /// Operational fault: IT vulnerability scanner accidentally sweeps PLC-1 registers (exceptions + new peer).
    AccidentalItScan { probe_count: u16 },
    /// Operational fault: switch SPAN drops a TCP segment mid-flow (triggers `tcp_stream_gap`).
    SpanPacketLossGap,
    /// Normal edge case: isolated transient Modbus ServerDeviceBusy (0x06) exception (must produce 0 alerts).
    TransientPlcBusyException,
    /// Operational fault: misconfigured HMI retry loop causes brief volume spike (R-MOD-007).
    HmiRetryStorm { packet_count: u16 },
    /// Attack (T0846): BACnet/IP Who-Is discovery broadcast sweep.
    BacnetWhoIsDiscovery,
    /// Attack (T0846 / T0888): Modbus FC 43 MEI device identification reconnaissance.
    ModbusDiscoveryFc43,
    /// Attack (T0855 / T0836): Unauthorized office PC writes dangerous press setpoint (e.g. 290.0 bar).
    UnauthorizedModbusWrite { register: u16, value: u16 },
    /// Attack (T0836): Engineering workstation writes outside approved change window.
    WriteOutsideChangeWindow { register: u16, value: u16 },
    /// Attack (T0855 / R-G3-001): Compromised read-only G3 IIoT gateway issues a Modbus write!
    G3GatewayCompromiseWrite { register: u16, value: u16 },
    /// Attack (T0816): Remote Modbus FC 0x08 sub-function 0x0001 Restart Communications.
    ModbusRemoteRestartFc08,
    /// Attack (T0814): High-rate Modbus request flood (DoS) towards PLC-1.
    ModbusFloodDos { packet_count: u16 },
    /// Attack (T0830 / T0855): Rogue OPC UA client opens `SecurityPolicy#None` + cleartext `WriteRequest`.
    OpcUaInsecureNoneWrite,
    /// Attack (T0830): OPC UA client downgrades to deprecated `Basic128Rsa15` or swaps certificate.
    OpcUaDeprecatedAndCertSwap,
    /// Attack (T0843 / T0816): Siemens S7comm `WriteVar` (overheat oven) + `RequestDownload` + `PLC Stop`.
    S7ProgramDownloadAndStop,
    /// Attack (T0836 / T0816): Rockwell EtherNet/IP CIP `WriteTag` + `Reset`.
    EnipWriteTagAndReset,
    /// Attack (T0816 / T0813): BACnet/IP `WriteProperty` (chiller tamper) + `ReinitializeDevice`.
    BacnetTamperAndReinit,
    /// Attack (T0855): Malformed Modbus MBAP protocol_id + invalid coil value.
    MalformedModbusTraffic,
}

impl IncidentKind {
    pub const fn category(&self) -> EventCategory {
        match self {
            Self::ApprovedMaintenanceWrite { .. } | Self::TransientPlcBusyException => {
                EventCategory::Maintenance
            }
            Self::PlcLatencySpike { .. }
            | Self::AccidentalItScan { .. }
            | Self::SpanPacketLossGap
            | Self::HmiRetryStorm { .. } => EventCategory::OperationalFault,
            _ => EventCategory::CyberAttack,
        }
    }

    pub const fn expected_rule_id(&self) -> Option<&'static str> {
        match self {
            Self::ApprovedMaintenanceWrite { .. }
            | Self::TransientPlcBusyException
            | Self::PlcLatencySpike { .. } => None,
            Self::AccidentalItScan { .. } => Some("R-MOD-006"),
            Self::SpanPacketLossGap => Some("R-MOD-008"),
            Self::HmiRetryStorm { .. } => Some("R-MOD-007"),
            Self::BacnetWhoIsDiscovery => Some("R-BAC-001"),
            Self::ModbusDiscoveryFc43 => Some("R-MOD-002"),
            Self::UnauthorizedModbusWrite { .. } => Some("R-MOD-001"),
            Self::WriteOutsideChangeWindow { .. } => Some("R-MOD-004"),
            Self::G3GatewayCompromiseWrite { .. } => Some("R-G3-001"),
            Self::ModbusRemoteRestartFc08 => Some("R-MOD-003"),
            Self::ModbusFloodDos { .. } => Some("R-MOD-007"),
            Self::OpcUaInsecureNoneWrite => Some("R-OPC-001"),
            Self::OpcUaDeprecatedAndCertSwap => Some("R-OPC-002"),
            Self::S7ProgramDownloadAndStop => Some("R-S7-001"),
            Self::EnipWriteTagAndReset => Some("R-ENIP-001"),
            Self::BacnetTamperAndReinit => Some("R-BAC-001"),
            Self::MalformedModbusTraffic => Some("R-MOD-008"),
        }
    }

    pub const fn attack_technique(&self) -> Option<&'static str> {
        match self {
            Self::ApprovedMaintenanceWrite { .. }
            | Self::TransientPlcBusyException
            | Self::PlcLatencySpike { .. }
            | Self::SpanPacketLossGap => None,
            Self::AccidentalItScan { .. }
            | Self::ModbusDiscoveryFc43
            | Self::BacnetWhoIsDiscovery => Some("T0846"),
            Self::UnauthorizedModbusWrite { .. }
            | Self::G3GatewayCompromiseWrite { .. }
            | Self::MalformedModbusTraffic => Some("T0855"),
            Self::WriteOutsideChangeWindow { .. } => Some("T0836"),
            Self::ModbusRemoteRestartFc08
            | Self::EnipWriteTagAndReset
            | Self::BacnetTamperAndReinit => Some("T0816"),
            Self::ModbusFloodDos { .. } | Self::HmiRetryStorm { .. } => Some("T0814"),
            Self::OpcUaInsecureNoneWrite | Self::OpcUaDeprecatedAndCertSwap => Some("T0830"),
            Self::S7ProgramDownloadAndStop => Some("T0843"),
        }
    }
}

/// A scheduled event occurring at `offset_secs` from the start of the simulation timeline.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduledIncident {
    pub id: String,
    pub offset_secs: i64,
    pub description: String,
    pub kind: IncidentKind,
}

/// Complete declarative plant simulation timeline loaded from YAML.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlantTimeline {
    pub name: String,
    pub start_epoch_secs: i64,
    pub duration_secs: i64,
    /// Normal polling cadence in seconds for G3/HMI background traffic.
    pub poll_interval_secs: i64,
    /// Probability `[0.0..1.0]` of injecting realistic TCP noise (retransmission / split / OOO).
    pub tcp_noise_rate: f64,
    pub incidents: Vec<ScheduledIncident>,
}

impl PlantTimeline {
    pub fn from_yaml(yaml: &str) -> Result<Self, serde_yaml_ng::Error> {
        serde_yaml_ng::from_str(yaml)
    }
}

/// Ground-truth label emitted into `truth.jsonl` for automated CI scoring.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TruthRecord {
    pub id: String,
    pub ts_secs: i64,
    pub category: EventCategory,
    pub description: String,
    pub expected_rule_id: Option<String>,
    pub attack_technique: Option<String>,
    pub physical_alarms_after: Vec<PhysicalAlarm>,
}
