//! Dynamic Vertical Profile loader (`profiles/<id>/profile.yaml`).
//!
//! Enables a single agnostic G4 core engine to adapt cleanly to any industrial
//! vertical (e.g., `automotive-mx`, `water-us`, `datacenter-bms-us`) by loading
//! its declarative protocol list, asset registry, rules, baseline, change windows,
//! IEC 62443 topology, and operational-health parameters from one manifest.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

fn default_remote_access_ports() -> Vec<u16> {
    vec![3389, 5900, 5901, 5902, 5938]
}

fn default_health_gate_gap_threshold() -> usize {
    5
}

/// Declarative industry vertical pack loaded via `--profile <path|id>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerticalProfile {
    pub id: String,
    pub name: String,
    pub region: String,
    pub sector: String,
    pub description: String,
    /// Default logical zone name for this profile.
    pub zone: String,
    /// Protocols active in this vertical (`modbus_tcp`, `modbus_rtu_tcp`, `opcua`, `s7comm`,
    /// `ethernet_ip`, `bacnet_ip`, `dnp3`, `profinet_dcp`, `remote_access`).
    pub enabled_protocols: Vec<String>,
    pub registry_path: String,
    pub rules_path: String,
    #[serde(default)]
    pub baseline_path: Option<String>,
    #[serde(default)]
    pub change_windows_path: Option<String>,
    #[serde(default)]
    pub iec62443_path: Option<String>,
    /// Optional passive PLC/RTU silence timeout (`R-HLTH-001`) in seconds.
    #[serde(default)]
    pub watchdog_silence_secs: Option<i64>,
    /// TCP ports serving raw Modbus RTU-over-TCP serial tunneling (e.g., Moxa NPort 4001/5001).
    #[serde(default)]
    pub rtu_over_tcp_ports: Vec<u16>,
    /// Remote desktop / VNC / TeamViewer TCP ports monitored for unauthorized IT->OT access (`R-REM-001`).
    #[serde(default = "default_remote_access_ports")]
    pub remote_access_ports: Vec<u16>,
    /// TCP gap threshold above which stream gaps are routed to `OperationalHealth` (`R-HLTH-003`).
    #[serde(default = "default_health_gate_gap_threshold")]
    pub health_gate_gap_threshold: usize,
}

impl VerticalProfile {
    pub fn from_yaml(yaml: &str) -> Result<Self, serde_yaml_ng::Error> {
        serde_yaml_ng::from_str(yaml)
    }

    /// Load a profile either from a direct `profile.yaml` path, a profile directory,
    /// or a short profile id resolved under `profiles/<id>/profile.yaml`.
    pub fn load(spec: impl AsRef<Path>) -> Result<(Self, PathBuf), String> {
        let p = spec.as_ref();
        let manifest_path = if p.is_file() {
            p.to_path_buf()
        } else if p.is_dir() {
            p.join("profile.yaml")
        } else {
            PathBuf::from("profiles").join(p).join("profile.yaml")
        };

        let yaml = fs::read_to_string(&manifest_path)
            .map_err(|e| format!("failed to read profile '{}': {e}", manifest_path.display()))?;
        let profile = Self::from_yaml(&yaml)
            .map_err(|e| format!("invalid profile YAML '{}': {e}", manifest_path.display()))?;
        let base_dir = manifest_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        Ok((profile, base_dir))
    }

    /// Resolve a relative config file path stored in the manifest against `base_dir`.
    pub fn resolve_file(&self, base_dir: &Path, rel: &str) -> PathBuf {
        let candidate = Path::new(rel);
        if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            base_dir.join(candidate)
        }
    }

    pub fn protocol_enabled(&self, proto: &str) -> bool {
        self.enabled_protocols.is_empty() || self.enabled_protocols.iter().any(|p| p == proto)
    }
}
