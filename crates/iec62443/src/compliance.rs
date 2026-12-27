use serde::Serialize;

/// Mapping between an IEC 62443-3-3 System Requirement (SR) and G4 sensor capabilities.
#[derive(Debug, Clone, Serialize)]
pub struct RequirementMapping {
    pub sr_id: &'static str,
    pub title: &'static str,
    pub g4_capability: &'static str,
    pub crate_reference: &'static str,
}

/// Static mapping of G4 passive sensor controls to IEC 62443-3-3 requirements.
pub fn iec62443_3_3_mappings() -> Vec<RequirementMapping> {
    vec![
        RequirementMapping {
            sr_id: "SR 2.8",
            title: "Auditable Events",
            g4_capability: "Normalized OT security events (valid + malformed) and OCSF Detection Findings exported to SIEM.",
            crate_reference: "crates/events, crates/detect",
        },
        RequirementMapping {
            sr_id: "SR 2.10",
            title: "Response to Audit Processing Failures",
            g4_capability: "Always-visible kernel, NIC, and application packet drop counters plus FleetRegistry degradation alerts.",
            crate_reference: "crates/capture, crates/ops",
        },
        RequirementMapping {
            sr_id: "SR 2.11",
            title: "Timestamps",
            g4_capability: "Authenticated NTP/NTS clock sync with monitored offset threshold and UTC RFC 3339 timestamps.",
            crate_reference: "crates/ops, deploy/chrony",
        },
        RequirementMapping {
            sr_id: "SR 5.1 / SR 5.2",
            title: "Network Segmentation & Zone Boundary Protection",
            g4_capability: "Declarative IEC 62443-3-2 zones/conduits model alerting on unauthorized cross-zone flows (passive).",
            crate_reference: "crates/iec62443",
        },
        RequirementMapping {
            sr_id: "SR 6.1",
            title: "Audit Log Accessibility",
            g4_capability: "Read-only security finding views surfaced per asset in G1 and searchable OCSF JSON in SIEM.",
            crate_reference: "crates/iec62443, crates/detect",
        },
        RequirementMapping {
            sr_id: "SR 6.2",
            title: "Continuous Monitoring",
            g4_capability: "Strictly passive 24/7 monitoring of Modbus/TCP and OPC UA with per-zone baselines and ATT&CK ICS rules.",
            crate_reference: "crates/proto-modbus, crates/proto-opcua, crates/detect",
        },
        RequirementMapping {
            sr_id: "SR 7.8",
            title: "Control System Component Inventory",
            g4_capability: "Passive asset inventory with OUI vendor inference reconciled continuously against the approved G1 registry.",
            crate_reference: "crates/detect",
        },
    ]
}
