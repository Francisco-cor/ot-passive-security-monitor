#![forbid(unsafe_code)]

//! F3: Passive OT asset inventory, per-zone behavioral baselines,
//! declarative MITRE ATT&CK for ICS rule engine, and OCSF SIEM alerts.

pub mod baseline;
pub mod correlator;
pub mod dedup;
pub mod inventory;
pub mod ocsf;
pub mod profile;
pub mod rules;
pub mod watchdog;

pub use baseline::{
    BaselineLearner, ChangeWindow, ChangeWindowCalendar, PairBaseline, SuppressionRecord,
    ZoneBaseline,
};
pub use correlator::{CorrelationResult, TransactionCorrelator};
pub use dedup::AlertDeduplicator;
pub use inventory::{
    ApprovedAsset, AssetRegistry, AssetRole, InventoryDiff, ObservedAsset, PassiveInventory,
    lookup_oui_vendor,
};
pub use ocsf::{AlertPlane, AttackMapping, OcsfAlert, Severity, SiemSink};
pub use profile::VerticalProfile;
pub use rules::{AlertDecision, DetectionRule, RuleCondition, RuleEngine, RuleSet};
pub use watchdog::LivenessWatchdog;
