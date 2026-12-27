#![forbid(unsafe_code)]

//! F3: Passive OT asset inventory, per-zone behavioral baselines,
//! declarative MITRE ATT&CK for ICS rule engine, and OCSF SIEM alerts.

pub mod baseline;
pub mod inventory;
pub mod ocsf;
pub mod rules;

pub use baseline::{
    BaselineLearner, ChangeWindow, ChangeWindowCalendar, PairBaseline, SuppressionRecord,
    ZoneBaseline,
};
pub use inventory::{
    ApprovedAsset, AssetRegistry, AssetRole, InventoryDiff, ObservedAsset, PassiveInventory,
    lookup_oui_vendor,
};
pub use ocsf::{AttackMapping, OcsfAlert, Severity, SiemSink};
pub use rules::{AlertDecision, DetectionRule, RuleCondition, RuleEngine, RuleSet};
