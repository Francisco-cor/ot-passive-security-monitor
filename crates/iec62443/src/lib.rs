#![forbid(unsafe_code)]

//! F6: IEC 62443-3-2 declarative zones & conduits, IEC 62443-3-3 requirement mapping,
//! asset risk scoring, and G1/G2/G3 portfolio integration contracts.

pub mod compliance;
pub mod integrations;
pub mod model;
pub mod risk;

pub use compliance::{RequirementMapping, iec62443_3_3_mappings};
pub use integrations::{
    G1AssetDto, G1SecurityFinding, G2AlertExplanationContext, import_g1_registry,
};
pub use model::{
    ConduitDef, ConduitEvaluator, ConduitViolation, ConduitViolationKind, FlowObservation,
    NetworkModel, SecurityLevel, ZoneDef,
};
pub use risk::{AssetExposure, AssetRiskInput, AssetRiskScore, RiskTier, score_asset_risk};
