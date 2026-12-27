#![forbid(unsafe_code)]

//! F5: Production sensor operations — Ed25519 signed updates with rollback,
//! fleet health telemetry, authenticated NTP drift monitoring, and data retention.

pub mod fleet;
pub mod retention;
pub mod signing;

pub use fleet::{FleetHealthSummary, FleetRegistry, SensorHealthStatus, SensorHeartbeat};
pub use retention::{PilotDestructionCertificate, RetentionError, RetentionPolicy};
pub use signing::{
    ArtifactKind, SignedBundle, SigningError, UpdateManager, sign_artifact, verify_bundle,
};
