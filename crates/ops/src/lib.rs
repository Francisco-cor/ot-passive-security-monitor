#![forbid(unsafe_code)]

//! F5: Production sensor operations — Ed25519 signed updates with rollback,
//! fleet health telemetry, authenticated NTP drift monitoring, and data retention.

pub mod fleet;
pub mod retention;
pub mod siem;
pub mod signing;
pub mod time_sync;

pub use fleet::{FleetHealthSummary, FleetRegistry, SensorHealthStatus, SensorHeartbeat};
pub use retention::{PilotDestructionCertificate, RetentionError, RetentionPolicy};
pub use siem::{DiskSpool, RotatedJsonlSink, SyslogSiemClient, SyslogTransport};
pub use signing::{
    ArtifactKind, SignedBundle, SigningError, UpdateManager, sign_artifact, verify_bundle,
};
pub use time_sync::{TimeSyncStatus, parse_chronyc_tracking, query_local_chrony};
