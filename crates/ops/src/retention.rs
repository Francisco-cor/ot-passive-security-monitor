use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Data minimization & retention policy (LFPDPPP & industrial trade-secret protection).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionPolicy {
    /// Hot searchable alert/event retention in days (e.g., 30).
    pub hot_retention_days: u32,
    /// Encrypted cold archive retention in days (e.g., 90).
    pub archive_retention_days: u32,
    /// Must remain `false` for plant pilots (store protocol metadata only, not full process payloads).
    pub store_raw_payloads: bool,
    /// Encryption at rest must be enabled for both hot and archive stores.
    pub encrypt_at_rest: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RetentionError {
    #[error("encryption at rest is mandatory for OT telemetry")]
    EncryptionRequired,
    #[error("hot retention ({hot}d) cannot exceed total archive retention ({archive}d)")]
    InvalidRetentionWindow { hot: u32, archive: u32 },
    #[error("storing raw full packet payloads violates data minimization policy")]
    RawPayloadsProhibited,
}

impl RetentionPolicy {
    pub fn default_pilot() -> Self {
        Self {
            hot_retention_days: 14,
            archive_retention_days: 30,
            store_raw_payloads: false,
            encrypt_at_rest: true,
        }
    }

    pub fn validate(&self) -> Result<(), RetentionError> {
        if !self.encrypt_at_rest {
            return Err(RetentionError::EncryptionRequired);
        }
        if self.store_raw_payloads {
            return Err(RetentionError::RawPayloadsProhibited);
        }
        if self.hot_retention_days > self.archive_retention_days || self.hot_retention_days == 0 {
            return Err(RetentionError::InvalidRetentionWindow {
                hot: self.hot_retention_days,
                archive: self.archive_retention_days,
            });
        }
        Ok(())
    }
}

/// Auditable certificate emitted upon secure deletion of pilot data at engagement end.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PilotDestructionCertificate {
    pub pilot_id: String,
    pub site_name: String,
    pub deleted_at_secs: i64,
    pub datasets_wiped: Vec<String>,
    pub operator: String,
    pub certificate_sha256: String,
}

impl PilotDestructionCertificate {
    pub fn issue(
        pilot_id: impl Into<String>,
        site_name: impl Into<String>,
        deleted_at_secs: i64,
        datasets_wiped: Vec<String>,
        operator: impl Into<String>,
    ) -> Self {
        let pilot_id = pilot_id.into();
        let site_name = site_name.into();
        let operator = operator.into();
        let canonical = format!(
            "{pilot_id}|{site_name}|{deleted_at_secs}|{}|{operator}",
            datasets_wiped.join(",")
        );
        let certificate_sha256 = hex::encode(Sha256::digest(canonical.as_bytes()));
        Self {
            pilot_id,
            site_name,
            deleted_at_secs,
            datasets_wiped,
            operator,
            certificate_sha256,
        }
    }
}
