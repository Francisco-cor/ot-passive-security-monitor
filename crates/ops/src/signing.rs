use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Type of signed artifact managed by the sensor update system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    SensorBinary,
    RuleSet,
    ZoneBaseline,
    SensorConfig,
}

/// Cryptographically signed versioned artifact bundle (Ed25519 over canonical metadata + SHA-256).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedBundle {
    pub kind: ArtifactKind,
    pub version: String,
    pub issued_at_secs: i64,
    pub sha256_hex: String,
    pub signature_hex: String,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SigningError {
    #[error("payload SHA-256 digest mismatch (tampered artifact)")]
    DigestMismatch,
    #[error("invalid hex signature encoding")]
    InvalidSignatureEncoding,
    #[error("Ed25519 signature verification failed")]
    InvalidSignature,
    #[error("version rollback or downgrade rejected without explicit rollback")]
    NoPreviousVersion,
}

fn canonical_signing_message(
    kind: ArtifactKind,
    version: &str,
    issued_at_secs: i64,
    sha256_hex: &str,
) -> Vec<u8> {
    let kind_str = match kind {
        ArtifactKind::SensorBinary => "sensor_binary",
        ArtifactKind::RuleSet => "rule_set",
        ArtifactKind::ZoneBaseline => "zone_baseline",
        ArtifactKind::SensorConfig => "sensor_config",
    };
    format!("g4-ot-monitor:v1:{kind_str}:{version}:{issued_at_secs}:{sha256_hex}").into_bytes()
}

/// Sign an artifact payload with an offline release Ed25519 signing key.
pub fn sign_artifact(
    signing_key: &SigningKey,
    kind: ArtifactKind,
    version: impl Into<String>,
    issued_at_secs: i64,
    payload: Vec<u8>,
) -> SignedBundle {
    let version = version.into();
    let sha256_hex = hex::encode(Sha256::digest(&payload));
    let msg = canonical_signing_message(kind, &version, issued_at_secs, &sha256_hex);
    let sig: Signature = signing_key.sign(&msg);
    SignedBundle {
        kind,
        version,
        issued_at_secs,
        sha256_hex,
        signature_hex: hex::encode(sig.to_bytes()),
        payload,
    }
}

/// Verify both the SHA-256 digest and the Ed25519 signature against a pinned verifying key.
pub fn verify_bundle(
    verifying_key: &VerifyingKey,
    bundle: &SignedBundle,
) -> Result<(), SigningError> {
    let actual_digest = hex::encode(Sha256::digest(&bundle.payload));
    if actual_digest != bundle.sha256_hex {
        return Err(SigningError::DigestMismatch);
    }
    let sig_bytes =
        hex::decode(&bundle.signature_hex).map_err(|_| SigningError::InvalidSignatureEncoding)?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| SigningError::InvalidSignatureEncoding)?;
    let signature = Signature::from_bytes(&sig_arr);
    let msg = canonical_signing_message(
        bundle.kind,
        &bundle.version,
        bundle.issued_at_secs,
        &bundle.sha256_hex,
    );
    verifying_key
        .verify(&msg, &signature)
        .map_err(|_| SigningError::InvalidSignature)
}

/// Atomic staged update manager with health-check commit and automatic/manual rollback.
#[derive(Debug, Clone)]
pub struct UpdateManager {
    verifying_key: VerifyingKey,
    active: SignedBundle,
    previous: Option<SignedBundle>,
}

impl UpdateManager {
    pub fn new(verifying_key: VerifyingKey, initial: SignedBundle) -> Result<Self, SigningError> {
        verify_bundle(&verifying_key, &initial)?;
        Ok(Self {
            verifying_key,
            active: initial,
            previous: None,
        })
    }

    pub fn active(&self) -> &SignedBundle {
        &self.active
    }

    pub fn previous(&self) -> Option<&SignedBundle> {
        self.previous.as_ref()
    }

    /// Verify and stage a signed update; run `health_check` against the candidate payload.
    /// If `health_check` returns `false`, automatically roll back to the previous known-good bundle.
    pub fn apply_with_health_check<F>(
        &mut self,
        candidate: SignedBundle,
        health_check: F,
    ) -> Result<bool, SigningError>
    where
        F: FnOnce(&SignedBundle) -> bool,
    {
        verify_bundle(&self.verifying_key, &candidate)?;
        let prev = std::mem::replace(&mut self.active, candidate);
        self.previous = Some(prev);

        if health_check(&self.active) {
            Ok(true)
        } else {
            // Automatic rollback on failed post-update health check
            self.rollback()?;
            Ok(false)
        }
    }

    /// Explicitly roll back to the previous verified bundle.
    pub fn rollback(&mut self) -> Result<&SignedBundle, SigningError> {
        let prev = self
            .previous
            .take()
            .ok_or(SigningError::NoPreviousVersion)?;
        verify_bundle(&self.verifying_key, &prev)?;
        self.active = prev;
        Ok(&self.active)
    }
}
