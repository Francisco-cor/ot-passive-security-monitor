use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};

use ot_detect::{AttackMapping, Severity};
use ot_events::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::types::{OpcUaChunk, OpcUaPayload, SecurityPolicy};

/// Policy configuration for OPC UA passive security analysis (F4).
#[derive(Debug, Clone, Default)]
pub struct OpcUaPolicyConfig {
    pub approved_clients: BTreeSet<IpAddr>,
    pub engineering_clients: BTreeSet<IpAddr>,
    pub zone: String,
    pub sensor: String,
}

/// Tracked security state per observed OPC UA endpoint/peer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpcUaChannelState {
    pub policy: SecurityPolicy,
    pub encrypted: bool,
    pub cert_sha256: Option<String>,
    pub total_messages: u64,
    pub encrypted_messages: u64,
    pub cleartext_services_decoded: u64,
}

/// Structured OPC UA security alert (mapped to MITRE ATT&CK for ICS).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpcUaAlert {
    pub ts: String,
    pub ts_secs: i64,
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub detail: String,
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub flow_id: String,
    pub attacks: Vec<AttackMapping>,
}

/// Passive OPC UA secure-channel and service security analyzer.
pub struct OpcUaAnalyzer {
    config: OpcUaPolicyConfig,
    known_certs: BTreeMap<IpAddr, String>,
    channels: BTreeMap<(IpAddr, IpAddr, u32), OpcUaChannelState>,
}

impl OpcUaAnalyzer {
    pub fn new(config: OpcUaPolicyConfig) -> Self {
        Self {
            config,
            known_certs: BTreeMap::new(),
            channels: BTreeMap::new(),
        }
    }

    pub fn channels(&self) -> &BTreeMap<(IpAddr, IpAddr, u32), OpcUaChannelState> {
        &self.channels
    }

    /// Analyze a decoded OPC UA chunk and return any security alerts triggered.
    pub fn observe(
        &mut self,
        ts: Timestamp,
        src: SocketAddr,
        dst: SocketAddr,
        flow_id: &str,
        chunk: &OpcUaChunk<'_>,
    ) -> Vec<OpcUaAlert> {
        let mut alerts = Vec::new();
        let src_ip = src.ip();
        let dst_ip = dst.ip();

        match &chunk.payload {
            OpcUaPayload::Hello { .. } => {
                if !self.config.approved_clients.is_empty()
                    && !self.config.approved_clients.contains(&src_ip)
                {
                    alerts.push(OpcUaAlert {
                        ts: ts.to_rfc3339(),
                        ts_secs: ts.secs,
                        rule_id: "R-OPC-004".to_owned(),
                        title: "Unapproved OPC UA client initiated connection".to_owned(),
                        severity: Severity::High,
                        detail: format!("Client {src_ip} is not in approved OPC UA client list"),
                        src,
                        dst,
                        flow_id: flow_id.to_owned(),
                        attacks: vec![AttackMapping {
                            technique_id: "T0846".to_owned(),
                            technique_name: "Remote System Discovery".to_owned(),
                            tactic: "Discovery".to_owned(),
                        }],
                    });
                }
            }
            OpcUaPayload::OpenSecureChannel {
                secure_channel_id,
                security_policy_uri,
                security_policy,
                sender_certificate,
                ..
            } => {
                let cert_hash = sender_certificate.map(|cert| {
                    let digest = Sha256::digest(cert);
                    hex::encode(digest)
                });

                // R-OPC-001: SecurityMode None / SecurityPolicy#None
                if security_policy.is_unencrypted() {
                    alerts.push(OpcUaAlert {
                        ts: ts.to_rfc3339(),
                        ts_secs: ts.secs,
                        rule_id: "R-OPC-001".to_owned(),
                        title: "OPC UA SecureChannel opened with SecurityMode None".to_owned(),
                        severity: Severity::High,
                        detail: format!(
                            "Cleartext OPC UA channel (policy='{security_policy_uri}') between {src_ip} and {dst_ip}"
                        ),
                        src,
                        dst,
                        flow_id: flow_id.to_owned(),
                        attacks: vec![AttackMapping {
                            technique_id: "T0830".to_owned(),
                            technique_name: "Adversary-in-the-Middle".to_owned(),
                            tactic: "Collection".to_owned(),
                        }],
                    });
                }

                // R-OPC-002: Deprecated security policy (Basic128Rsa15 / Basic256)
                if security_policy.is_deprecated() {
                    alerts.push(OpcUaAlert {
                        ts: ts.to_rfc3339(),
                        ts_secs: ts.secs,
                        rule_id: "R-OPC-002".to_owned(),
                        title: "OPC UA channel uses deprecated cryptographic policy".to_owned(),
                        severity: Severity::Medium,
                        detail: format!(
                            "Deprecated policy '{security_policy_uri}' ({security_policy:?}) used by {src_ip}"
                        ),
                        src,
                        dst,
                        flow_id: flow_id.to_owned(),
                        attacks: vec![AttackMapping {
                            technique_id: "T0830".to_owned(),
                            technique_name: "Adversary-in-the-Middle".to_owned(),
                            tactic: "Collection".to_owned(),
                        }],
                    });
                }

                // R-OPC-003: Certificate thumbprint changed for an existing host
                if let Some(ref hash) = cert_hash {
                    if let Some(prev) = self.known_certs.get(&src_ip) {
                        if prev != hash {
                            alerts.push(OpcUaAlert {
                                ts: ts.to_rfc3339(),
                                ts_secs: ts.secs,
                                rule_id: "R-OPC-003".to_owned(),
                                title: "OPC UA peer certificate changed unexpectedly".to_owned(),
                                severity: Severity::High,
                                detail: format!(
                                    "Host {src_ip} certificate SHA-256 changed from {} to {}",
                                    &prev[..16],
                                    &hash[..16]
                                ),
                                src,
                                dst,
                                flow_id: flow_id.to_owned(),
                                attacks: vec![AttackMapping {
                                    technique_id: "T0830".to_owned(),
                                    technique_name: "Adversary-in-the-Middle".to_owned(),
                                    tactic: "Initial Access".to_owned(),
                                }],
                            });
                        }
                    } else {
                        self.known_certs.insert(src_ip, hash.clone());
                    }
                }

                self.channels.insert(
                    (src_ip, dst_ip, *secure_channel_id),
                    OpcUaChannelState {
                        policy: *security_policy,
                        encrypted: !security_policy.is_unencrypted(),
                        cert_sha256: cert_hash,
                        total_messages: 0,
                        encrypted_messages: 0,
                        cleartext_services_decoded: 0,
                    },
                );
            }
            OpcUaPayload::Message {
                secure_channel_id,
                service,
                encrypted,
                ..
            } => {
                if let Some(st) = self
                    .channels
                    .get_mut(&(src_ip, dst_ip, *secure_channel_id))
                {
                    st.total_messages += 1;
                    if *encrypted {
                        st.encrypted_messages += 1;
                    } else if service.is_some() {
                        st.cleartext_services_decoded += 1;
                    }
                }

                // R-OPC-005: Unencrypted Write or Call from non-engineering host
                if !encrypted
                    && let Some(svc) = service
                    && svc.is_write_or_call()
                    && !self.config.engineering_clients.contains(&src_ip)
                {
                    alerts.push(OpcUaAlert {
                        ts: ts.to_rfc3339(),
                        ts_secs: ts.secs,
                        rule_id: "R-OPC-005".to_owned(),
                        title: "Unauthorized cleartext OPC UA Write/Call service".to_owned(),
                        severity: Severity::Critical,
                        detail: format!(
                            "Non-engineering host {src_ip} invoked cleartext OPC UA {svc:?} against {dst_ip}"
                        ),
                        src,
                        dst,
                        flow_id: flow_id.to_owned(),
                        attacks: vec![
                            AttackMapping {
                                technique_id: "T0855".to_owned(),
                                technique_name: "Unauthorized Command Message".to_owned(),
                                tactic: "Impair Process Control".to_owned(),
                            },
                            AttackMapping {
                                technique_id: "T0836".to_owned(),
                                technique_name: "Modify Parameter".to_owned(),
                                tactic: "Impair Process Control".to_owned(),
                            },
                        ],
                    });
                }
            }
            _ => {}
        }

        alerts
    }
}
