use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};

use ot_detect::{AlertPlane, AttackMapping, Severity};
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
    #[serde(default)]
    pub alert_plane: AlertPlane,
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
                        alert_plane: AlertPlane::SecurityThreat,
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
                        alert_plane: AlertPlane::SecurityThreat,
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
                        alert_plane: AlertPlane::SecurityThreat,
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
                                alert_plane: AlertPlane::SecurityThreat,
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

                // R-HLTH-002: X.509 certificate expiration / imminent expiry check (<= 30 days)
                if let Some(cert_bytes) = sender_certificate
                    && let Some((_not_before, not_after)) =
                        extract_x509_validity_epoch_secs(cert_bytes)
                {
                    let secs_left = not_after - ts.secs;
                    if secs_left <= 0 {
                        alerts.push(OpcUaAlert {
                            ts: ts.to_rfc3339(),
                            ts_secs: ts.secs,
                            rule_id: "R-HLTH-002".to_owned(),
                            title: "OPC UA peer X.509 certificate expired".to_owned(),
                            severity: Severity::High,
                            alert_plane: AlertPlane::OperationalHealth,
                            detail: format!(
                                "Host {src_ip} presented an expired X.509 certificate (not_after={not_after}, now={})",
                                ts.secs
                            ),
                            src,
                            dst,
                            flow_id: flow_id.to_owned(),
                            attacks: Vec::new(),
                        });
                    } else if secs_left <= 30 * 86_400 {
                        let days_left = secs_left / 86_400;
                        alerts.push(OpcUaAlert {
                            ts: ts.to_rfc3339(),
                            ts_secs: ts.secs,
                            rule_id: "R-HLTH-002".to_owned(),
                            title: "OPC UA peer X.509 certificate expiring within 30 days"
                                .to_owned(),
                            severity: Severity::Medium,
                            alert_plane: AlertPlane::OperationalHealth,
                            detail: format!(
                                "Host {src_ip} X.509 certificate expires in {days_left} days (proactive renewal recommended to prevent HMI outage)"
                            ),
                            src,
                            dst,
                            flow_id: flow_id.to_owned(),
                            attacks: Vec::new(),
                        });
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
                if let Some(st) = self.channels.get_mut(&(src_ip, dst_ip, *secure_channel_id)) {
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
                        alert_plane: AlertPlane::SecurityThreat,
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

/// Zero-copy ASN.1 DER extractor for X.509 `Validity { notBefore, notAfter }` Unix timestamps.
///
/// Navigates `Certificate SEQUENCE -> TBSCertificate SEQUENCE -> [optional [0] version] ->
/// serialNumber -> signature -> issuer -> Validity SEQUENCE { Time, Time }`.
/// Returns `None` cleanly for non-DER or opaque test certificates without ever panicking.
pub fn extract_x509_validity_epoch_secs(der: &[u8]) -> Option<(i64, i64)> {
    let (cert_tag, cert_val, _) = read_der_tlv(der)?;
    if cert_tag != 0x30 {
        return None;
    }
    let (tbs_tag, mut tbs, _) = read_der_tlv(cert_val)?;
    if tbs_tag != 0x30 {
        return None;
    }
    // Optional explicit [0] version
    if tbs.first() == Some(&0xA0) {
        let (_, _, rest) = read_der_tlv(tbs)?;
        tbs = rest;
    }
    // Skip serialNumber, signature AlgorithmIdentifier, issuer Name
    for _ in 0..3 {
        let (_, _, rest) = read_der_tlv(tbs)?;
        tbs = rest;
    }
    // Validity SEQUENCE
    let (val_tag, validity, _) = read_der_tlv(tbs)?;
    if val_tag != 0x30 {
        return None;
    }
    let (t1_tag, t1_bytes, rest) = read_der_tlv(validity)?;
    let (t2_tag, t2_bytes, _) = read_der_tlv(rest)?;
    let not_before = parse_asn1_time(t1_tag, t1_bytes)?;
    let not_after = parse_asn1_time(t2_tag, t2_bytes)?;
    Some((not_before, not_after))
}

fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = input.first()?;
    let &len_byte = input.get(1)?;
    let (len, hdr_len) = if len_byte & 0x80 == 0 {
        (usize::from(len_byte), 2usize)
    } else {
        let count = usize::from(len_byte & 0x7F);
        if count == 0 || count > 4 || input.len() < 2 + count {
            return None;
        }
        let mut l = 0usize;
        for &b in &input[2..2 + count] {
            l = (l << 8) | usize::from(b);
        }
        (l, 2 + count)
    };
    let end = hdr_len.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((tag, &input[hdr_len..end], &input[end..]))
}

fn parse_asn1_time(tag: u8, bytes: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(bytes).ok()?;
    if !s.ends_with('Z') {
        return None;
    }
    let (year, rest) = match tag {
        0x17 if s.len() == 13 => {
            // UTCTime: YYMMDDHHMMSSZ (RFC 5280: 00..49 -> 2000..2049, 50..99 -> 1950..1999)
            let yy: i64 = s[0..2].parse().ok()?;
            let y = if yy < 50 { 2000 + yy } else { 1900 + yy };
            (y, &s[2..12])
        }
        0x18 if s.len() == 15 => {
            // GeneralizedTime: YYYYMMDDHHMMSSZ
            let y: i64 = s[0..4].parse().ok()?;
            (y, &s[4..14])
        }
        _ => return None,
    };
    let month: u32 = rest[0..2].parse().ok()?;
    let day: u32 = rest[2..4].parse().ok()?;
    let hour: i64 = rest[4..6].parse().ok()?;
    let min: i64 = rest[6..8].parse().ok()?;
    let sec: i64 = rest[8..10].parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=59).contains(&sec)
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + hour * 3_600 + min * 60 + sec)
}

/// Howard Hinnant's inverse civil-from-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Build a minimal syntactically valid DER X.509 certificate carrying the given
/// `UTCTime` (`YYMMDDHHMMSSZ`) validity window and subject label (for tests & digital twin).
pub fn build_minimal_x509_der(not_before_utc: &str, not_after_utc: &str, cn: &str) -> Vec<u8> {
    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 128 {
            out.push(body.len() as u8);
        } else {
            out.push(0x82);
            out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(body);
        out
    }

    let serial = der_tlv(0x02, &[0x01]);
    let sig_alg = der_tlv(0x30, &[0x06, 0x03, 0x55, 0x04, 0x03]);
    let issuer = der_tlv(0x30, &der_tlv(0x0C, cn.as_bytes()));
    let mut val_body = der_tlv(0x17, not_before_utc.as_bytes());
    val_body.extend_from_slice(&der_tlv(0x17, not_after_utc.as_bytes()));
    let validity = der_tlv(0x30, &val_body);

    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&serial);
    tbs_body.extend_from_slice(&sig_alg);
    tbs_body.extend_from_slice(&issuer);
    tbs_body.extend_from_slice(&validity);
    let tbs = der_tlv(0x30, &tbs_body);
    der_tlv(0x30, &tbs)
}
