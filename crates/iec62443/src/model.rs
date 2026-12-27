use std::net::{IpAddr, Ipv4Addr};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// IEC 62443 Target Security Level (`SL-T 1..=4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SecurityLevel {
    Sl1 = 1,
    Sl2 = 2,
    Sl3 = 3,
    Sl4 = 4,
}

/// Declarative IEC 62443-3-2 Zone definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneDef {
    pub id: String,
    pub name: String,
    pub purdue_level: u8,
    pub sl_target: SecurityLevel,
    pub subnets: Vec<String>,
}

/// Declarative IEC 62443-3-2 Conduit connecting two zones.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConduitDef {
    pub id: String,
    pub from_zone: String,
    pub to_zone: String,
    pub sl_target: SecurityLevel,
    pub allowed_protocols: Vec<String>,
    pub require_encryption: bool,
    pub allow_writes: bool,
}

/// Full declarative IEC 62443-3-2 plant network model (YAML).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkModel {
    pub version: String,
    pub site: String,
    pub zones: Vec<ZoneDef>,
    pub conduits: Vec<ConduitDef>,
}

#[derive(Debug, Error)]
pub enum ModelError {
    #[error("YAML parse error: {0}")]
    Yaml(#[from] serde_yaml_ng::Error),
    #[error("invalid IPv4 CIDR '{0}'")]
    InvalidCidr(String),
}

impl NetworkModel {
    pub fn from_yaml(yaml: &str) -> Result<Self, ModelError> {
        let model: Self = serde_yaml_ng::from_str(yaml)?;
        // Validate every CIDR up front
        for z in &model.zones {
            for cidr in &z.subnets {
                parse_ipv4_cidr(cidr)?;
            }
        }
        Ok(model)
    }

    pub fn zone_for_ip(&self, ip: IpAddr) -> Option<&ZoneDef> {
        let IpAddr::V4(v4) = ip else { return None };
        self.zones.iter().find(|z| {
            z.subnets.iter().any(|cidr| {
                parse_ipv4_cidr(cidr)
                    .map(|(net, mask)| (u32::from(v4) & mask) == (u32::from(net) & mask))
                    .unwrap_or(false)
            })
        })
    }

    pub fn find_conduit(&self, from_zone: &str, to_zone: &str) -> Option<&ConduitDef> {
        self.conduits
            .iter()
            .find(|c| c.from_zone == from_zone && c.to_zone == to_zone)
    }
}

fn parse_ipv4_cidr(cidr: &str) -> Result<(Ipv4Addr, u32), ModelError> {
    let (ip_str, prefix_str) = cidr
        .split_once('/')
        .ok_or_else(|| ModelError::InvalidCidr(cidr.to_owned()))?;
    let ip: Ipv4Addr = ip_str
        .parse()
        .map_err(|_| ModelError::InvalidCidr(cidr.to_owned()))?;
    let prefix: u32 = prefix_str
        .parse()
        .map_err(|_| ModelError::InvalidCidr(cidr.to_owned()))?;
    if prefix > 32 {
        return Err(ModelError::InvalidCidr(cidr.to_owned()));
    }
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    Ok((ip, mask))
}

/// Summary of a directional network flow checked against the IEC 62443-3-2 model.
#[derive(Debug, Clone)]
pub struct FlowObservation {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub protocol: String,
    pub encrypted: bool,
    pub is_write: bool,
    pub flow_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConduitViolationKind {
    UndefinedConduit,
    DisallowedProtocol,
    EncryptionRequired,
    WriteProhibitedOnConduit,
    UnknownZone,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConduitViolation {
    pub kind: ConduitViolationKind,
    pub src_zone: String,
    pub dst_zone: String,
    pub conduit_id: Option<String>,
    pub flow_id: String,
    pub detail: String,
}

/// Evaluates observed flows against declarative IEC 62443-3-2 zones and conduits.
pub struct ConduitEvaluator {
    model: NetworkModel,
}

impl ConduitEvaluator {
    pub fn new(model: NetworkModel) -> Self {
        Self { model }
    }

    pub fn model(&self) -> &NetworkModel {
        &self.model
    }

    /// Check an observed flow. Intra-zone flows are allowed by zone policy;
    /// inter-zone flows must traverse a defined conduit and satisfy all conduit rules.
    pub fn evaluate(&self, obs: &FlowObservation) -> Vec<ConduitViolation> {
        let Some(src_zone) = self.model.zone_for_ip(obs.src_ip) else {
            return vec![ConduitViolation {
                kind: ConduitViolationKind::UnknownZone,
                src_zone: "unknown".to_owned(),
                dst_zone: self
                    .model
                    .zone_for_ip(obs.dst_ip)
                    .map(|z| z.id.clone())
                    .unwrap_or_else(|| "unknown".to_owned()),
                conduit_id: None,
                flow_id: obs.flow_id.clone(),
                detail: format!(
                    "Source IP {} does not belong to any modeled IEC 62443 zone",
                    obs.src_ip
                ),
            }];
        };
        let Some(dst_zone) = self.model.zone_for_ip(obs.dst_ip) else {
            return vec![ConduitViolation {
                kind: ConduitViolationKind::UnknownZone,
                src_zone: src_zone.id.clone(),
                dst_zone: "unknown".to_owned(),
                conduit_id: None,
                flow_id: obs.flow_id.clone(),
                detail: format!(
                    "Destination IP {} does not belong to any modeled IEC 62443 zone",
                    obs.dst_ip
                ),
            }];
        };

        // Intra-zone traffic does not cross a conduit boundary.
        if src_zone.id == dst_zone.id {
            return Vec::new();
        }

        let Some(conduit) = self.model.find_conduit(&src_zone.id, &dst_zone.id) else {
            return vec![ConduitViolation {
                kind: ConduitViolationKind::UndefinedConduit,
                src_zone: src_zone.id.clone(),
                dst_zone: dst_zone.id.clone(),
                conduit_id: None,
                flow_id: obs.flow_id.clone(),
                detail: format!(
                    "Cross-zone flow {} ({}) -> {} ({}) violates IEC 62443-3-2: no conduit defined",
                    obs.src_ip, src_zone.id, obs.dst_ip, dst_zone.id
                ),
            }];
        };

        let mut violations = Vec::new();
        if !conduit
            .allowed_protocols
            .iter()
            .any(|p| p.eq_ignore_ascii_case(&obs.protocol))
        {
            violations.push(ConduitViolation {
                kind: ConduitViolationKind::DisallowedProtocol,
                src_zone: src_zone.id.clone(),
                dst_zone: dst_zone.id.clone(),
                conduit_id: Some(conduit.id.clone()),
                flow_id: obs.flow_id.clone(),
                detail: format!(
                    "Protocol '{}' is not allowed on conduit '{}' (allowed: {:?})",
                    obs.protocol, conduit.id, conduit.allowed_protocols
                ),
            });
        }
        if conduit.require_encryption && !obs.encrypted {
            violations.push(ConduitViolation {
                kind: ConduitViolationKind::EncryptionRequired,
                src_zone: src_zone.id.clone(),
                dst_zone: dst_zone.id.clone(),
                conduit_id: Some(conduit.id.clone()),
                flow_id: obs.flow_id.clone(),
                detail: format!(
                    "Unencrypted '{}' traffic on conduit '{}' where encryption is mandatory (SL-T {:?})",
                    obs.protocol, conduit.id, conduit.sl_target
                ),
            });
        }
        if obs.is_write && !conduit.allow_writes {
            violations.push(ConduitViolation {
                kind: ConduitViolationKind::WriteProhibitedOnConduit,
                src_zone: src_zone.id.clone(),
                dst_zone: dst_zone.id.clone(),
                conduit_id: Some(conduit.id.clone()),
                flow_id: obs.flow_id.clone(),
                detail: format!(
                    "Write command crossed read-only conduit '{}' ({} -> {})",
                    conduit.id, src_zone.id, dst_zone.id
                ),
            });
        }
        violations
    }
}
