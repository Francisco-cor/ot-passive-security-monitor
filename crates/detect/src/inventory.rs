use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use ot_events::{SecurityEvent, Timestamp};
use ot_proto_modbus::Direction;
use serde::{Deserialize, Serialize};

/// Inferred or approved role of an OT network asset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetRole {
    ModbusMaster,
    ModbusSlave,
    EngineeringStation,
    OpcUaClient,
    OpcUaServer,
    ReadOnlyGateway,
    Unknown,
}

/// Look up common industrial/ICS hardware vendor from a MAC OUI prefix (`XX:XX:XX`).
pub fn lookup_oui_vendor(mac: &str) -> Option<&'static str> {
    let prefix = mac.get(0..8)?.to_ascii_uppercase();
    match prefix.as_str() {
        "00:0E:8C" | "00:1B:1B" | "28:63:36" => Some("Siemens AG"),
        "00:00:BC" | "00:1D:9C" | "F4:54:33" => Some("Rockwell Automation / Allen-Bradley"),
        "00:00:54" | "00:80:F4" => Some("Schneider Electric / Telemecanique"),
        "00:24:59" | "00:17:E2" => Some("ABB"),
        "00:40:84" | "00:10:6F" => Some("Honeywell"),
        "00:11:1B" | "00:06:8E" => Some("Emerson Process Management"),
        "00:A0:45" => Some("Phoenix Contact"),
        "00:30:DE" => Some("WAGO Kontakttechnik"),
        "00:90:E8" => Some("Moxa Technologies"),
        "00:01:05" => Some("Beckhoff Automation"),
        "00:00:0A" => Some("Omron"),
        "00:26:92" => Some("Mitsubishi Electric"),
        "B8:27:EB" | "DC:A6:32" | "2C:CF:67" => Some("Raspberry Pi Trading"),
        "52:54:00" => Some("QEMU / Lab Virtual PLC"),
        _ => None,
    }
}

/// Passively observed asset profile (evidence, not the official CMDB).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedAsset {
    pub ip: IpAddr,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub zone: String,
    pub roles: BTreeSet<AssetRole>,
    pub unit_ids: BTreeSet<u8>,
    pub function_codes: BTreeSet<u8>,
    pub min_register: Option<u16>,
    pub max_register: Option<u16>,
    pub peers: BTreeSet<IpAddr>,
    pub first_seen_secs: i64,
    pub last_seen_secs: i64,
    pub event_count: u64,
}

/// Entry in the official approved asset registry (YAML or synced from G1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovedAsset {
    pub ip: IpAddr,
    pub name: String,
    pub zone: String,
    pub role: AssetRole,
    #[serde(default = "default_criticality")]
    pub criticality: u8,
    #[serde(default)]
    pub allowed_unit_ids: BTreeSet<u8>,
    #[serde(default)]
    pub allowed_function_codes: BTreeSet<u8>,
}

const fn default_criticality() -> u8 {
    3
}

/// Approved asset registry loaded from YAML (or synced read-only from G1).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AssetRegistry {
    pub version: String,
    pub assets: Vec<ApprovedAsset>,
}

impl AssetRegistry {
    pub fn from_yaml(yaml: &str) -> Result<Self, serde_yaml_ng::Error> {
        serde_yaml_ng::from_str(yaml)
    }

    pub fn to_yaml(&self) -> Result<String, serde_yaml_ng::Error> {
        serde_yaml_ng::to_string(self)
    }

    pub fn by_ip(&self, ip: IpAddr) -> Option<&ApprovedAsset> {
        self.assets.iter().find(|a| a.ip == ip)
    }
}

/// Discrepancies between passively observed traffic and the approved registry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryDiff {
    /// Assets observed on the wire that do not exist in the approved registry.
    pub unauthorized_assets: Vec<IpAddr>,
    /// Approved assets that were not observed in passive traffic.
    pub unobserved_approved_assets: Vec<IpAddr>,
    /// Approved assets seen using unexpected Modbus function codes.
    pub unexpected_function_codes: BTreeMap<IpAddr, Vec<u8>>,
    /// Approved assets whose observed role conflicts with the approved role.
    pub role_mismatches: BTreeMap<IpAddr, String>,
}

impl InventoryDiff {
    pub fn is_reconciled(&self) -> bool {
        self.unauthorized_assets.is_empty()
            && self.unobserved_approved_assets.is_empty()
            && self.unexpected_function_codes.is_empty()
            && self.role_mismatches.is_empty()
    }
}

/// Passive asset inventory built strictly from observed events.
#[derive(Debug, Clone, Default)]
pub struct PassiveInventory {
    assets: BTreeMap<IpAddr, ObservedAsset>,
}

impl PassiveInventory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record optional link-layer MAC observation for an IP (e.g. from Ethernet headers).
    pub fn observe_mac(&mut self, ip: IpAddr, mac: &str, zone: &str, ts: Timestamp) {
        let entry = self.assets.entry(ip).or_insert_with(|| ObservedAsset {
            ip,
            mac: None,
            vendor: None,
            zone: zone.to_owned(),
            roles: BTreeSet::new(),
            unit_ids: BTreeSet::new(),
            function_codes: BTreeSet::new(),
            min_register: None,
            max_register: None,
            peers: BTreeSet::new(),
            first_seen_secs: ts.secs,
            last_seen_secs: ts.secs,
            event_count: 0,
        });
        entry.mac = Some(mac.to_owned());
        entry.vendor = lookup_oui_vendor(mac).map(str::to_owned);
    }

    /// Update passive inventory from a normalized `SecurityEvent`.
    pub fn observe_event(&mut self, ev: &SecurityEvent) {
        let src_ip = ev.src.ip();
        let dst_ip = ev.dst.ip();

        let (src_role, dst_role) = match ev.direction {
            Some(Direction::Request) => (AssetRole::ModbusMaster, AssetRole::ModbusSlave),
            Some(Direction::Response) => (AssetRole::ModbusSlave, AssetRole::ModbusMaster),
            None => (AssetRole::Unknown, AssetRole::Unknown),
        };

        self.update_host(src_ip, dst_ip, &ev.zone, ev.ts, src_role, ev);
        self.update_host(dst_ip, src_ip, &ev.zone, ev.ts, dst_role, ev);
    }

    fn update_host(
        &mut self,
        ip: IpAddr,
        peer: IpAddr,
        zone: &str,
        ts: Timestamp,
        role: AssetRole,
        ev: &SecurityEvent,
    ) {
        let asset = self.assets.entry(ip).or_insert_with(|| ObservedAsset {
            ip,
            mac: None,
            vendor: None,
            zone: zone.to_owned(),
            roles: BTreeSet::new(),
            unit_ids: BTreeSet::new(),
            function_codes: BTreeSet::new(),
            min_register: None,
            max_register: None,
            peers: BTreeSet::new(),
            first_seen_secs: ts.secs,
            last_seen_secs: ts.secs,
            event_count: 0,
        });

        asset.roles.insert(role);
        asset.peers.insert(peer);
        asset.last_seen_secs = asset.last_seen_secs.max(ts.secs);
        asset.first_seen_secs = asset.first_seen_secs.min(ts.secs);
        asset.event_count += 1;

        if let Some(uid) = ev.unit_id {
            asset.unit_ids.insert(uid);
        }
        if let Some(fc) = ev.function_code
            && ev.exception.is_none()
        {
            asset.function_codes.insert(fc);
        }
        if let Some(range) = ev.address_range {
            let end = range
                .start
                .saturating_add(range.count)
                .saturating_sub(1);
            asset.min_register = Some(asset.min_register.map_or(range.start, |m| m.min(range.start)));
            asset.max_register = Some(asset.max_register.map_or(end, |m| m.max(end)));
        }
    }

    pub fn assets(&self) -> &BTreeMap<IpAddr, ObservedAsset> {
        &self.assets
    }

    /// Reconcile passive evidence against the official approved `AssetRegistry`.
    pub fn reconcile(&self, registry: &AssetRegistry) -> InventoryDiff {
        let mut diff = InventoryDiff::default();
        let approved_map: BTreeMap<IpAddr, &ApprovedAsset> =
            registry.assets.iter().map(|a| (a.ip, a)).collect();

        for (&ip, obs) in &self.assets {
            match approved_map.get(&ip) {
                None => diff.unauthorized_assets.push(ip),
                Some(approved) => {
                    if !approved.allowed_function_codes.is_empty() {
                        let extra: Vec<u8> = obs
                            .function_codes
                            .iter()
                            .copied()
                            .filter(|fc| !approved.allowed_function_codes.contains(fc))
                            .collect();
                        if !extra.is_empty() {
                            diff.unexpected_function_codes.insert(ip, extra);
                        }
                    }
                    // EngineeringStation and ReadOnlyGateway act as ModbusMaster on the wire.
                    let role_compatible = match approved.role {
                        AssetRole::EngineeringStation | AssetRole::ReadOnlyGateway => {
                            obs.roles.contains(&AssetRole::ModbusMaster)
                                || obs.roles.contains(&AssetRole::OpcUaClient)
                        }
                        expected => obs.roles.contains(&expected),
                    };
                    if !role_compatible && !obs.roles.is_empty() {
                        diff.role_mismatches.insert(
                            ip,
                            format!(
                                "approved={:?} observed={:?}",
                                approved.role, obs.roles
                            ),
                        );
                    }
                }
            }
        }

        for &approved_ip in approved_map.keys() {
            if !self.assets.contains_key(&approved_ip) {
                diff.unobserved_approved_assets.push(approved_ip);
            }
        }

        diff
    }
}
