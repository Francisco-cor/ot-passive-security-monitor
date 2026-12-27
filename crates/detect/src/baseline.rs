use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use ot_events::SecurityEvent;
use ot_proto_modbus::AddressRange;
use serde::{Deserialize, Serialize};

/// Baseline profile for a single directional `(src_ip, dst_ip)` pair within a zone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairBaseline {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub allowed_function_codes: BTreeSet<u8>,
    pub min_address: Option<u16>,
    pub max_address: Option<u16>,
    /// Maximum expected requests per 60-second window (used for flood anomaly detection).
    pub max_events_per_minute: u64,
    /// Active hours in UTC (`0..=23`) observed during learning.
    #[serde(default)]
    pub active_hours_utc: BTreeSet<u8>,
}

/// Versioned per-zone behavioral baseline artifact (YAML-serializable).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneBaseline {
    pub version: String,
    pub zone: String,
    pub learning_closed_at_secs: i64,
    pub pairs: Vec<PairBaseline>,
}

impl ZoneBaseline {
    pub fn from_yaml(yaml: &str) -> Result<Self, serde_yaml_ng::Error> {
        serde_yaml_ng::from_str(yaml)
    }

    pub fn to_yaml(&self) -> Result<String, serde_yaml_ng::Error> {
        serde_yaml_ng::to_string(self)
    }

    pub fn find_pair(&self, src_ip: IpAddr, dst_ip: IpAddr) -> Option<&PairBaseline> {
        self.pairs
            .iter()
            .find(|p| p.src_ip == src_ip && p.dst_ip == dst_ip)
    }

    /// Check whether an address range falls inside the learned bounds for this pair.
    pub fn address_within_baseline(pair: &PairBaseline, range: AddressRange) -> bool {
        match (pair.min_address, pair.max_address) {
            (Some(lo), Some(hi)) => {
                let end = range.start.saturating_add(range.count).saturating_sub(1);
                range.start >= lo && end <= hi
            }
            _ => true,
        }
    }
}

/// Learns a per-zone baseline over a bounded learning period and freezes it into a `ZoneBaseline`.
#[derive(Debug)]
pub struct BaselineLearner {
    zone: String,
    learning_end_secs: i64,
    pairs: BTreeMap<(IpAddr, IpAddr), PairAccumulator>,
}

#[derive(Debug, Default)]
struct PairAccumulator {
    fcs: BTreeSet<u8>,
    min_addr: Option<u16>,
    max_addr: Option<u16>,
    minute_counts: BTreeMap<i64, u64>,
    hours: BTreeSet<u8>,
}

impl BaselineLearner {
    pub fn new(zone: impl Into<String>, learning_end_secs: i64) -> Self {
        Self {
            zone: zone.into(),
            learning_end_secs,
            pairs: BTreeMap::new(),
        }
    }

    /// Feed a normal-operations event during the learning period.
    /// Events after `learning_end_secs` or malformed events are ignored.
    pub fn observe(&mut self, ev: &SecurityEvent) -> bool {
        if ev.zone != self.zone || ev.ts.secs > self.learning_end_secs || ev.malformed.is_some() {
            return false;
        }
        let acc = self.pairs.entry((ev.src.ip(), ev.dst.ip())).or_default();
        if let Some(fc) = ev.function_code
            && ev.exception.is_none()
        {
            acc.fcs.insert(fc);
        }
        if let Some(range) = ev.address_range {
            let end = range.start.saturating_add(range.count).saturating_sub(1);
            acc.min_addr = Some(acc.min_addr.map_or(range.start, |m| m.min(range.start)));
            acc.max_addr = Some(acc.max_addr.map_or(end, |m| m.max(end)));
        }
        let minute_bucket = ev.ts.secs.div_euclid(60);
        *acc.minute_counts.entry(minute_bucket).or_insert(0) += 1;
        let hour = ((ev.ts.secs.rem_euclid(86_400)) / 3_600) as u8;
        acc.hours.insert(hour);
        true
    }

    /// Freeze learned behavior into a versioned `ZoneBaseline` with headroom multiplier (e.g. `2`).
    pub fn finalize(
        self,
        version: impl Into<String>,
        rate_headroom_multiplier: u64,
    ) -> ZoneBaseline {
        let mult = rate_headroom_multiplier.max(1);
        let pairs = self
            .pairs
            .into_iter()
            .map(|((src_ip, dst_ip), acc)| {
                let peak_per_min = acc.minute_counts.values().copied().max().unwrap_or(1);
                PairBaseline {
                    src_ip,
                    dst_ip,
                    allowed_function_codes: acc.fcs,
                    min_address: acc.min_addr,
                    max_address: acc.max_addr,
                    max_events_per_minute: peak_per_min.saturating_mul(mult).max(10),
                    active_hours_utc: acc.hours,
                }
            })
            .collect();

        ZoneBaseline {
            version: version.into(),
            zone: self.zone,
            learning_closed_at_secs: self.learning_end_secs,
            pairs,
        }
    }
}

/// Approved maintenance change window loaded from a calendar (YAML).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeWindow {
    pub ticket_id: String,
    pub zone: String,
    pub approved_by: String,
    pub start_secs: i64,
    pub end_secs: i64,
    #[serde(default)]
    pub authorized_ips: BTreeSet<IpAddr>,
}

/// Traceable audit record whenever a maintenance window suppresses an expected write alert.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuppressionRecord {
    pub ts_secs: i64,
    pub ticket_id: String,
    pub rule_id: String,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub flow_id: String,
}

/// Calendar of approved maintenance windows.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChangeWindowCalendar {
    pub windows: Vec<ChangeWindow>,
}

impl ChangeWindowCalendar {
    pub fn from_yaml(yaml: &str) -> Result<Self, serde_yaml_ng::Error> {
        serde_yaml_ng::from_str(yaml)
    }

    pub fn active_window_for(
        &self,
        zone: &str,
        src_ip: IpAddr,
        ts_secs: i64,
    ) -> Option<&ChangeWindow> {
        self.windows.iter().find(|w| {
            w.zone == zone
                && ts_secs >= w.start_secs
                && ts_secs <= w.end_secs
                && (w.authorized_ips.is_empty() || w.authorized_ips.contains(&src_ip))
        })
    }
}
