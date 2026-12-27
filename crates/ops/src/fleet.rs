use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Periodic heartbeat reported by each deployed passive OT sensor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SensorHeartbeat {
    pub sensor_id: String,
    pub zone: String,
    pub version: String,
    pub timestamp_secs: i64,
    pub uptime_secs: u64,
    pub kernel_drops: u64,
    pub interface_drops: u64,
    pub app_drops: u64,
    pub active_flows: usize,
    pub memory_bytes: usize,
    /// Measured offset against authenticated NTP/NTS server in milliseconds.
    pub ntp_offset_ms: f64,
    pub ntp_authenticated: bool,
}

impl SensorHeartbeat {
    pub const fn total_drops(&self) -> u64 {
        self.kernel_drops
            .saturating_add(self.interface_drops)
            .saturating_add(self.app_drops)
    }

    /// Time evidence is trustworthy only when NTP is authenticated and offset is within tolerance.
    pub fn is_time_sync_healthy(&self, max_offset_ms: f64) -> bool {
        self.ntp_authenticated && self.ntp_offset_ms.abs() <= max_offset_ms
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SensorHealthStatus {
    Healthy,
    DegradedDrops,
    DegradedClockDrift,
    OfflineStale,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetHealthSummary {
    pub evaluated_at_secs: i64,
    pub total_sensors: usize,
    pub healthy: usize,
    pub degraded: usize,
    pub offline: usize,
    pub sensor_statuses: BTreeMap<String, SensorHealthStatus>,
}

/// Fleet health state store monitoring heartbeats, packet drops, and authenticated time sync.
#[derive(Debug, Clone)]
pub struct FleetRegistry {
    stale_after_secs: i64,
    max_ntp_offset_ms: f64,
    sensors: BTreeMap<String, SensorHeartbeat>,
}

impl FleetRegistry {
    pub fn new(stale_after_secs: i64, max_ntp_offset_ms: f64) -> Self {
        Self {
            stale_after_secs,
            max_ntp_offset_ms,
            sensors: BTreeMap::new(),
        }
    }

    pub fn ingest_heartbeat(&mut self, hb: SensorHeartbeat) {
        self.sensors.insert(hb.sensor_id.clone(), hb);
    }

    pub fn evaluate_health(&self, now_secs: i64) -> FleetHealthSummary {
        let mut statuses = BTreeMap::new();
        let mut healthy = 0usize;
        let mut degraded = 0usize;
        let mut offline = 0usize;

        for (id, hb) in &self.sensors {
            let status = if now_secs.saturating_sub(hb.timestamp_secs) > self.stale_after_secs {
                offline += 1;
                SensorHealthStatus::OfflineStale
            } else if !hb.is_time_sync_healthy(self.max_ntp_offset_ms) {
                degraded += 1;
                SensorHealthStatus::DegradedClockDrift
            } else if hb.total_drops() > 0 {
                degraded += 1;
                SensorHealthStatus::DegradedDrops
            } else {
                healthy += 1;
                SensorHealthStatus::Healthy
            };
            statuses.insert(id.clone(), status);
        }

        FleetHealthSummary {
            evaluated_at_secs: now_secs,
            total_sensors: self.sensors.len(),
            healthy,
            degraded,
            offline,
            sensor_statuses: statuses,
        }
    }
}
