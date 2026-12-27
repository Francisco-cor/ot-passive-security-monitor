//! Sliding-window alert deduplicator to prevent SOC alert fatigue during scans or floods.

use std::collections::BTreeMap;
use std::net::IpAddr;

use crate::ocsf::OcsfAlert;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct DedupKey {
    rule_id: String,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    function_code: Option<u8>,
}

#[derive(Debug, Clone)]
struct DedupEntry {
    last_emitted_secs: i64,
    suppressed_since_last: u64,
}

/// Deduplicates repeated alerts sharing `(rule_id, src_ip, dst_ip, function_code)`
/// within `window_secs`, preserving an exact count of suppressed duplicates.
#[derive(Debug)]
pub struct AlertDeduplicator {
    window_secs: i64,
    max_entries: usize,
    seen: BTreeMap<DedupKey, DedupEntry>,
    pub total_suppressed: u64,
}

impl AlertDeduplicator {
    pub fn new(window_secs: i64, max_entries: usize) -> Self {
        Self {
            window_secs: window_secs.max(1),
            max_entries: max_entries.max(64),
            seen: BTreeMap::new(),
            total_suppressed: 0,
        }
    }

    /// Returns `Some(alert)` if the alert should be emitted (annotating message if prior duplicates
    /// were collapsed), or `None` if suppressed within the active deduplication window.
    pub fn filter(&mut self, mut alert: OcsfAlert) -> Option<OcsfAlert> {
        let key = DedupKey {
            rule_id: alert.rule_id.clone(),
            src_ip: alert.src.ip(),
            dst_ip: alert.dst.ip(),
            function_code: alert.function_code,
        };

        if let Some(entry) = self.seen.get_mut(&key) {
            if alert.time_epoch_secs - entry.last_emitted_secs < self.window_secs {
                entry.suppressed_since_last += 1;
                self.total_suppressed += 1;
                return None;
            }
            if entry.suppressed_since_last > 0 {
                alert.message = format!(
                    "{} [{} similar alerts deduplicated in last {}s]",
                    alert.message, entry.suppressed_since_last, self.window_secs
                );
            }
            entry.last_emitted_secs = alert.time_epoch_secs;
            entry.suppressed_since_last = 0;
            return Some(alert);
        }

        if self.seen.len() >= self.max_entries {
            let cutoff = alert.time_epoch_secs - self.window_secs;
            self.seen.retain(|_, v| v.last_emitted_secs >= cutoff);
        }

        self.seen.insert(
            key,
            DedupEntry {
                last_emitted_secs: alert.time_epoch_secs,
                suppressed_since_last: 0,
            },
        );
        Some(alert)
    }
}
