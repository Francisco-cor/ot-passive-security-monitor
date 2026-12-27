//! Stateful Modbus Request <-> Response transaction correlator.
//!
//! Tracks in-flight `(flow_id, unit_id, transaction_id)` requests with bounded memory
//! to measure PLC response latency, detect orphaned/spoofed responses, and enrich
//! exception responses with the original requested address range.

use std::collections::BTreeMap;

use ot_events::{SecurityEvent, Timestamp};
use ot_proto_modbus::{AddressRange, Direction};

#[derive(Debug, Clone)]
struct PendingRequest {
    ts: Timestamp,
    function_code: Option<u8>,
    address_range: Option<AddressRange>,
}

/// Outcome of correlating a Modbus response against pending requests.
#[derive(Debug, Clone, PartialEq)]
pub struct CorrelationResult {
    /// Round-trip latency in milliseconds if matched to a pending request.
    pub latency_ms: Option<f64>,
    /// Original requested address range (useful for enriching exception responses).
    pub original_address_range: Option<AddressRange>,
    /// `true` if a Response arrived with no matching in-flight Request (possible spoofing or mid-stream).
    pub orphaned_response: bool,
    /// `true` if the response's function code (unmasked) differs from the request's function code.
    pub fc_mismatch: bool,
}

/// Bounded Request <-> Response correlator per `(flow_id, unit_id, transaction_id)`.
#[derive(Debug)]
pub struct TransactionCorrelator {
    pending: BTreeMap<(String, u8, u16), PendingRequest>,
    max_pending: usize,
    ttl_secs: i64,
    pub matched_count: u64,
    pub orphaned_count: u64,
    pub latency_sum_ms: f64,
}

impl TransactionCorrelator {
    pub fn new(max_pending: usize, ttl_secs: i64) -> Self {
        Self {
            pending: BTreeMap::new(),
            max_pending: max_pending.max(64),
            ttl_secs: ttl_secs.max(1),
            matched_count: 0,
            orphaned_count: 0,
            latency_sum_ms: 0.0,
        }
    }

    pub fn avg_latency_ms(&self) -> f64 {
        if self.matched_count == 0 {
            0.0
        } else {
            self.latency_sum_ms / (self.matched_count as f64)
        }
    }

    pub fn observe(&mut self, ev: &SecurityEvent) -> Option<CorrelationResult> {
        let (Some(uid), Some(tx)) = (ev.unit_id, ev.transaction_id) else {
            return None;
        };
        let key = (ev.flow_id.clone(), uid, tx);

        match ev.direction {
            Some(Direction::Request) => {
                if self.pending.len() >= self.max_pending {
                    let cutoff = ev.ts.secs - self.ttl_secs;
                    self.pending.retain(|_, v| v.ts.secs >= cutoff);
                    if self.pending.len() >= self.max_pending
                        && let Some(oldest_key) = self.pending.keys().next().cloned()
                    {
                        self.pending.remove(&oldest_key);
                    }
                }
                self.pending.insert(
                    key,
                    PendingRequest {
                        ts: ev.ts,
                        function_code: ev.function_code,
                        address_range: ev.address_range,
                    },
                );
                None
            }
            Some(Direction::Response) => {
                if let Some(req) = self.pending.remove(&key) {
                    let delta_secs = (ev.ts.secs - req.ts.secs) as f64;
                    let delta_nanos = (i64::from(ev.ts.nanos) - i64::from(req.ts.nanos)) as f64;
                    let latency_ms = (delta_secs * 1_000.0 + delta_nanos / 1_000_000.0).max(0.0);
                    let resp_orig_fc = ev.function_code.map(|fc| fc & 0x7F);
                    let fc_mismatch = req.function_code.is_some()
                        && resp_orig_fc.is_some()
                        && req.function_code != resp_orig_fc;
                    self.matched_count += 1;
                    self.latency_sum_ms += latency_ms;
                    Some(CorrelationResult {
                        latency_ms: Some(latency_ms),
                        original_address_range: req.address_range,
                        orphaned_response: false,
                        fc_mismatch,
                    })
                } else {
                    self.orphaned_count += 1;
                    Some(CorrelationResult {
                        latency_ms: None,
                        original_address_range: None,
                        orphaned_response: true,
                        fc_mismatch: false,
                    })
                }
            }
            None => None,
        }
    }
}
