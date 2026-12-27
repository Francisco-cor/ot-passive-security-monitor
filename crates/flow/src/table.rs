use std::collections::HashMap;
use std::net::SocketAddr;

use crate::packet::TcpSegment;
use crate::reassembly::{StreamEvent, TcpStreamReassembler};

/// Configuration limits for the bounded 5-tuple TCP flow table (ADR-403).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowConfig {
    /// Maximum out-of-order reassembly bytes retained per flow (sum of both directions).
    pub max_bytes_per_flow: usize,
    /// Maximum out-of-order reassembly bytes retained across ALL active flows.
    pub max_global_bytes: usize,
    /// Maximum number of concurrent flows tracked before evicting the oldest idle flow.
    pub max_flows: usize,
    /// Idle expiration timeout in seconds (based on packet timestamps).
    pub idle_timeout_secs: i64,
    /// Well-known server port used as a tie-breaker for client/server direction (default 502).
    pub server_port_hint: u16,
}

impl Default for FlowConfig {
    fn default() -> Self {
        Self {
            max_bytes_per_flow: 64 * 1024,
            max_global_bytes: 16 * 1024 * 1024,
            max_flows: 10_000,
            idle_timeout_secs: 300,
            server_port_hint: 502,
        }
    }
}

/// Canonical bidirectional TCP 5-tuple key (`proto` is always TCP).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub low: SocketAddr,
    pub high: SocketAddr,
}

impl FlowKey {
    pub fn from_endpoints(src: SocketAddr, dst: SocketAddr) -> Self {
        if src <= dst {
            Self {
                low: src,
                high: dst,
            }
        } else {
            Self {
                low: dst,
                high: src,
            }
        }
    }
}

/// Direction of a segment within a tracked TCP flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FlowDirection {
    ClientToServer,
    ServerToClient,
}

/// Source/destination endpoints for an emitted flow event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamEndpoints {
    pub src: SocketAddr,
    pub dst: SocketAddr,
}

/// Event produced by `FlowTable::ingest_segment`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowEvent {
    pub flow_id: String,
    pub direction: FlowDirection,
    pub endpoints: StreamEndpoints,
    pub event: StreamEvent,
}

/// Operational statistics of the flow table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FlowStats {
    pub segments_ingested: u64,
    pub flows_created: u64,
    pub flows_expired: u64,
    pub flows_evicted: u64,
    pub active_flows: usize,
    pub current_buffered_bytes: usize,
    pub peak_buffered_bytes: usize,
    pub total_gaps: u64,
    pub total_retransmitted_bytes: u64,
}

struct FlowEntry {
    flow_id: String,
    client: SocketAddr,
    server: SocketAddr,
    c2s: TcpStreamReassembler,
    s2c: TcpStreamReassembler,
    last_seen_secs: i64,
}

impl FlowEntry {
    fn buffered_bytes(&self) -> usize {
        self.c2s.buffered_bytes() + self.s2c.buffered_bytes()
    }
}

/// Bounded 5-tuple TCP flow table with per-flow and global memory limits.
pub struct FlowTable {
    config: FlowConfig,
    flows: HashMap<FlowKey, FlowEntry>,
    next_generation: u64,
    global_buffered_bytes: usize,
    stats: FlowStats,
}

impl FlowTable {
    pub fn new(config: FlowConfig) -> Self {
        Self {
            config,
            flows: HashMap::new(),
            next_generation: 1,
            global_buffered_bytes: 0,
            stats: FlowStats::default(),
        }
    }

    pub fn config(&self) -> FlowConfig {
        self.config
    }

    pub fn stats(&self) -> FlowStats {
        let mut s = self.stats;
        s.active_flows = self.flows.len();
        s.current_buffered_bytes = self.global_buffered_bytes;
        s
    }

    /// Ingest a parsed TCP segment at timestamp `ts_secs` and push resulting
    /// reassembled stream events into `out`.
    pub fn ingest_segment(&mut self, ts_secs: i64, seg: &TcpSegment<'_>, out: &mut Vec<FlowEvent>) {
        self.stats.segments_ingested += 1;

        let src = SocketAddr::new(seg.src_ip, seg.src_port);
        let dst = SocketAddr::new(seg.dst_ip, seg.dst_port);
        let key = FlowKey::from_endpoints(src, dst);

        // Expire idle flows occasionally or when capacity is approached.
        if self.flows.len() >= self.config.max_flows && !self.flows.contains_key(&key) {
            self.expire_idle(ts_secs, out);
            if self.flows.len() >= self.config.max_flows {
                self.evict_oldest(out);
            }
        }

        if !self.flows.contains_key(&key) {
            let (client, server) =
                determine_client_server(src, dst, seg, self.config.server_port_hint);
            let generation = self.next_generation;
            self.next_generation = self.next_generation.wrapping_add(1);
            let flow_id = compute_flow_id(&key, generation);
            let per_dir_cap = self.config.max_bytes_per_flow;
            let entry = FlowEntry {
                flow_id,
                client,
                server,
                c2s: TcpStreamReassembler::new(per_dir_cap),
                s2c: TcpStreamReassembler::new(per_dir_cap),
                last_seen_secs: ts_secs,
            };
            self.flows.insert(key, entry);
            self.stats.flows_created += 1;
        }

        let entry = self.flows.get_mut(&key).unwrap();
        entry.last_seen_secs = ts_secs;

        let (direction, endpoints) = if src == entry.client && dst == entry.server {
            (
                FlowDirection::ClientToServer,
                StreamEndpoints {
                    src: entry.client,
                    dst: entry.server,
                },
            )
        } else {
            (
                FlowDirection::ServerToClient,
                StreamEndpoints {
                    src: entry.server,
                    dst: entry.client,
                },
            )
        };

        let other_dir_bytes = match direction {
            FlowDirection::ClientToServer => entry.s2c.buffered_bytes(),
            FlowDirection::ServerToClient => entry.c2s.buffered_bytes(),
        };
        let flow_avail = self
            .config
            .max_bytes_per_flow
            .saturating_sub(entry.buffered_bytes());
        let global_avail = self
            .config
            .max_global_bytes
            .saturating_sub(self.global_buffered_bytes);
        // Combined remaining budget for this direction so neither per-flow nor global caps are exceeded.
        let effective_avail = flow_avail.min(global_avail);

        let reassembler = match direction {
            FlowDirection::ClientToServer => &mut entry.c2s,
            FlowDirection::ServerToClient => &mut entry.s2c,
        };
        let prev_gaps = reassembler.gaps_emitted;
        let prev_retrans = reassembler.retransmitted_bytes;

        let mut raw_events = Vec::new();
        let delta = reassembler.push(
            seg.seq,
            seg.flags,
            seg.payload,
            effective_avail,
            &mut raw_events,
        );
        let new_gaps = reassembler.gaps_emitted - prev_gaps;
        let new_retrans = reassembler.retransmitted_bytes - prev_retrans;

        // Enforce strict invariant: global_buffered_bytes tracks exact sum across all flows.
        if delta >= 0 {
            self.global_buffered_bytes = self.global_buffered_bytes.saturating_add(delta as usize);
        } else {
            self.global_buffered_bytes = self
                .global_buffered_bytes
                .saturating_sub(delta.unsigned_abs());
        }
        debug_assert!(
            entry.c2s.buffered_bytes() + entry.s2c.buffered_bytes()
                <= self.config.max_bytes_per_flow
                || other_dir_bytes > self.config.max_bytes_per_flow
        );
        if self.global_buffered_bytes > self.stats.peak_buffered_bytes {
            self.stats.peak_buffered_bytes = self.global_buffered_bytes;
        }

        self.stats.total_gaps += new_gaps;
        self.stats.total_retransmitted_bytes += new_retrans;

        let flow_id = entry.flow_id.clone();
        let both_closed = entry.c2s.is_closed() && entry.s2c.is_closed();
        let is_rst = seg.flags.rst;

        for ev in raw_events {
            out.push(FlowEvent {
                flow_id: flow_id.clone(),
                direction,
                endpoints,
                event: ev,
            });
        }

        // Remove flow if both sides closed cleanly or RST received.
        if (both_closed || is_rst)
            && let Some(mut removed) = self.flows.remove(&key)
        {
            if is_rst {
                // Flush opposite direction if RST aborted the connection.
                let (opp_dir, opp_ep, opp_reasm) = match direction {
                    FlowDirection::ClientToServer => (
                        FlowDirection::ServerToClient,
                        StreamEndpoints {
                            src: removed.server,
                            dst: removed.client,
                        },
                        &mut removed.s2c,
                    ),
                    FlowDirection::ServerToClient => (
                        FlowDirection::ClientToServer,
                        StreamEndpoints {
                            src: removed.client,
                            dst: removed.server,
                        },
                        &mut removed.c2s,
                    ),
                };
                let mut opp_events = Vec::new();
                let released = opp_reasm.flush_on_close(&mut opp_events);
                self.global_buffered_bytes = self.global_buffered_bytes.saturating_sub(released);
                for ev in opp_events {
                    out.push(FlowEvent {
                        flow_id: removed.flow_id.clone(),
                        direction: opp_dir,
                        endpoints: opp_ep,
                        event: ev,
                    });
                }
            } else {
                let leftover = removed.buffered_bytes();
                self.global_buffered_bytes = self.global_buffered_bytes.saturating_sub(leftover);
            }
        }
    }

    /// Expire all flows idle for longer than `idle_timeout_secs`.
    pub fn expire_idle(&mut self, now_secs: i64, out: &mut Vec<FlowEvent>) -> usize {
        let timeout = self.config.idle_timeout_secs;
        let expired_keys: Vec<FlowKey> = self
            .flows
            .iter()
            .filter(|(_, entry)| now_secs.saturating_sub(entry.last_seen_secs) > timeout)
            .map(|(&k, _)| k)
            .collect();

        let count = expired_keys.len();
        for key in expired_keys {
            if let Some(entry) = self.flows.remove(&key) {
                self.flush_removed_entry(entry, out);
                self.stats.flows_expired += 1;
            }
        }
        count
    }

    /// Flush all remaining active flows (e.g., at end of pcap file).
    pub fn flush_all(&mut self, out: &mut Vec<FlowEvent>) {
        let keys: Vec<FlowKey> = self.flows.keys().copied().collect();
        for key in keys {
            if let Some(entry) = self.flows.remove(&key) {
                self.flush_removed_entry(entry, out);
            }
        }
        self.global_buffered_bytes = 0;
    }

    fn evict_oldest(&mut self, out: &mut Vec<FlowEvent>) {
        let oldest_key = self
            .flows
            .iter()
            .min_by_key(|(_, entry)| entry.last_seen_secs)
            .map(|(&k, _)| k);
        if let Some(key) = oldest_key
            && let Some(entry) = self.flows.remove(&key)
        {
            self.flush_removed_entry(entry, out);
            self.stats.flows_evicted += 1;
        }
    }

    fn flush_removed_entry(&mut self, mut entry: FlowEntry, out: &mut Vec<FlowEvent>) {
        let mut c2s_events = Vec::new();
        let c2s_rel = entry.c2s.flush_on_close(&mut c2s_events);
        self.global_buffered_bytes = self.global_buffered_bytes.saturating_sub(c2s_rel);
        for ev in c2s_events {
            out.push(FlowEvent {
                flow_id: entry.flow_id.clone(),
                direction: FlowDirection::ClientToServer,
                endpoints: StreamEndpoints {
                    src: entry.client,
                    dst: entry.server,
                },
                event: ev,
            });
        }
        out.push(FlowEvent {
            flow_id: entry.flow_id.clone(),
            direction: FlowDirection::ClientToServer,
            endpoints: StreamEndpoints {
                src: entry.client,
                dst: entry.server,
            },
            event: StreamEvent::Closed,
        });

        let mut s2c_events = Vec::new();
        let s2c_rel = entry.s2c.flush_on_close(&mut s2c_events);
        self.global_buffered_bytes = self.global_buffered_bytes.saturating_sub(s2c_rel);
        for ev in s2c_events {
            out.push(FlowEvent {
                flow_id: entry.flow_id.clone(),
                direction: FlowDirection::ServerToClient,
                endpoints: StreamEndpoints {
                    src: entry.server,
                    dst: entry.client,
                },
                event: ev,
            });
        }
        out.push(FlowEvent {
            flow_id: entry.flow_id,
            direction: FlowDirection::ServerToClient,
            endpoints: StreamEndpoints {
                src: entry.server,
                dst: entry.client,
            },
            event: StreamEvent::Closed,
        });
    }
}

fn determine_client_server(
    src: SocketAddr,
    dst: SocketAddr,
    seg: &TcpSegment<'_>,
    server_port_hint: u16,
) -> (SocketAddr, SocketAddr) {
    // 1. Well-known OT server port hint (e.g., 502 for Modbus/TCP)
    if dst.port() == server_port_hint && src.port() != server_port_hint {
        return (src, dst);
    }
    if src.port() == server_port_hint && dst.port() != server_port_hint {
        return (dst, src);
    }
    // 2. TCP SYN / SYN-ACK handshake roles
    if seg.flags.syn && !seg.flags.ack {
        return (src, dst);
    }
    if seg.flags.syn && seg.flags.ack {
        return (dst, src);
    }
    // 3. Fallback: lower port is likely server
    if dst.port() <= src.port() {
        (src, dst)
    } else {
        (dst, src)
    }
}

/// Deterministic 64-bit FNV-1a flow identifier from canonical 5-tuple + generation.
fn compute_flow_id(key: &FlowKey, generation: u64) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let prime: u64 = 0x0000_0100_0000_01b3;

    let mut mix = |bytes: &[u8]| {
        for &b in bytes {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(prime);
        }
    };

    for addr in [key.low, key.high] {
        match addr.ip() {
            std::net::IpAddr::V4(v4) => mix(&v4.octets()),
            std::net::IpAddr::V6(v6) => mix(&v6.octets()),
        }
        mix(&addr.port().to_be_bytes());
    }
    mix(&generation.to_be_bytes());
    format!("flw_{hash:016x}")
}
