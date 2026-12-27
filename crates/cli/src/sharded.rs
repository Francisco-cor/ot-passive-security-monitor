//! Parallel flow-sharded packet processing pipeline with bounded channels and backpressure (F2).
//!
//! Each parsed TCP segment is deterministically routed to `hash(FlowKey) % num_workers`
//! so that all packets belonging to the same 5-tuple TCP flow are processed sequentially
//! by the exact same worker — preserving strict per-flow ordering while parallelizing
//! across flows.

use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::thread::{self, JoinHandle};

use ot_capture::OwnedPacket;
use ot_events::{SecurityEvent, Timestamp};
use ot_flow::{FlowDirection, FlowKey, FlowStats, FlowTable, parse_tcp_packet};
use ot_proto_modbus::{FrameEvent, ModbusStreamDecoder};

use crate::{PipelineConfig, PipelineSummary, dispatch_flow_events};

/// Backpressure policy when a worker's bounded channel is full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackpressureMode {
    /// Block producer until worker frees space (ideal for lossless offline pcap replay).
    Block,
    /// Non-blocking `try_send`: increment always-visible `app_dropped` counter instead of stalling live capture.
    DropWithCounter,
}

/// Flow-sharded parallel pipeline with bounded worker channels.
pub struct ShardedPipeline {
    senders: Vec<SyncSender<OwnedPacket>>,
    workers: Vec<JoinHandle<WorkerResult>>,
    event_rx: mpsc::Receiver<SecurityEvent>,
    app_dropped: Arc<AtomicU64>,
    backpressure: BackpressureMode,
    packets_dispatched: u64,
    packet_parse_errors: u64,
}

struct WorkerResult {
    tcp_segments_matched: u64,
    events_emitted: u64,
    malformed_events: u64,
    flow_stats: FlowStats,
}

impl ShardedPipeline {
    pub fn spawn(
        config: PipelineConfig,
        num_workers: usize,
        channel_capacity: usize,
        backpressure: BackpressureMode,
    ) -> Self {
        let num_workers = num_workers.max(1);
        let channel_capacity = channel_capacity.max(16);
        let (event_tx, event_rx) = mpsc::sync_channel::<SecurityEvent>(channel_capacity * num_workers);
        let app_dropped = Arc::new(AtomicU64::new(0));

        let mut senders = Vec::with_capacity(num_workers);
        let mut workers = Vec::with_capacity(num_workers);

        for _ in 0..num_workers {
            let (tx, rx) = mpsc::sync_channel::<OwnedPacket>(channel_capacity);
            let ev_tx = event_tx.clone();
            let worker_cfg = config.clone();

            let handle = thread::spawn(move || run_worker(worker_cfg, rx, ev_tx));
            senders.push(tx);
            workers.push(handle);
        }
        drop(event_tx);

        Self {
            senders,
            workers,
            event_rx,
            app_dropped,
            backpressure,
            packets_dispatched: 0,
            packet_parse_errors: 0,
        }
    }

    /// Deterministically compute the worker shard index for a canonical 5-tuple `FlowKey`.
    pub fn shard_for_key(key: &FlowKey, num_workers: usize) -> usize {
        let mut hasher = DefaultHasher::new();
        key.hash(&mut hasher);
        (hasher.finish() as usize) % num_workers.max(1)
    }

    /// Route an owned packet to its flow-consistent worker shard.
    pub fn submit(&mut self, pkt: OwnedPacket) {
        let seg = match parse_tcp_packet(pkt.linktype, &pkt.data) {
            Ok(Some(s)) => s,
            Ok(None) => return,
            Err(_) => {
                self.packet_parse_errors += 1;
                return;
            }
        };

        let key = FlowKey::from_endpoints(
            SocketAddr::new(seg.src_ip, seg.src_port),
            SocketAddr::new(seg.dst_ip, seg.dst_port),
        );
        let shard = Self::shard_for_key(&key, self.senders.len());
        self.packets_dispatched += 1;

        match self.backpressure {
            BackpressureMode::Block => {
                if self.senders[shard].send(pkt).is_err() {
                    self.app_dropped.fetch_add(1, Ordering::Relaxed);
                }
            }
            BackpressureMode::DropWithCounter => {
                if let Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) =
                    self.senders[shard].try_send(pkt)
                {
                    self.app_dropped.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    /// Drain any events already produced without blocking.
    pub fn drain_ready_events<F: FnMut(SecurityEvent)>(&self, mut on_event: F) {
        while let Ok(ev) = self.event_rx.try_recv() {
            on_event(ev);
        }
    }

    /// Always-visible application-level dropped packet count.
    pub fn app_dropped(&self) -> u64 {
        self.app_dropped.load(Ordering::Relaxed)
    }

    /// Close all worker input channels, drain all remaining events, join workers,
    /// and return the aggregated `PipelineSummary`.
    pub fn finish<F: FnMut(SecurityEvent)>(
        mut self,
        mut on_event: F,
    ) -> PipelineSummary {
        // Close worker input channels so each worker flushes its FlowTable and exits.
        self.senders.clear();

        while let Ok(ev) = self.event_rx.recv() {
            on_event(ev);
        }

        let mut summary = PipelineSummary {
            packets_read: self.packets_dispatched,
            packet_parse_errors: self.packet_parse_errors,
            app_dropped_packets: self.app_dropped.load(Ordering::Relaxed),
            ..Default::default()
        };

        for handle in self.workers {
            if let Ok(res) = handle.join() {
                summary.tcp_segments_matched += res.tcp_segments_matched;
                summary.events_emitted += res.events_emitted;
                summary.malformed_events += res.malformed_events;
                summary.flow_stats.segments_ingested += res.flow_stats.segments_ingested;
                summary.flow_stats.flows_created += res.flow_stats.flows_created;
                summary.flow_stats.flows_expired += res.flow_stats.flows_expired;
                summary.flow_stats.flows_evicted += res.flow_stats.flows_evicted;
                summary.flow_stats.peak_buffered_bytes += res.flow_stats.peak_buffered_bytes;
                summary.flow_stats.total_gaps += res.flow_stats.total_gaps;
                summary.flow_stats.total_retransmitted_bytes +=
                    res.flow_stats.total_retransmitted_bytes;
            }
        }

        summary
    }
}

fn run_worker(
    config: PipelineConfig,
    rx: mpsc::Receiver<OwnedPacket>,
    ev_tx: SyncSender<SecurityEvent>,
) -> WorkerResult {
    let mut flow_cfg = config.flow_config;
    flow_cfg.server_port_hint = config.modbus_port;
    let mut table = FlowTable::new(flow_cfg);
    let mut decoders: HashMap<(String, FlowDirection), ModbusStreamDecoder> = HashMap::new();
    let mut summary = PipelineSummary::default();
    let mut flow_events = Vec::new();
    let mut frame_events: Vec<FrameEvent> = Vec::new();
    let mut last_ts = Timestamp::new(0, 0);

    let mut emit = |ev: SecurityEvent| {
        let _ = ev_tx.send(ev);
    };

    while let Ok(pkt) = rx.recv() {
        let ts = Timestamp::from_secs_micros(pkt.ts_secs, pkt.ts_micros);
        last_ts = ts;

        let Ok(Some(seg)) = parse_tcp_packet(pkt.linktype, &pkt.data) else {
            continue;
        };
        if seg.src_port != config.modbus_port && seg.dst_port != config.modbus_port {
            continue;
        }
        summary.tcp_segments_matched += 1;

        flow_events.clear();
        table.ingest_segment(pkt.ts_secs, &seg, &mut flow_events);
        dispatch_flow_events(
            ts,
            &config,
            &flow_events,
            &mut decoders,
            &mut frame_events,
            &mut summary,
            &mut emit,
        );
    }

    flow_events.clear();
    table.flush_all(&mut flow_events);
    dispatch_flow_events(
        last_ts,
        &config,
        &flow_events,
        &mut decoders,
        &mut frame_events,
        &mut summary,
        &mut emit,
    );

    WorkerResult {
        tcp_segments_matched: summary.tcp_segments_matched,
        events_emitted: summary.events_emitted,
        malformed_events: summary.malformed_events,
        flow_stats: table.stats(),
    }
}
