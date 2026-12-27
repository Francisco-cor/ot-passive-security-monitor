#![forbid(unsafe_code)]

//! End-to-end passive capture -> bounded TCP flow reassembly -> Modbus/TCP -> normalized JSON events pipeline.

pub mod engine;
pub mod pilot;
pub mod sharded;

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use ot_capture::{
    CaptureDropStats, CaptureError, LiveCaptureConfig, LivePcapReader, OfflinePcapReader,
    OwnedPacket,
};
use ot_events::{EventContext, SecurityEvent, Timestamp};
use ot_flow::{
    FlowConfig, FlowDirection, FlowEvent, FlowStats, FlowTable, GapReason, StreamEvent,
    parse_tcp_packet,
};
use ot_proto_modbus::{Direction, FrameEvent, ModbusStreamDecoder};
use thiserror::Error;

pub use engine::{EngineOutput, PilotEngine, PilotEngineConfig, load_signed_ruleset};
pub use pilot::{PilotRunStats, run_pilot_pcap};
pub use sharded::{BackpressureMode, ShardedPipeline};

#[derive(Debug, Error)]
pub enum PipelineError {
    #[error(transparent)]
    Capture(#[from] CaptureError),
}

/// Configuration for processing a passive capture file or live interface.
#[derive(Debug, Clone)]
pub struct PipelineConfig {
    pub sensor: String,
    pub zone: String,
    pub modbus_port: u16,
    pub bpf_filter: Option<String>,
    pub flow_config: FlowConfig,
    pub max_decoder_buffer_bytes: usize,
    pub workers: usize,
    pub channel_capacity: usize,
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            sensor: "sensor-lab-01".to_owned(),
            zone: "cell-a".to_owned(),
            modbus_port: 502,
            bpf_filter: Some("tcp port 502".to_owned()),
            flow_config: FlowConfig::default(),
            max_decoder_buffer_bytes: 64 * 1024,
            workers: 1,
            channel_capacity: 1024,
        }
    }
}

/// Summary statistics returned after processing a capture.
#[derive(Debug, Clone, Default)]
pub struct PipelineSummary {
    pub packets_read: u64,
    pub packet_parse_errors: u64,
    pub tcp_segments_matched: u64,
    pub events_emitted: u64,
    pub malformed_events: u64,
    pub app_dropped_packets: u64,
    pub drop_stats: CaptureDropStats,
    pub flow_stats: FlowStats,
}

/// Process an offline `.pcap` file and invoke `on_event` for each normalized `SecurityEvent`.
/// Uses parallel flow-sharded workers when `config.workers > 1`.
pub fn process_pcap<F>(
    path: impl AsRef<Path>,
    config: &PipelineConfig,
    mut on_event: F,
) -> Result<PipelineSummary, PipelineError>
where
    F: FnMut(SecurityEvent),
{
    if config.workers > 1 {
        let mut reader = OfflinePcapReader::open(path, config.bpf_filter.as_deref())?;
        let mut sharded = ShardedPipeline::spawn(
            config.clone(),
            config.workers,
            config.channel_capacity,
            BackpressureMode::Block,
        );
        while let Some(pkt) = reader.next_packet()? {
            sharded.submit(OwnedPacket::from(pkt));
            sharded.drain_ready_events(&mut on_event);
        }
        let mut summary = sharded.finish(on_event);
        summary.packets_read = reader.packets_read();
        summary.drop_stats = CaptureDropStats {
            received: reader.packets_read(),
            kernel_dropped: 0,
            interface_dropped: 0,
            app_dropped: summary.app_dropped_packets,
        };
        return Ok(summary);
    }

    let mut reader = OfflinePcapReader::open(path, config.bpf_filter.as_deref())?;
    let mut flow_cfg = config.flow_config;
    flow_cfg.server_port_hint = config.modbus_port;
    let mut table = FlowTable::new(flow_cfg);
    let mut decoders: HashMap<(String, FlowDirection), ModbusStreamDecoder> = HashMap::new();

    let mut summary = PipelineSummary::default();
    let mut flow_events = Vec::new();
    let mut frame_events = Vec::new();
    let mut last_ts = Timestamp::new(0, 0);

    while let Some(pkt) = reader.next_packet()? {
        let ts = Timestamp::from_secs_micros(pkt.ts_secs, pkt.ts_micros);
        last_ts = ts;

        let seg = match parse_tcp_packet(pkt.linktype, pkt.data) {
            Ok(Some(s)) => s,
            Ok(None) => continue,
            Err(_) => {
                summary.packet_parse_errors += 1;
                continue;
            }
        };

        if seg.src_port != config.modbus_port && seg.dst_port != config.modbus_port {
            continue;
        }
        summary.tcp_segments_matched += 1;

        flow_events.clear();
        table.ingest_segment(pkt.ts_secs, &seg, &mut flow_events);
        dispatch_flow_events(
            ts,
            config,
            &flow_events,
            &mut decoders,
            &mut frame_events,
            &mut summary,
            &mut on_event,
        );
    }

    flow_events.clear();
    table.flush_all(&mut flow_events);
    dispatch_flow_events(
        last_ts,
        config,
        &flow_events,
        &mut decoders,
        &mut frame_events,
        &mut summary,
        &mut on_event,
    );

    summary.packets_read = reader.packets_read();
    summary.drop_stats = CaptureDropStats {
        received: reader.packets_read(),
        kernel_dropped: 0,
        interface_dropped: 0,
        app_dropped: 0,
    };
    summary.flow_stats = table.stats();
    Ok(summary)
}

/// Run live passive capture on an IP-less interface until `stop` is signaled,
/// reporting always-visible kernel and application drop counters.
pub fn process_live<F>(
    live_cfg: &LiveCaptureConfig,
    config: &PipelineConfig,
    stop: Arc<AtomicBool>,
    mut on_event: F,
) -> Result<PipelineSummary, PipelineError>
where
    F: FnMut(SecurityEvent),
{
    let mut reader = LivePcapReader::open(live_cfg)?;
    let mut sharded = ShardedPipeline::spawn(
        config.clone(),
        config.workers.max(1),
        config.channel_capacity,
        BackpressureMode::DropWithCounter,
    );

    while !stop.load(Ordering::Relaxed) {
        if let Some(pkt) = reader.next_packet()? {
            sharded.submit(OwnedPacket::from(pkt));
        }
        sharded.drain_ready_events(&mut on_event);
    }

    let app_drops = sharded.app_dropped();
    let drop_stats = reader.drop_stats(app_drops).unwrap_or(CaptureDropStats {
        received: reader.packets_read(),
        kernel_dropped: 0,
        interface_dropped: 0,
        app_dropped: app_drops,
    });
    let mut summary = sharded.finish(on_event);
    summary.packets_read = reader.packets_read();
    summary.drop_stats = drop_stats;
    Ok(summary)
}

pub(crate) fn dispatch_flow_events<F>(
    ts: Timestamp,
    config: &PipelineConfig,
    flow_events: &[FlowEvent],
    decoders: &mut HashMap<(String, FlowDirection), ModbusStreamDecoder>,
    frame_events: &mut Vec<FrameEvent>,
    summary: &mut PipelineSummary,
    on_event: &mut F,
) where
    F: FnMut(SecurityEvent),
{
    for fe in flow_events {
        let mb_dir = match fe.direction {
            FlowDirection::ClientToServer => Direction::Request,
            FlowDirection::ServerToClient => Direction::Response,
        };
        let key = (fe.flow_id.clone(), fe.direction);
        let ctx = EventContext {
            ts,
            sensor: &config.sensor,
            zone: &config.zone,
            flow_id: &fe.flow_id,
            src: fe.endpoints.src,
            dst: fe.endpoints.dst,
        };

        match &fe.event {
            StreamEvent::Data(bytes) => {
                let decoder = decoders.entry(key).or_insert_with(|| {
                    ModbusStreamDecoder::new(mb_dir, config.max_decoder_buffer_bytes)
                });
                frame_events.clear();
                decoder.push(bytes, frame_events);
                for frame in frame_events.drain(..) {
                    let ev = SecurityEvent::from_modbus_frame(&ctx, frame);
                    if ev.malformed.is_some() {
                        summary.malformed_events += 1;
                    }
                    summary.events_emitted += 1;
                    on_event(ev);
                }
            }
            StreamEvent::Gap {
                missing_bytes,
                reason,
            } => {
                if let Some(decoder) = decoders.get_mut(&key) {
                    decoder.on_stream_gap();
                }
                let (code, desc) = match reason {
                    GapReason::BufferLimitExceeded => (
                        "tcp_buffer_limit_exceeded",
                        format!(
                            "TCP reassembly buffer limit exceeded; skipped {missing_bytes} missing bytes"
                        ),
                    ),
                    GapReason::StreamClosedWithGap => (
                        "tcp_stream_gap",
                        format!("TCP stream closed with a gap of {missing_bytes} missing bytes"),
                    ),
                };
                let ev = SecurityEvent::from_stream_anomaly(&ctx, mb_dir, code, desc);
                summary.malformed_events += 1;
                summary.events_emitted += 1;
                on_event(ev);
            }
            StreamEvent::Closed => {
                if let Some(mut decoder) = decoders.remove(&key) {
                    frame_events.clear();
                    decoder.finish(frame_events);
                    for frame in frame_events.drain(..) {
                        let ev = SecurityEvent::from_modbus_frame(&ctx, frame);
                        if ev.malformed.is_some() {
                            summary.malformed_events += 1;
                        }
                        summary.events_emitted += 1;
                        on_event(ev);
                    }
                }
            }
        }
    }
}
