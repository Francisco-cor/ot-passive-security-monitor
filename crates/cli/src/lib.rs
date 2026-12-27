#![forbid(unsafe_code)]

//! End-to-end passive pcap -> TCP flow reassembly -> Modbus/TCP -> normalized JSON events pipeline.

use std::collections::HashMap;
use std::path::Path;

use ot_capture::{CaptureError, OfflinePcapReader};
use ot_events::{EventContext, SecurityEvent, Timestamp};
use ot_flow::{
    FlowConfig, FlowDirection, FlowEvent, FlowStats, FlowTable, GapReason, StreamEvent,
    parse_tcp_packet,
};
use ot_proto_modbus::{Direction, FrameEvent, ModbusStreamDecoder};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PipelineError {
    #[error(transparent)]
    Capture(#[from] CaptureError),
}

/// Configuration for processing a passive capture file.
#[derive(Debug, Clone)]
pub struct PipelineConfig {
    pub sensor: String,
    pub zone: String,
    pub modbus_port: u16,
    pub bpf_filter: Option<String>,
    pub flow_config: FlowConfig,
    pub max_decoder_buffer_bytes: usize,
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
    pub flow_stats: FlowStats,
}

/// Process an offline `.pcap` file and invoke `on_event` for each normalized `SecurityEvent`.
pub fn process_pcap<F>(
    path: impl AsRef<Path>,
    config: &PipelineConfig,
    mut on_event: F,
) -> Result<PipelineSummary, PipelineError>
where
    F: FnMut(SecurityEvent),
{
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

    // Flush remaining active flows at EOF so buffered OOO segments or truncated PDUs are reported.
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
    summary.flow_stats = table.stats();
    Ok(summary)
}

fn dispatch_flow_events<F>(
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
