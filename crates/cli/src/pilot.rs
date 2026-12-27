//! Reusable multi-protocol pilot runner (Modbus/TCP + OPC UA + S7comm + EtherNet/IP + BACnet/IP)
//! shared by both `ot-monitor --detect` and end-to-end integration tests.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;

use ot_capture::OfflinePcapReader;
use ot_detect::{OcsfAlert, Severity};
use ot_events::{EventContext, Protocol, SecurityEvent, Timestamp};
use ot_flow::{
    DetectedProtocol, FlowConfig, FlowDirection, FlowEvent, FlowTable, GapReason, StreamEvent,
    detect_tcp_protocol_hint, format_mac, parse_tcp_packet, parse_udp_packet,
};
use ot_proto_modbus::{Direction, FrameEvent, ModbusStreamDecoder};
use ot_proto_opcua::OpcUaStreamDecoder;
use ot_proto_ot_extra::{parse_bacnet_ip, parse_enip, parse_s7_tpkt};

use crate::{PilotEngine, PipelineError};

/// Result statistics of a full multi-protocol pilot run.
#[derive(Debug, Clone, Default)]
pub struct PilotRunStats {
    pub packets_read: u64,
    pub modbus_events: u64,
    pub opcua_chunks: u64,
    pub s7_frames: u64,
    pub enip_frames: u64,
    pub bacnet_frames: u64,
    pub alerts_emitted: u64,
    pub last_ts_secs: i64,
}

/// Process a `.pcap` file containing any mix of Modbus/TCP (502), OPC UA (4840),
/// S7comm (102), EtherNet/IP (44818), and BACnet/IP (UDP 47808) through `PilotEngine`.
pub fn run_pilot_pcap<F>(
    path: impl AsRef<Path>,
    bpf_filter: Option<&str>,
    flow_cfg: FlowConfig,
    engine: &mut PilotEngine,
    mut on_alert: F,
) -> Result<PilotRunStats, PipelineError>
where
    F: FnMut(OcsfAlert),
{
    let mut reader = OfflinePcapReader::open(path, bpf_filter)?;
    let mut table = FlowTable::new(flow_cfg);
    let mut mb_decoders: HashMap<(String, FlowDirection), ModbusStreamDecoder> = HashMap::new();
    let mut opc_decoders: HashMap<(String, FlowDirection), OpcUaStreamDecoder> = HashMap::new();
    let mut flow_proto: HashMap<String, DetectedProtocol> = HashMap::new();
    let mut flow_events: Vec<FlowEvent> = Vec::new();
    let mut frame_events: Vec<FrameEvent> = Vec::new();
    let mut stats = PilotRunStats::default();

    while let Some(pkt) = reader.next_packet()? {
        stats.packets_read += 1;
        let ts = Timestamp::from_secs_micros(pkt.ts_secs, pkt.ts_micros);
        stats.last_ts_secs = ts.secs;

        // 1. Check UDP OT protocols (BACnet/IP on port 47808)
        if let Ok(Some(udp)) = parse_udp_packet(pkt.linktype, pkt.data) {
            if let Some(mac) = udp.src_mac {
                engine.observe_mac(udp.src_ip, &format_mac(mac), ts);
            }
            if let Some(mac) = udp.dst_mac {
                engine.observe_mac(udp.dst_ip, &format_mac(mac), ts);
            }
            if (udp.src_port == 47808 || udp.dst_port == 47808)
                && let Ok(bf) = parse_bacnet_ip(udp.payload)
            {
                stats.bacnet_frames += 1;
                if let Some(svc) = bf.service {
                    let ev = SecurityEvent {
                        ts,
                        sensor: "sensor-pilot".to_owned(),
                        zone: "cell-a".to_owned(),
                        flow_id: format!("udp_bac_{}_{}", udp.src_ip, udp.dst_ip),
                        src: SocketAddr::new(udp.src_ip, udp.src_port),
                        dst: SocketAddr::new(udp.dst_ip, udp.dst_port),
                        proto: Protocol::BacnetIp,
                        direction: Some(Direction::Request),
                        transaction_id: None,
                        unit_id: None,
                        function_code: None,
                        op: svc.operation(),
                        address_range: None,
                        sub_function: None,
                        exception: None,
                        malformed: None,
                    };
                    let out = engine.process_extra_protocol_event(
                        ev,
                        "R-BAC-001",
                        &format!("BACnet/IP sensitive service: {svc:?}"),
                        &format!(
                            "BACnet/IP {svc:?} sent from {} to {}",
                            udp.src_ip, udp.dst_ip
                        ),
                        svc.attack_technique(),
                        Severity::High,
                    );
                    for a in out.alerts {
                        stats.alerts_emitted += 1;
                        on_alert(a);
                    }
                }
            }
            continue;
        }

        // 2. TCP OT protocols (Modbus/TCP, OPC UA, S7comm, EtherNet/IP)
        let Ok(Some(seg)) = parse_tcp_packet(pkt.linktype, pkt.data) else {
            continue;
        };
        if let Some(mac) = seg.src_mac {
            engine.observe_mac(seg.src_ip, &format_mac(mac), ts);
        }
        if let Some(mac) = seg.dst_mac {
            engine.observe_mac(seg.dst_ip, &format_mac(mac), ts);
        }

        let proto_hint = detect_tcp_protocol_hint(seg.payload, seg.src_port, seg.dst_port);
        if proto_hint.is_none() {
            continue;
        }

        flow_events.clear();
        table.ingest_segment(ts.secs, &seg, &mut flow_events);
        for fe in &flow_events {
            if let Some(p) = proto_hint {
                flow_proto.entry(fe.flow_id.clone()).or_insert(p);
            }
            let active_proto = flow_proto
                .get(&fe.flow_id)
                .copied()
                .unwrap_or(DetectedProtocol::ModbusTcp);

            let mb_dir = match fe.direction {
                FlowDirection::ClientToServer => Direction::Request,
                FlowDirection::ServerToClient => Direction::Response,
            };
            let key = (fe.flow_id.clone(), fe.direction);
            let ctx = EventContext {
                ts,
                sensor: "sensor-pilot",
                zone: "cell-a",
                flow_id: &fe.flow_id,
                src: fe.endpoints.src,
                dst: fe.endpoints.dst,
            };

            match (&fe.event, active_proto) {
                (StreamEvent::Data(bytes), DetectedProtocol::ModbusTcp) => {
                    let dec = mb_decoders.entry(key).or_insert_with(|| {
                        ModbusStreamDecoder::new(mb_dir, flow_cfg.max_bytes_per_flow)
                    });
                    frame_events.clear();
                    dec.push(bytes, &mut frame_events);
                    for fr in frame_events.drain(..) {
                        stats.modbus_events += 1;
                        let ev = SecurityEvent::from_modbus_frame(&ctx, fr);
                        let res = engine.process_event(ev);
                        for a in res.alerts {
                            stats.alerts_emitted += 1;
                            on_alert(a);
                        }
                    }
                }
                (StreamEvent::Data(bytes), DetectedProtocol::OpcUa) => {
                    let dec = opc_decoders
                        .entry(key)
                        .or_insert_with(|| OpcUaStreamDecoder::new(flow_cfg.max_bytes_per_flow));
                    dec.push_and_drain(bytes, |res| {
                        if let Ok(chunk) = res {
                            stats.opcua_chunks += 1;
                            let enc = matches!(
                                chunk.payload,
                                ot_proto_opcua::OpcUaPayload::Message {
                                    encrypted: true,
                                    ..
                                }
                            );
                            let out = engine.process_opcua_chunk(
                                ts,
                                fe.endpoints.src,
                                fe.endpoints.dst,
                                &fe.flow_id,
                                &chunk,
                                enc,
                            );
                            for a in out.alerts {
                                stats.alerts_emitted += 1;
                                on_alert(a);
                            }
                        }
                    });
                }
                (StreamEvent::Data(bytes), DetectedProtocol::S7Comm) => {
                    if let Ok(s7) = parse_s7_tpkt(bytes) {
                        stats.s7_frames += 1;
                        if let Some(func) = s7.function {
                            let ev = SecurityEvent {
                                ts,
                                sensor: "sensor-pilot".to_owned(),
                                zone: "cell-a".to_owned(),
                                flow_id: fe.flow_id.clone(),
                                src: fe.endpoints.src,
                                dst: fe.endpoints.dst,
                                proto: Protocol::S7Comm,
                                direction: Some(mb_dir),
                                transaction_id: Some(s7.pdu_ref),
                                unit_id: None,
                                function_code: s7.raw_function,
                                op: func.operation(),
                                address_range: None,
                                sub_function: None,
                                exception: None,
                                malformed: None,
                            };
                            let sev = match func.attack_technique() {
                                Some("T0816" | "T0843") => Severity::Critical,
                                _ => Severity::High,
                            };
                            let out = engine.process_extra_protocol_event(
                                ev,
                                "R-S7-001",
                                &format!("Siemens S7comm sensitive operation: {func:?}"),
                                &format!(
                                    "S7comm {func:?} (pdu_ref={}) from {} to {}",
                                    s7.pdu_ref,
                                    fe.endpoints.src.ip(),
                                    fe.endpoints.dst.ip()
                                ),
                                func.attack_technique(),
                                sev,
                            );
                            for a in out.alerts {
                                stats.alerts_emitted += 1;
                                on_alert(a);
                            }
                        }
                    }
                }
                (StreamEvent::Data(bytes), DetectedProtocol::EtherNetIp) => {
                    if let Ok(enip) = parse_enip(bytes) {
                        stats.enip_frames += 1;
                        if let Some(svc) = enip.cip_service
                            && !enip.cip_is_response
                        {
                            let ev = SecurityEvent {
                                ts,
                                sensor: "sensor-pilot".to_owned(),
                                zone: "cell-a".to_owned(),
                                flow_id: fe.flow_id.clone(),
                                src: fe.endpoints.src,
                                dst: fe.endpoints.dst,
                                proto: Protocol::EtherNetIp,
                                direction: Some(mb_dir),
                                transaction_id: None,
                                unit_id: None,
                                function_code: None,
                                op: svc.operation(),
                                address_range: None,
                                sub_function: None,
                                exception: None,
                                malformed: None,
                            };
                            let sev = match svc.attack_technique() {
                                Some("T0816") => Severity::Critical,
                                _ => Severity::High,
                            };
                            let out = engine.process_extra_protocol_event(
                                ev,
                                "R-ENIP-001",
                                &format!("EtherNet/IP CIP sensitive service: {svc:?}"),
                                &format!(
                                    "CIP {svc:?} (session=0x{:08X}) from {} to {}",
                                    enip.session_handle,
                                    fe.endpoints.src.ip(),
                                    fe.endpoints.dst.ip()
                                ),
                                svc.attack_technique(),
                                sev,
                            );
                            for a in out.alerts {
                                stats.alerts_emitted += 1;
                                on_alert(a);
                            }
                        }
                    }
                }
                (
                    StreamEvent::Gap {
                        missing_bytes,
                        reason,
                    },
                    _,
                ) => {
                    if let Some(dec) = mb_decoders.get_mut(&key) {
                        dec.on_stream_gap();
                    }
                    let code = match reason {
                        GapReason::BufferLimitExceeded => "tcp_buffer_limit_exceeded",
                        GapReason::StreamClosedWithGap => "tcp_stream_gap",
                    };
                    let ev = SecurityEvent::from_stream_anomaly(
                        &ctx,
                        mb_dir,
                        code,
                        format!("TCP gap of {missing_bytes} bytes"),
                    );
                    let res = engine.process_event(ev);
                    for a in res.alerts {
                        stats.alerts_emitted += 1;
                        on_alert(a);
                    }
                }
                (StreamEvent::Closed, _) => {
                    if let Some(mut dec) = mb_decoders.remove(&key) {
                        frame_events.clear();
                        dec.finish(&mut frame_events);
                        for fr in frame_events.drain(..) {
                            let ev = SecurityEvent::from_modbus_frame(&ctx, fr);
                            let res = engine.process_event(ev);
                            for a in res.alerts {
                                stats.alerts_emitted += 1;
                                on_alert(a);
                            }
                        }
                    }
                    opc_decoders.remove(&key);
                }
                _ => {}
            }
        }
    }

    Ok(stats)
}
