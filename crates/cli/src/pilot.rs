//! Reusable multi-protocol pilot runner (Modbus/TCP, Modbus RTU-over-TCP, OPC UA,
//! Siemens S7comm, Rockwell EtherNet/IP CIP, BACnet/IP deep, DNP3, PROFINET DCP L2,
//! and unauthorized IT->OT Remote Access VNC/RDP/TeamViewer) shared by both
//! `ot-monitor --detect`/`--profile` and end-to-end integration tests.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;

use ot_capture::OfflinePcapReader;
use ot_detect::{OcsfAlert, Severity};
use ot_events::{EventContext, Protocol, SecurityEvent, Timestamp};
use ot_flow::{
    DetectedProtocol, FlowConfig, FlowDirection, FlowEvent, FlowTable, GapReason, StreamEvent,
    detect_tcp_protocol_hint, format_mac, parse_l2_ot_frame, parse_tcp_packet, parse_udp_packet,
};
use ot_proto_modbus::{Direction, ExceptionCode, FrameEvent, ModbusStreamDecoder, Operation};
use ot_proto_opcua::OpcUaStreamDecoder;
use ot_proto_ot_extra::{
    BacnetBvlcFunction, Dnp3AppFunction, parse_bacnet_ip, parse_dnp3, parse_enip,
    parse_modbus_rtu_over_tcp, parse_profinet_dcp, parse_s7_tpkt,
};

use crate::{PilotEngine, PipelineError};

/// Result statistics of a full multi-protocol pilot run.
#[derive(Debug, Clone, Default)]
pub struct PilotRunStats {
    pub packets_read: u64,
    pub modbus_events: u64,
    pub modbus_rtu_frames: u64,
    pub opcua_chunks: u64,
    pub s7_frames: u64,
    pub enip_frames: u64,
    pub bacnet_frames: u64,
    pub dnp3_frames: u64,
    pub profinet_dcp_frames: u64,
    pub remote_access_events: u64,
    pub alerts_emitted: u64,
    pub last_ts_secs: i64,
}

/// Process a `.pcap` file containing any mix of supported OT/ICS protocols through `PilotEngine`.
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
    let mut last_watchdog_check_secs: i64 = 0;

    let sensor_name = engine.sensor_name().to_owned();
    let zone_name = engine.zone_name().to_owned();
    let rtu_ports: Vec<u16> = engine.rtu_over_tcp_ports().to_vec();
    let remote_ports: Vec<u16> = engine.remote_access_ports().to_vec();

    while let Some(pkt) = reader.next_packet()? {
        stats.packets_read += 1;
        let ts = Timestamp::from_secs_micros(pkt.ts_secs, pkt.ts_micros);
        stats.last_ts_secs = ts.secs;

        // Periodically poll the passive PLC/RTU liveness watchdog
        if last_watchdog_check_secs == 0 {
            last_watchdog_check_secs = ts.secs;
        } else if ts.secs - last_watchdog_check_secs >= 5 {
            last_watchdog_check_secs = ts.secs;
            for a in engine.poll_watchdog(ts.secs) {
                stats.alerts_emitted += 1;
                on_alert(a);
            }
        }

        // 0. Non-IP Layer-2 OT protocols (PROFINET DCP, EtherType 0x8892)
        if let Ok(Some(l2)) = parse_l2_ot_frame(pkt.linktype, pkt.data) {
            if let Ok(dcp) = parse_profinet_dcp(l2.payload) {
                stats.profinet_dcp_frames += 1;
                if let Some(tech) = dcp.action.attack_technique() {
                    let src_mac = l2.src_mac.map_or_else(|| "unknown".to_owned(), format_mac);
                    let dst_mac = l2.dst_mac.map_or_else(|| "unknown".to_owned(), format_mac);
                    let synthetic = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
                    let ev = SecurityEvent {
                        ts,
                        sensor: sensor_name.clone(),
                        zone: zone_name.clone(),
                        flow_id: format!("l2_pn_{src_mac}_{:08x}", dcp.xid),
                        src: synthetic,
                        dst: synthetic,
                        proto: Protocol::ProfinetDcp,
                        direction: Some(Direction::Request),
                        transaction_id: Some((dcp.xid & 0xFFFF) as u16),
                        unit_id: None,
                        function_code: Some(dcp.frame_id as u8),
                        op: dcp.action.operation(),
                        address_range: None,
                        sub_function: None,
                        exception: None,
                        malformed: None,
                    };
                    let sev = if dcp.action.is_critical() {
                        Severity::Critical
                    } else if dcp.action.operation() == Operation::Write {
                        Severity::High
                    } else {
                        Severity::Medium
                    };
                    let out = engine.process_extra_protocol_event(
                        ev,
                        "R-PN-001",
                        &format!("PROFINET DCP L2 security event: {:?}", dcp.action),
                        &format!(
                            "PROFINET DCP {:?} (FrameID=0x{:04X}, xid=0x{:08X}) from MAC {src_mac} to {dst_mac}",
                            dcp.action, dcp.frame_id, dcp.xid
                        ),
                        Some(tech),
                        sev,
                    );
                    for a in out.alerts {
                        stats.alerts_emitted += 1;
                        on_alert(a);
                    }
                }
            }
            continue;
        }

        // 1. UDP OT protocols (BACnet/IP deep on port 47808)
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
                // Attribute Forwarded-NPDU (0x04) to the true originating IP inside BVLC header
                let effective_src_ip = bf.forwarded_origin_ip.map(IpAddr::V4).unwrap_or(udp.src_ip);
                let base_ev = |op: Operation| SecurityEvent {
                    ts,
                    sensor: sensor_name.clone(),
                    zone: zone_name.clone(),
                    flow_id: format!("udp_bac_{}_{}", effective_src_ip, udp.dst_ip),
                    src: SocketAddr::new(effective_src_ip, udp.src_port),
                    dst: SocketAddr::new(udp.dst_ip, udp.dst_port),
                    proto: Protocol::BacnetIp,
                    direction: Some(Direction::Request),
                    transaction_id: None,
                    unit_id: None,
                    function_code: Some(bf.bvlc_function),
                    op,
                    address_range: None,
                    sub_function: None,
                    exception: None,
                    malformed: None,
                };

                // Observe BACnet responses / I-Am for passive watchdog liveness
                if matches!(
                    bf.apdu_type,
                    Some(
                        ot_proto_ot_extra::BacnetApduType::SimpleAck
                            | ot_proto_ot_extra::BacnetApduType::ComplexAck
                    )
                ) || bf.service == Some(ot_proto_ot_extra::BacnetService::IAm)
                {
                    engine.observe_controller_response(udp.src_ip, udp.src_port, ts.secs);
                }

                // R-BAC-002: BBMD Hijack (Write-BDT 0x01) or Unauthorized Foreign Device Registration (0x05)
                if bf.bvlc_kind.is_bbmd_security_event() {
                    let sev = if bf.bvlc_kind == BacnetBvlcFunction::WriteBroadcastDistributionTable
                    {
                        Severity::Critical
                    } else {
                        Severity::High
                    };
                    let out = engine.process_extra_protocol_event(
                        base_ev(Operation::Write),
                        "R-BAC-002",
                        &format!("BACnet/IP BBMD management attack: {:?}", bf.bvlc_kind),
                        &format!(
                            "BACnet/IP BVLC {:?} (0x{:02X}) from {} to {}",
                            bf.bvlc_kind, bf.bvlc_function, udp.src_ip, udp.dst_ip
                        ),
                        bf.bvlc_kind.attack_technique(),
                        sev,
                    );
                    for a in out.alerts {
                        stats.alerts_emitted += 1;
                        on_alert(a);
                    }
                } else if bf.is_life_safety_override() {
                    // R-BAC-003: WriteProperty latching Life Safety Priority 1 or 2 (locks out Priority 8 operator!)
                    let prio = bf.write_priority.unwrap_or(1);
                    let out = engine.process_extra_protocol_event(
                        base_ev(Operation::Write),
                        "R-BAC-003",
                        "BACnet/IP Life Safety priority override on BMS/chiller",
                        &format!(
                            "BACnet/IP WriteProperty latched Life Safety Priority {prio} from {} to {} (blocks manual Priority 8 operator recovery)",
                            udp.src_ip, udp.dst_ip
                        ),
                        Some("T0836"),
                        Severity::Critical,
                    );
                    for a in out.alerts {
                        stats.alerts_emitted += 1;
                        on_alert(a);
                    }
                } else if let Some(svc) = bf.service {
                    let out = engine.process_extra_protocol_event(
                        base_ev(svc.operation()),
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

        // 2. TCP OT protocols (Modbus/TCP, Modbus RTU-over-TCP, OPC UA, S7comm, EtherNet/IP, DNP3, RemoteAccess)
        let Ok(Some(seg)) = parse_tcp_packet(pkt.linktype, pkt.data) else {
            continue;
        };
        if let Some(mac) = seg.src_mac {
            engine.observe_mac(seg.src_ip, &format_mac(mac), ts);
        }
        if let Some(mac) = seg.dst_mac {
            engine.observe_mac(seg.dst_ip, &format_mac(mac), ts);
        }

        let is_rtu_port = rtu_ports.contains(&seg.src_port) || rtu_ports.contains(&seg.dst_port);
        let is_remote_port =
            remote_ports.contains(&seg.src_port) || remote_ports.contains(&seg.dst_port);

        let proto_hint = if is_rtu_port {
            Some(DetectedProtocol::ModbusRtuTcp)
        } else if is_remote_port {
            Some(DetectedProtocol::RemoteAccess)
        } else {
            detect_tcp_protocol_hint(seg.payload, seg.src_port, seg.dst_port)
        };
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
                sensor: &sensor_name,
                zone: &zone_name,
                flow_id: &fe.flow_id,
                src: fe.endpoints.src,
                dst: fe.endpoints.dst,
            };

            match (&fe.event, active_proto) {
                (StreamEvent::Data(bytes), DetectedProtocol::ModbusRtuTcp) => {
                    if let Ok(rtu) = parse_modbus_rtu_over_tcp(bytes, mb_dir == Direction::Request)
                    {
                        stats.modbus_rtu_frames += 1;
                        let ev = SecurityEvent {
                            ts,
                            sensor: sensor_name.clone(),
                            zone: zone_name.clone(),
                            flow_id: fe.flow_id.clone(),
                            src: fe.endpoints.src,
                            dst: fe.endpoints.dst,
                            proto: Protocol::ModbusRtuTcp,
                            direction: Some(mb_dir),
                            transaction_id: None,
                            unit_id: Some(rtu.unit_id),
                            function_code: Some(rtu.function_code),
                            op: rtu.operation,
                            address_range: rtu.address_range,
                            sub_function: None,
                            exception: rtu.exception_code.map(ExceptionCode::from_u8),
                            malformed: None,
                        };
                        let res = engine.process_event(ev);
                        for a in res.alerts {
                            stats.alerts_emitted += 1;
                            on_alert(a);
                        }
                    }
                }
                (StreamEvent::Data(bytes), DetectedProtocol::ModbusTcp) => {
                    // Strict MBAP vs RTU-over-TCP disambiguation (handles RTU address 0x0000 colliding with proto_id 0x0000!)
                    let looks_like_mbap =
                        bytes.len() >= 8 && bytes[2] == 0x00 && bytes[3] == 0x00 && {
                            let ml = usize::from(u16::from_be_bytes([bytes[4], bytes[5]]));
                            (2..=254).contains(&ml)
                                && 6 + ml <= bytes.len()
                                && (6 + ml == bytes.len()
                                    || bytes.get(6 + ml + 2..6 + ml + 4) == Some(&[0x00, 0x00]))
                        };
                    if !looks_like_mbap
                        && let Ok(rtu) =
                            parse_modbus_rtu_over_tcp(bytes, mb_dir == Direction::Request)
                    {
                        flow_proto.insert(fe.flow_id.clone(), DetectedProtocol::ModbusRtuTcp);
                        stats.modbus_rtu_frames += 1;
                        let ev = SecurityEvent {
                            ts,
                            sensor: sensor_name.clone(),
                            zone: zone_name.clone(),
                            flow_id: fe.flow_id.clone(),
                            src: fe.endpoints.src,
                            dst: fe.endpoints.dst,
                            proto: Protocol::ModbusRtuTcp,
                            direction: Some(mb_dir),
                            transaction_id: None,
                            unit_id: Some(rtu.unit_id),
                            function_code: Some(rtu.function_code),
                            op: rtu.operation,
                            address_range: rtu.address_range,
                            sub_function: None,
                            exception: rtu.exception_code.map(ExceptionCode::from_u8),
                            malformed: None,
                        };
                        let res = engine.process_event(ev);
                        for a in res.alerts {
                            stats.alerts_emitted += 1;
                            on_alert(a);
                        }
                        continue;
                    }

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
                        if mb_dir == Direction::Response {
                            engine.observe_controller_response(
                                fe.endpoints.src.ip(),
                                fe.endpoints.src.port(),
                                ts.secs,
                            );
                        }
                        if let Some(func) = s7.function {
                            let ev = SecurityEvent {
                                ts,
                                sensor: sensor_name.clone(),
                                zone: zone_name.clone(),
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
                        if enip.cip_is_response {
                            engine.observe_controller_response(
                                fe.endpoints.src.ip(),
                                fe.endpoints.src.port(),
                                ts.secs,
                            );
                        }
                        if let Some(svc) = enip.cip_service
                            && !enip.cip_is_response
                        {
                            let ev = SecurityEvent {
                                ts,
                                sensor: sensor_name.clone(),
                                zone: zone_name.clone(),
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
                (StreamEvent::Data(bytes), DetectedProtocol::Dnp3) => {
                    if let Ok(dnp) = parse_dnp3(bytes) {
                        stats.dnp3_frames += 1;
                        if matches!(
                            dnp.app_function,
                            Some(Dnp3AppFunction::Response | Dnp3AppFunction::UnsolicitedResponse)
                        ) {
                            engine.observe_controller_response(
                                fe.endpoints.src.ip(),
                                fe.endpoints.src.port(),
                                ts.secs,
                            );
                        }
                        if let Some(func) = dnp.app_function
                            && let Some(tech) = func.attack_technique()
                        {
                            let ev = SecurityEvent {
                                ts,
                                sensor: sensor_name.clone(),
                                zone: zone_name.clone(),
                                flow_id: fe.flow_id.clone(),
                                src: fe.endpoints.src,
                                dst: fe.endpoints.dst,
                                proto: Protocol::Dnp3,
                                direction: Some(mb_dir),
                                transaction_id: None,
                                unit_id: None,
                                function_code: dnp.raw_app_fc,
                                op: func.operation(),
                                address_range: None,
                                sub_function: None,
                                exception: None,
                                malformed: None,
                            };
                            let sev = if func.is_critical_control() {
                                Severity::Critical
                            } else {
                                Severity::High
                            };
                            let out = engine.process_extra_protocol_event(
                                ev,
                                "R-DNP3-001",
                                &format!("DNP3 critical control operation: {func:?}"),
                                &format!(
                                    "DNP3 {func:?} (src_addr={}, dst_addr={}) from {} to {}",
                                    dnp.src_addr,
                                    dnp.dst_addr,
                                    fe.endpoints.src.ip(),
                                    fe.endpoints.dst.ip()
                                ),
                                Some(tech),
                                sev,
                            );
                            for a in out.alerts {
                                stats.alerts_emitted += 1;
                                on_alert(a);
                            }
                        }
                    }
                }
                (StreamEvent::Data(bytes), DetectedProtocol::RemoteAccess) => {
                    if fe.direction == FlowDirection::ClientToServer {
                        stats.remote_access_events += 1;
                        let service_label = if bytes.starts_with(b"RFB ")
                            || (5900..=5909).contains(&fe.endpoints.dst.port())
                        {
                            "VNC (RFB)"
                        } else if fe.endpoints.dst.port() == 5938 {
                            "TeamViewer"
                        } else if fe.endpoints.dst.port() == 3389 {
                            "RDP"
                        } else {
                            "RemoteDesktop"
                        };
                        let ev = SecurityEvent {
                            ts,
                            sensor: sensor_name.clone(),
                            zone: zone_name.clone(),
                            flow_id: fe.flow_id.clone(),
                            src: fe.endpoints.src,
                            dst: fe.endpoints.dst,
                            proto: Protocol::RemoteAccess,
                            direction: Some(Direction::Request),
                            transaction_id: None,
                            unit_id: None,
                            function_code: None,
                            op: Operation::Diag,
                            address_range: None,
                            sub_function: None,
                            exception: None,
                            malformed: None,
                        };
                        let out = engine.process_extra_protocol_event(
                            ev,
                            "R-REM-001",
                            &format!("Unauthorized remote access ({service_label}) to OT HMI/host"),
                            &format!(
                                "{service_label} session from {} to {}:{} (Oldsmar / CISA AA25-343A risk)",
                                fe.endpoints.src.ip(),
                                fe.endpoints.dst.ip(),
                                fe.endpoints.dst.port()
                            ),
                            Some("T0886"),
                            Severity::High,
                        );
                        for a in out.alerts {
                            stats.alerts_emitted += 1;
                            on_alert(a);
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

    // Final passive watchdog check at capture EOF
    if stats.last_ts_secs > 0 {
        for a in engine.poll_watchdog(stats.last_ts_secs) {
            stats.alerts_emitted += 1;
            on_alert(a);
        }
    }

    Ok(stats)
}
