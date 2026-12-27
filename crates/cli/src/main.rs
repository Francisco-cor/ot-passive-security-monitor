#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fs;
use std::io::{self, BufWriter, Write};
use std::path::PathBuf;
use std::process;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use clap::Parser;
use ot_capture::{LiveCaptureConfig, LivePcapReader};
use ot_detect::{
    AssetRegistry, ChangeWindowCalendar, OcsfAlert, RuleSet, VerticalProfile, ZoneBaseline,
};
use ot_events::{EventContext, SecurityEvent, Timestamp};
use ot_flow::{
    DetectedProtocol, FlowConfig, FlowDirection, FlowEvent, FlowTable, GapReason, StreamEvent,
    detect_tcp_protocol_hint, format_mac, parse_tcp_packet,
};
use ot_iec62443::NetworkModel;
use ot_monitor::{
    PilotEngine, PilotEngineConfig, PipelineConfig, load_signed_ruleset, process_pcap,
    run_pilot_pcap,
};
use ot_ops::{RotatedJsonlSink, SyslogSiemClient, SyslogTransport};
use ot_proto_modbus::{Direction, FrameEvent, ModbusStreamDecoder};
use ot_proto_opcua::OpcUaStreamDecoder;

/// Passive OT security monitor CLI (strictly read-only; never transmits).
#[derive(Debug, Parser)]
#[command(name = "ot-monitor", version, about)]
struct Args {
    /// Path to input .pcap or .pcapng file (mutually exclusive with --interface).
    #[arg(long, short = 'r', conflicts_with = "interface")]
    pcap: Option<PathBuf>,

    /// Passive live capture network interface (must be IP-less TAP/SPAN NIC).
    #[arg(long, short = 'i', conflicts_with = "pcap")]
    interface: Option<String>,

    /// Logical sensor identifier included in emitted events & heartbeats.
    #[arg(long, default_value = "sensor-lab-01")]
    sensor: String,

    /// Industrial zone identifier included in emitted events.
    #[arg(long, default_value = "cell-a")]
    zone: String,

    /// TCP port to decode as Modbus/TCP.
    #[arg(long, default_value_t = 502)]
    port: u16,

    /// Optional BPF filter override (pass empty string to disable BPF filtering).
    #[arg(long)]
    bpf: Option<String>,

    /// Number of flow-sharded worker threads for raw decode mode.
    #[arg(long, default_value_t = 1)]
    workers: usize,

    /// Bounded channel capacity per worker shard.
    #[arg(long, default_value_t = 1024)]
    channel_capacity: usize,

    /// Maximum out-of-order reassembly bytes per TCP flow.
    #[arg(long, default_value_t = 65_536)]
    max_flow_bytes: usize,

    /// Maximum out-of-order reassembly bytes across all active TCP flows.
    #[arg(long, default_value_t = 16_777_216)]
    max_global_bytes: usize,

    /// Maximum concurrent TCP flows tracked.
    #[arg(long, default_value_t = 10_000)]
    max_flows: usize,

    /// Enable full pilot detection mode (Modbus + OPC UA + Inventory + ATT&CK rules + IEC 62443).
    #[arg(long)]
    detect: bool,

    /// Load a complete industry vertical pack (`automotive-mx`, `water-us`, `datacenter-bms-us`, or path to `profile.yaml`).
    #[arg(long)]
    profile: Option<PathBuf>,

    /// Shadow / dry-run calibration mode (learns inventory & baseline without firing SIEM alerts).
    #[arg(long)]
    shadow: bool,

    /// Path to approved asset registry YAML (`config/registry_lab.yaml`).
    #[arg(long)]
    registry: Option<PathBuf>,

    /// Path to declarative YAML detection rules (`config/rules/modbus_default.yaml`).
    #[arg(long)]
    rules: Option<PathBuf>,

    /// Path to an Ed25519-signed ruleset JSON bundle (requires --verify-key).
    #[arg(long)]
    signed_rules: Option<PathBuf>,

    /// Hex-encoded 32-byte Ed25519 verifying public key for --signed-rules.
    #[arg(long)]
    verify_key: Option<String>,

    /// Path to learned ZoneBaseline YAML.
    #[arg(long)]
    baseline: Option<PathBuf>,

    /// Path to maintenance ChangeWindowCalendar YAML.
    #[arg(long)]
    change_windows: Option<PathBuf>,

    /// Path to IEC 62443-3-2 zones/conduits model YAML.
    #[arg(long)]
    iec62443: Option<PathBuf>,

    /// Write learned ZoneBaseline YAML to this path at shutdown/EOF.
    #[arg(long)]
    learn_baseline_out: Option<PathBuf>,

    /// Write reconciled PassiveInventory + diff JSON to this path at shutdown/EOF.
    #[arg(long)]
    inventory_out: Option<PathBuf>,

    /// Write OCSF alerts to a rotated NDJSON file (`alerts.jsonl`).
    #[arg(long)]
    alerts_out: Option<PathBuf>,

    /// Forward RFC 5424 Syslog OCSF alerts to `host:port` (UDP by default, or TCP with --syslog-tcp).
    #[arg(long)]
    syslog_target: Option<String>,

    /// Use TCP instead of UDP for --syslog-target.
    #[arg(long)]
    syslog_tcp: bool,

    /// Disk spool file path for unsent Syslog messages during SIEM outages.
    #[arg(long, default_value = "/tmp/ot-monitor-siem.spool")]
    siem_spool: PathBuf,

    /// Alert deduplication window in seconds (0 disables deduplication).
    #[arg(long, default_value_t = 30)]
    dedup_secs: i64,

    /// Pretty-print JSON output instead of NDJSON.
    #[arg(long)]
    pretty: bool,
}

fn load_pilot_engine(args: &Args) -> Result<PilotEngine, String> {
    let loaded_profile = match &args.profile {
        Some(spec) => Some(VerticalProfile::load(spec)?),
        None => None,
    };

    let zone = if args.zone != "cell-a" {
        args.zone.clone()
    } else if let Some((ref prof, _)) = loaded_profile {
        prof.zone.clone()
    } else {
        args.zone.clone()
    };

    let registry_path = args.registry.clone().or_else(|| {
        loaded_profile
            .as_ref()
            .map(|(p, dir)| p.resolve_file(dir, &p.registry_path))
    });
    let rules_path = args.rules.clone().or_else(|| {
        loaded_profile
            .as_ref()
            .map(|(p, dir)| p.resolve_file(dir, &p.rules_path))
    });
    let baseline_path = args.baseline.clone().or_else(|| {
        loaded_profile.as_ref().and_then(|(p, dir)| {
            p.baseline_path
                .as_deref()
                .map(|rel| p.resolve_file(dir, rel))
        })
    });
    let change_windows_path = args.change_windows.clone().or_else(|| {
        loaded_profile.as_ref().and_then(|(p, dir)| {
            p.change_windows_path
                .as_deref()
                .map(|rel| p.resolve_file(dir, rel))
        })
    });
    let iec_path = args.iec62443.clone().or_else(|| {
        loaded_profile.as_ref().and_then(|(p, dir)| {
            p.iec62443_path
                .as_deref()
                .map(|rel| p.resolve_file(dir, rel))
        })
    });

    let registry = match &registry_path {
        Some(p) => {
            let s = fs::read_to_string(p)
                .map_err(|e| format!("read registry '{}': {e}", p.display()))?;
            AssetRegistry::from_yaml(&s).map_err(|e| format!("parse registry YAML: {e}"))?
        }
        None => AssetRegistry::default(),
    };
    let rules = if let Some(signed_path) = &args.signed_rules {
        let vk = args
            .verify_key
            .as_deref()
            .ok_or("--signed-rules requires --verify-key <64-hex-chars>")?;
        let raw = fs::read_to_string(signed_path).map_err(|e| format!("read signed rules: {e}"))?;
        load_signed_ruleset(&raw, vk)?
    } else if let Some(p) = &rules_path {
        let s = fs::read_to_string(p).map_err(|e| format!("read rules '{}': {e}", p.display()))?;
        RuleSet::from_yaml(&s).map_err(|e| format!("parse rules YAML: {e}"))?
    } else {
        RuleSet::default_modbus_rules()
    };
    let baselines = match &baseline_path {
        Some(p) => {
            let s = fs::read_to_string(p)
                .map_err(|e| format!("read baseline '{}': {e}", p.display()))?;
            vec![ZoneBaseline::from_yaml(&s).map_err(|e| format!("parse baseline YAML: {e}"))?]
        }
        None => Vec::new(),
    };
    let calendar = match &change_windows_path {
        Some(p) => {
            let s = fs::read_to_string(p)
                .map_err(|e| format!("read change windows '{}': {e}", p.display()))?;
            ChangeWindowCalendar::from_yaml(&s)
                .map_err(|e| format!("parse change windows YAML: {e}"))?
        }
        None => ChangeWindowCalendar::default(),
    };
    let iec62443_model = match &iec_path {
        Some(p) => {
            let s = fs::read_to_string(p)
                .map_err(|e| format!("read iec62443 model '{}': {e}", p.display()))?;
            Some(NetworkModel::from_yaml(&s).map_err(|e| format!("parse iec62443 YAML: {e}"))?)
        }
        None => None,
    };

    let (watchdog_silence_secs, rtu_over_tcp_ports, remote_access_ports, health_gate_gap_threshold) =
        match loaded_profile {
            Some((prof, _)) => (
                prof.watchdog_silence_secs,
                prof.rtu_over_tcp_ports,
                prof.remote_access_ports,
                prof.health_gate_gap_threshold,
            ),
            None => (None, Vec::new(), vec![3389, 5900, 5901, 5902, 5938], 5),
        };

    Ok(PilotEngine::new(PilotEngineConfig {
        sensor: args.sensor.clone(),
        zone,
        shadow_mode: args.shadow,
        dedup_window_secs: args.dedup_secs,
        learning_end_secs: args.learn_baseline_out.as_ref().map(|_| i64::MAX),
        registry,
        rules,
        baselines,
        calendar,
        iec62443_model,
        opcua_policy: Default::default(),
        watchdog_silence_secs,
        rtu_over_tcp_ports,
        remote_access_ports,
        health_gate_gap_threshold,
    }))
}

fn emit_alert(
    alert: &OcsfAlert,
    pretty: bool,
    stdout: &mut BufWriter<io::StdoutLock<'_>>,
    file_sink: &mut Option<RotatedJsonlSink>,
    syslog: &mut Option<SyslogSiemClient>,
) {
    let line = if pretty {
        serde_json::to_string_pretty(alert)
    } else {
        serde_json::to_string(alert)
    };
    if let Ok(s) = line {
        let _ = writeln!(stdout, "{s}");
    }
    if let Some(sink) = file_sink {
        let _ = sink.write_json(alert);
    }
    if let Some(sys) = syslog {
        let _ = sys.send_rfc5424(&alert.to_syslog_rfc5424());
    }
}

fn main() {
    let args = Args::parse();
    if args.pcap.is_none() && args.interface.is_none() {
        eprintln!("error: specify either --pcap <file> or --interface <nic>");
        process::exit(2);
    }

    let stop = Arc::new(AtomicBool::new(false));
    let stop_handler = Arc::clone(&stop);
    let _ = ctrlc::set_handler(move || {
        stop_handler.store(true, Ordering::Relaxed);
    });

    let detect_mode = args.detect
        || args.profile.is_some()
        || args.shadow
        || args.registry.is_some()
        || args.rules.is_some()
        || args.signed_rules.is_some()
        || args.iec62443.is_some()
        || args.alerts_out.is_some()
        || args.syslog_target.is_some()
        || args.learn_baseline_out.is_some()
        || args.inventory_out.is_some();

    let bpf_filter = match &args.bpf {
        Some(f) if f.trim().is_empty() => None,
        Some(f) => Some(f.clone()),
        // In detect/profile mode, default to no BPF filter so VLAN 802.1Q, L2 PROFINET DCP (0x8892),
        // DNP3, RTU-over-TCP gateways, and VNC/RDP sessions are never silently dropped.
        None if detect_mode => None,
        None => Some(format!("tcp port {}", args.port)),
    };

    if !detect_mode {
        // Legacy raw event decode mode (F1/F2): fast NDJSON stream of SecurityEvents
        let config = PipelineConfig {
            sensor: args.sensor,
            zone: args.zone,
            modbus_port: args.port,
            bpf_filter: bpf_filter.clone(),
            flow_config: FlowConfig {
                max_bytes_per_flow: args.max_flow_bytes,
                max_global_bytes: args.max_global_bytes,
                max_flows: args.max_flows,
                idle_timeout_secs: 300,
                server_port_hint: args.port,
            },
            max_decoder_buffer_bytes: args.max_flow_bytes,
            workers: args.workers.max(1),
            channel_capacity: args.channel_capacity.max(16),
        };
        let stdout = io::stdout();
        let mut writer = BufWriter::new(stdout.lock());
        let mut write_err: Option<io::Error> = None;

        let mut on_event = |event: SecurityEvent| {
            if write_err.is_some() {
                return;
            }
            let serialized = if args.pretty {
                serde_json::to_string_pretty(&event)
            } else {
                serde_json::to_string(&event)
            };
            if let Ok(line) = serialized
                && let Err(e) = writeln!(writer, "{line}")
            {
                write_err = Some(e);
            }
        };

        let result = if let Some(pcap_path) = args.pcap {
            process_pcap(&pcap_path, &config, &mut on_event)
        } else {
            let iface = args.interface.unwrap();
            let mut live_cfg = LiveCaptureConfig::new(iface);
            live_cfg.bpf_filter = bpf_filter;
            ot_monitor::process_live(&live_cfg, &config, stop, &mut on_event)
        };
        let _ = writer.flush();
        match result {
            Ok(summary) => {
                eprintln!(
                    "processed packets={} tcp_matched={} events={} malformed={} flows_created={} peak_ooo_bytes={} retrans_bytes={} gaps={} kernel_drops={} if_drops={} app_drops={}",
                    summary.packets_read,
                    summary.tcp_segments_matched,
                    summary.events_emitted,
                    summary.malformed_events,
                    summary.flow_stats.flows_created,
                    summary.flow_stats.peak_buffered_bytes,
                    summary.flow_stats.total_retransmitted_bytes,
                    summary.flow_stats.total_gaps,
                    summary.drop_stats.kernel_dropped,
                    summary.drop_stats.interface_dropped,
                    summary.drop_stats.app_dropped,
                );
            }
            Err(e) => {
                eprintln!("error: {e}");
                process::exit(1);
            }
        }
        return;
    }

    // Full Pilot Detection Mode: Modbus + OPC UA + MAC OUI + Inventory + Rules + IEC 62443 + SIEM Sinks
    let mut engine = match load_pilot_engine(&args) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("config error: {e}");
            process::exit(2);
        }
    };

    let mut file_sink = args.alerts_out.as_ref().map(|p| {
        RotatedJsonlSink::open(p, 10 * 1024 * 1024, 5).unwrap_or_else(|e| {
            eprintln!("failed to open alerts file: {e}");
            process::exit(1);
        })
    });
    let mut syslog = args.syslog_target.as_ref().map(|target| {
        let transport = if args.syslog_tcp {
            SyslogTransport::Tcp
        } else {
            SyslogTransport::Udp
        };
        SyslogSiemClient::new(target, transport, &args.siem_spool, 16 * 1024 * 1024).unwrap_or_else(
            |e| {
                eprintln!("failed to initialize syslog sink: {e}");
                process::exit(1);
            },
        )
    });

    let mut table = FlowTable::new(FlowConfig {
        max_bytes_per_flow: args.max_flow_bytes,
        max_global_bytes: args.max_global_bytes,
        max_flows: args.max_flows,
        idle_timeout_secs: 300,
        server_port_hint: args.port,
    });
    let mut mb_decoders: HashMap<(String, FlowDirection), ModbusStreamDecoder> = HashMap::new();
    let mut opc_decoders: HashMap<(String, FlowDirection), OpcUaStreamDecoder> = HashMap::new();
    let mut flow_proto: HashMap<String, DetectedProtocol> = HashMap::new();
    let mut flow_events: Vec<FlowEvent> = Vec::new();
    let mut frame_events: Vec<FrameEvent> = Vec::new();
    let mut packets_read = 0u64;
    let mut last_ts = Timestamp::new(0, 0);

    let stdout = io::stdout();
    let mut out_writer = BufWriter::new(stdout.lock());

    let mut handle_raw_packet = |ts: Timestamp,
                                 linktype: i32,
                                 data: &[u8],
                                 engine: &mut PilotEngine| {
        last_ts = ts;
        let Ok(Some(seg)) = parse_tcp_packet(linktype, data) else {
            return;
        };
        if let Some(mac) = seg.src_mac {
            engine.observe_mac(seg.src_ip, &format_mac(mac), ts);
        }
        if let Some(mac) = seg.dst_mac {
            engine.observe_mac(seg.dst_ip, &format_mac(mac), ts);
        }

        let proto_hint = detect_tcp_protocol_hint(seg.payload, seg.src_port, seg.dst_port);
        if !matches!(
            proto_hint,
            Some(DetectedProtocol::ModbusTcp | DetectedProtocol::OpcUa)
        ) {
            return;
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
                sensor: &args.sensor,
                zone: &args.zone,
                flow_id: &fe.flow_id,
                src: fe.endpoints.src,
                dst: fe.endpoints.dst,
            };

            match (&fe.event, active_proto) {
                (StreamEvent::Data(bytes), DetectedProtocol::ModbusTcp) => {
                    let dec = mb_decoders
                        .entry(key)
                        .or_insert_with(|| ModbusStreamDecoder::new(mb_dir, args.max_flow_bytes));
                    frame_events.clear();
                    dec.push(bytes, &mut frame_events);
                    for fr in frame_events.drain(..) {
                        let ev = SecurityEvent::from_modbus_frame(&ctx, fr);
                        let res = engine.process_event(ev);
                        for a in &res.alerts {
                            emit_alert(
                                a,
                                args.pretty,
                                &mut out_writer,
                                &mut file_sink,
                                &mut syslog,
                            );
                        }
                    }
                }
                (StreamEvent::Data(bytes), DetectedProtocol::OpcUa) => {
                    let dec = opc_decoders
                        .entry(key)
                        .or_insert_with(|| OpcUaStreamDecoder::new(args.max_flow_bytes));
                    dec.push_and_drain(bytes, |res| {
                        if let Ok(chunk) = res {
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
                            for a in &out.alerts {
                                emit_alert(
                                    a,
                                    args.pretty,
                                    &mut out_writer,
                                    &mut file_sink,
                                    &mut syslog,
                                );
                            }
                        }
                    });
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
                    for a in &res.alerts {
                        emit_alert(a, args.pretty, &mut out_writer, &mut file_sink, &mut syslog);
                    }
                }
                (StreamEvent::Closed, _) => {
                    if let Some(mut dec) = mb_decoders.remove(&key) {
                        frame_events.clear();
                        dec.finish(&mut frame_events);
                        for fr in frame_events.drain(..) {
                            let ev = SecurityEvent::from_modbus_frame(&ctx, fr);
                            let res = engine.process_event(ev);
                            for a in &res.alerts {
                                emit_alert(
                                    a,
                                    args.pretty,
                                    &mut out_writer,
                                    &mut file_sink,
                                    &mut syslog,
                                );
                            }
                        }
                    }
                    opc_decoders.remove(&key);
                }
                _ => {}
            }
        }
    };

    if let Some(pcap_path) = &args.pcap {
        let flow_cfg = FlowConfig {
            max_bytes_per_flow: args.max_flow_bytes,
            max_global_bytes: args.max_global_bytes,
            max_flows: args.max_flows,
            idle_timeout_secs: 300,
            server_port_hint: args.port,
        };
        let stats = run_pilot_pcap(
            pcap_path,
            bpf_filter.as_deref(),
            flow_cfg,
            &mut engine,
            |a| {
                emit_alert(
                    &a,
                    args.pretty,
                    &mut out_writer,
                    &mut file_sink,
                    &mut syslog,
                )
            },
        )
        .unwrap_or_else(|e| {
            eprintln!("error: {e}");
            process::exit(1);
        });
        packets_read = stats.packets_read;
        last_ts = Timestamp::new(stats.last_ts_secs, 0);
    } else if let Some(iface) = &args.interface {
        let mut live_cfg = LiveCaptureConfig::new(iface);
        live_cfg.bpf_filter = bpf_filter;
        let mut reader = LivePcapReader::open(&live_cfg).unwrap_or_else(|e| {
            eprintln!("error: {e}");
            process::exit(1);
        });
        while !stop.load(Ordering::Relaxed) {
            match reader.next_packet() {
                Ok(Some(pkt)) => {
                    packets_read += 1;
                    let ts = Timestamp::from_secs_micros(pkt.ts_secs, pkt.ts_micros);
                    handle_raw_packet(ts, pkt.linktype, pkt.data, &mut engine);
                }
                Ok(None) => {}
                Err(e) => {
                    eprintln!("live read error: {e}");
                    break;
                }
            }
        }
    }

    let _ = out_writer.flush();

    if let Some(out_path) = &args.learn_baseline_out
        && let Some(zb) = engine.finalize_learned_baseline("v1.0.0-learned", 2)
        && let Ok(yaml) = zb.to_yaml()
    {
        let _ = fs::write(out_path, yaml);
    }

    if let Some(inv_path) = &args.inventory_out {
        let payload = serde_json::json!({
            "observed_assets": engine.inventory().assets(),
            "reconciliation_diff": engine.reconcile_inventory(),
        });
        if let Ok(json) = serde_json::to_string_pretty(&payload) {
            let _ = fs::write(inv_path, json);
        }
    }

    let hb = engine.build_heartbeat(
        last_ts.secs,
        0,
        ot_capture::CaptureDropStats::default(),
        table.stats().active_flows,
        table.stats().current_buffered_bytes,
    );
    eprintln!(
        "pilot_summary packets={} events={} alerts={} dedup_suppressed={} conduit_violations={} observed_assets={} avg_mb_latency_ms={:.2} ntp_auth={} shadow={}",
        packets_read,
        engine.total_events,
        engine.total_alerts_emitted,
        engine.deduplicated_count(),
        engine.total_conduit_violations,
        engine.inventory().assets().len(),
        engine.correlator().avg_latency_ms(),
        hb.ntp_authenticated,
        args.shadow,
    );
}
