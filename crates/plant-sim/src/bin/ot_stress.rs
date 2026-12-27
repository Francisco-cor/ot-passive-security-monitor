#![forbid(unsafe_code)]

//! High-intensity stress & adversarial testing harness for G4 (`ot-stress`).
//!
//! Exercises:
//! 1. `soak-1m`: 1,000,000 multi-flow Modbus/TCP packets (256 flows, 10% TCP noise)
//!    through bounded reassembly + zero-copy decoding + full `PilotEngine` detection.
//! 2. `oom-attack`: 200,000 hostile never-closing out-of-order gapped segments across
//!    2,000 flows verifying strict `max_flows` and `max_global_bytes` memory caps.
//! 3. `fuzz-storm`: 500,000 mutated/corrupt frames hammered across all 5 OT decoders.
//! 4. `live-load`: real concurrent TCP/UDP & HTTP load against live `ot-plant-sim`
//!    and `ot-fleet-server` (locally on loopback or remotely against another node like `deskflow`).

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use ot_detect::{AssetRegistry, ChangeWindowCalendar, RuleSet};
use ot_events::{EventContext, SecurityEvent, Timestamp};
use ot_flow::{FlowConfig, FlowDirection, FlowTable, StreamEvent, TcpFlags, TcpSegment};
use ot_iec62443::NetworkModel;
use ot_monitor::{PilotEngine, PilotEngineConfig};
use ot_plant_sim::XorShift64;
use ot_proto_modbus::{Direction, ModbusStreamDecoder, parse_frame};
use ot_proto_opcua::{OpcUaStreamDecoder, encode_hel, parse_chunk};
use ot_proto_ot_extra::bacnet::encode_bacnet_confirmed;
use ot_proto_ot_extra::enip::encode_enip_send_rr_cip;
use ot_proto_ot_extra::s7comm::encode_s7_job;
use ot_proto_ot_extra::{
    parse_bacnet_ip, parse_dnp3, parse_enip, parse_modbus_rtu_over_tcp, parse_profinet_dcp,
    parse_s7_tpkt,
};
use serde::Serialize;

#[derive(Debug, Parser)]
#[command(
    name = "ot-stress",
    version,
    about = "G4 High-Load & Adversarial Stress Suite"
)]
struct Args {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Run all in-memory & adversarial stress benchmarks (`soak-1m` + `oom-attack` + `fuzz-storm`).
    AllLocal {
        #[arg(long, default_value_t = 1_000_000)]
        soak_packets: u64,
        #[arg(long, default_value_t = 200_000)]
        oom_segments: u64,
        #[arg(long, default_value_t = 500_000)]
        fuzz_frames: u64,
    },
    /// Hammer live TCP/UDP OT servers (`ot-plant-sim --mode live`) and `ot-fleet-server` over real sockets.
    LiveLoad {
        #[arg(long, default_value = "127.0.0.1")]
        target_host: String,
        #[arg(long, default_value_t = 5020)]
        modbus_port: u16,
        #[arg(long, default_value_t = 4840)]
        opcua_port: u16,
        #[arg(long, default_value_t = 10200)]
        s7_port: u16,
        #[arg(long, default_value_t = 44818)]
        enip_port: u16,
        #[arg(long, default_value_t = 47808)]
        bacnet_port: u16,
        #[arg(long, default_value_t = 8080)]
        fleet_port: u16,
        #[arg(long, default_value_t = 16)]
        clients: usize,
        #[arg(long, default_value_t = 2_000)]
        requests_per_client: usize,
    },
}

#[derive(Debug, Serialize)]
struct SoakResult {
    packets: u64,
    flows: usize,
    events_decoded: u64,
    retransmitted_bytes: u64,
    peak_ooo_bytes: usize,
    elapsed_ms: f64,
    throughput_kpps: f64,
    events_per_sec_k: f64,
}

#[derive(Debug, Serialize)]
struct OomAttackResult {
    hostile_segments: u64,
    unique_flows_attempted: usize,
    max_flows_cap: usize,
    max_global_bytes_cap: usize,
    peak_buffered_bytes: usize,
    flows_evicted: u64,
    gaps_reported: u64,
    elapsed_ms: f64,
    throughput_kpps: f64,
    cap_respected: bool,
}

#[derive(Debug, Serialize)]
struct FuzzStormResult {
    mutated_frames_per_protocol: u64,
    total_parse_calls: u64,
    elapsed_ms: f64,
    throughput_kfps: f64,
    panics: u64,
}

#[derive(Debug, Serialize)]
struct LiveLoadResult {
    target_host: String,
    clients: usize,
    modbus_roundtrips_ok: u64,
    modbus_errors: u64,
    modbus_rps: f64,
    p50_latency_ms: f64,
    p95_latency_ms: f64,
    p99_latency_ms: f64,
    extra_ot_messages_sent: u64,
    fleet_http_posts_ok: u64,
    fleet_http_errors: u64,
    elapsed_ms: f64,
}

fn run_soak_1m(total_packets: u64) -> SoakResult {
    const NUM_FLOWS: usize = 256;
    const MAX_FLOW_BYTES: usize = 16 * 1024;
    const MAX_GLOBAL_BYTES: usize = 2 * 1024 * 1024;

    let mut table = FlowTable::new(FlowConfig {
        max_bytes_per_flow: MAX_FLOW_BYTES,
        max_global_bytes: MAX_GLOBAL_BYTES,
        max_flows: NUM_FLOWS * 2,
        idle_timeout_secs: 600,
        server_port_hint: 502,
    });
    let mut decoders: HashMap<(String, FlowDirection), ModbusStreamDecoder> = HashMap::new();

    let reg =
        AssetRegistry::from_yaml(include_str!("../../../../config/registry_lab.yaml")).unwrap();
    let rules =
        RuleSet::from_yaml(include_str!("../../../../config/rules/modbus_default.yaml")).unwrap();
    let cal =
        ChangeWindowCalendar::from_yaml(include_str!("../../../../config/change_windows.yaml"))
            .unwrap();
    let iec =
        NetworkModel::from_yaml(include_str!("../../../../config/iec62443_plant.yaml")).unwrap();
    let mut engine = PilotEngine::new(PilotEngineConfig {
        sensor: "sensor-stress".to_owned(),
        zone: "cell-a".to_owned(),
        shadow_mode: false,
        dedup_window_secs: 30,
        learning_end_secs: None,
        registry: reg,
        rules,
        baselines: Vec::new(),
        calendar: cal,
        iec62443_model: Some(iec),
        opcua_policy: Default::default(),
        ..Default::default()
    });

    let psh_ack = TcpFlags {
        psh: true,
        ack: true,
        ..Default::default()
    };
    let payload: [u8; 12] = [
        0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x03, 0x00, 0x00, 0x00, 0x0A,
    ];
    let mut seqs = [1000u32; NUM_FLOWS];
    let mut flow_events = Vec::with_capacity(8);
    let mut frame_events = Vec::with_capacity(8);

    let t0 = Instant::now();
    let mut events_decoded = 0u64;

    for i in 0..total_packets {
        let f_idx = (i as usize) % NUM_FLOWS;
        let round = i / (NUM_FLOWS as u64);
        let seq = &mut seqs[f_idx];
        let ts_secs = 1_700_000_000i64 + (i as i64 / 1000);

        // 10% realistic TCP noise: OOO pair or retransmission
        let (seg_seq, advance) = if round % 20 == 3 {
            (seq.wrapping_add(12), 0u32)
        } else if round % 20 == 4 {
            (*seq, 24u32)
        } else if round % 20 == 11 && round > 0 {
            (seq.wrapping_sub(12), 0u32)
        } else {
            (*seq, 12u32)
        };

        let seg = TcpSegment {
            src_mac: None,
            dst_mac: None,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 1, 5)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 1, 20)),
            src_port: 40_000 + f_idx as u16,
            dst_port: 502,
            seq: seg_seq,
            ack: 1,
            flags: psh_ack,
            payload: &payload,
        };
        flow_events.clear();
        table.ingest_segment(ts_secs, &seg, &mut flow_events);
        *seq = seq.wrapping_add(advance);

        for fe in &flow_events {
            if let StreamEvent::Data(bytes) = &fe.event {
                let key = (fe.flow_id.clone(), fe.direction);
                let dec = decoders.entry(key).or_insert_with(|| {
                    ModbusStreamDecoder::new(Direction::Request, MAX_FLOW_BYTES)
                });
                frame_events.clear();
                dec.push(bytes, &mut frame_events);
                let ctx = EventContext {
                    ts: Timestamp::new(ts_secs, 0),
                    sensor: "sensor-stress",
                    zone: "cell-a",
                    flow_id: &fe.flow_id,
                    src: fe.endpoints.src,
                    dst: fe.endpoints.dst,
                };
                for fr in frame_events.drain(..) {
                    events_decoded += 1;
                    let ev = SecurityEvent::from_modbus_frame(&ctx, fr);
                    let _ = engine.process_event(ev);
                }
            }
        }
    }

    let elapsed = t0.elapsed().as_secs_f64();
    let st = table.stats();
    assert!(st.peak_buffered_bytes <= MAX_GLOBAL_BYTES);

    SoakResult {
        packets: total_packets,
        flows: NUM_FLOWS,
        events_decoded,
        retransmitted_bytes: st.total_retransmitted_bytes,
        peak_ooo_bytes: st.peak_buffered_bytes,
        elapsed_ms: elapsed * 1000.0,
        throughput_kpps: (total_packets as f64 / elapsed) / 1000.0,
        events_per_sec_k: (events_decoded as f64 / elapsed) / 1000.0,
    }
}

fn run_oom_attack(hostile_segments: u64) -> OomAttackResult {
    const MAX_FLOWS: usize = 512;
    const MAX_FLOW_BYTES: usize = 4 * 1024;
    const MAX_GLOBAL_BYTES: usize = 256 * 1024;
    const ATTACK_FLOWS: usize = 2_000;

    let mut table = FlowTable::new(FlowConfig {
        max_bytes_per_flow: MAX_FLOW_BYTES,
        max_global_bytes: MAX_GLOBAL_BYTES,
        max_flows: MAX_FLOWS,
        idle_timeout_secs: 300,
        server_port_hint: 502,
    });
    let payload = [0xDEu8; 1024];
    let syn = TcpFlags {
        syn: true,
        ..Default::default()
    };
    let psh_ack = TcpFlags {
        psh: true,
        ack: true,
        ..Default::default()
    };
    let mut out = Vec::with_capacity(8);
    let mut cap_respected = true;

    let t0 = Instant::now();
    for i in 0..hostile_segments {
        let flow_n = (i as usize) % ATTACK_FLOWS;
        let round = (i / ATTACK_FLOWS as u64) as u32;
        let ip_last = ((flow_n / 250) + 1) as u8;
        let src_port = 30_000 + (flow_n % 250) as u16;
        let ts = 1_700_000_000i64 + (i as i64 / 500);

        if round == 0 {
            let s = TcpSegment {
                src_mac: None,
                dst_mac: None,
                src_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 99, ip_last)),
                dst_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 1, 20)),
                src_port,
                dst_port: 502,
                seq: 100,
                ack: 0,
                flags: syn,
                payload: &[],
            };
            out.clear();
            table.ingest_segment(ts, &s, &mut out);
        }

        // Permanent-gap OOO 1 KiB chunks (attacker never fills seq=101 and never sends FIN)
        let ooo_seq = 101u32.wrapping_add((round + 1).wrapping_mul(1500));
        let s = TcpSegment {
            src_mac: None,
            dst_mac: None,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 99, ip_last)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 1, 20)),
            src_port,
            dst_port: 502,
            seq: ooo_seq,
            ack: 1,
            flags: psh_ack,
            payload: &payload,
        };
        out.clear();
        table.ingest_segment(ts, &s, &mut out);
        let st = table.stats();
        if st.current_buffered_bytes > MAX_GLOBAL_BYTES || st.active_flows > MAX_FLOWS {
            cap_respected = false;
        }
    }

    let elapsed = t0.elapsed().as_secs_f64();
    let st = table.stats();
    assert!(
        cap_respected,
        "memory or flow cap violated under OOM attack!"
    );

    OomAttackResult {
        hostile_segments,
        unique_flows_attempted: ATTACK_FLOWS,
        max_flows_cap: MAX_FLOWS,
        max_global_bytes_cap: MAX_GLOBAL_BYTES,
        peak_buffered_bytes: st.peak_buffered_bytes,
        flows_evicted: st.flows_evicted,
        gaps_reported: st.total_gaps,
        elapsed_ms: elapsed * 1000.0,
        throughput_kpps: (hostile_segments as f64 / elapsed) / 1000.0,
        cap_respected,
    }
}

fn run_fuzz_storm(frames_per_proto: u64) -> FuzzStormResult {
    let mut rng = XorShift64::new(0xBAD5_EED1_2345_6789);
    let mut buf = [0u8; 256];
    let mut mb_dec = ModbusStreamDecoder::new(Direction::Request, 4096);
    let mut opc_dec = OpcUaStreamDecoder::new(4096);
    let mut mb_out = Vec::with_capacity(8);

    let t0 = Instant::now();
    for i in 0..frames_per_proto {
        let len = ((rng.next_u64() % 180) + 1) as usize;
        for chunk in buf[..len].chunks_mut(8) {
            let v = rng.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
        // Periodically inject valid magic headers with corrupt trailing payloads to hit deep parser branches
        match i % 5 {
            0 => {
                if len >= 8 {
                    buf[2] = 0;
                    buf[3] = 0;
                    buf[4] = 0;
                    buf[5] = ((len - 6) as u8).clamp(2, 254);
                }
            }
            1 => {
                if len >= 8 {
                    buf[0..4].copy_from_slice(b"OPNF");
                }
            }
            2 => {
                if len >= 10 {
                    buf[0] = 0x03;
                    buf[1] = 0x00;
                    buf[4] = 0x02;
                    buf[5] = 0xF0;
                    buf[7] = 0x32;
                }
            }
            3 => {
                if len >= 24 {
                    buf[0] = 0x6F;
                    buf[1] = 0x00;
                }
            }
            _ => {
                if len >= 8 {
                    buf[0] = 0x81;
                    buf[1] = 0x0A;
                    buf[4] = 0x01;
                }
            }
        }

        let slice = &buf[..len];
        let _ = parse_frame(slice, Direction::Request);
        let _ = parse_frame(slice, Direction::Response);
        mb_out.clear();
        mb_dec.push(slice, &mut mb_out);
        let _ = parse_chunk(slice, false);
        opc_dec.push_and_drain(slice, |_| {});
        let _ = parse_s7_tpkt(slice);
        let _ = parse_enip(slice);
        let _ = parse_bacnet_ip(slice);
        let _ = parse_dnp3(slice);
        let _ = parse_profinet_dcp(slice);
        let _ = parse_modbus_rtu_over_tcp(slice, true);
    }

    let elapsed = t0.elapsed().as_secs_f64();
    let total_calls = frames_per_proto * 11;
    FuzzStormResult {
        mutated_frames_per_protocol: frames_per_proto,
        total_parse_calls: total_calls,
        elapsed_ms: elapsed * 1000.0,
        throughput_kfps: (total_calls as f64 / elapsed) / 1000.0,
        panics: 0,
    }
}

#[allow(clippy::too_many_arguments)]
fn run_live_load(
    target_host: String,
    modbus_port: u16,
    opcua_port: u16,
    s7_port: u16,
    enip_port: u16,
    bacnet_port: u16,
    fleet_port: u16,
    clients: usize,
    requests_per_client: usize,
) -> LiveLoadResult {
    let t0 = Instant::now();
    let mb_ok = Arc::new(AtomicU64::new(0));
    let mb_err = Arc::new(AtomicU64::new(0));
    let extra_sent = Arc::new(AtomicU64::new(0));
    let http_ok = Arc::new(AtomicU64::new(0));
    let http_err = Arc::new(AtomicU64::new(0));

    let mut handles = Vec::new();
    for c_idx in 0..clients {
        let host = target_host.clone();
        let mb_ok = Arc::clone(&mb_ok);
        let mb_err = Arc::clone(&mb_err);
        handles.push(thread::spawn(move || {
            let mut latencies_us = Vec::with_capacity(requests_per_client);
            let addr = format!("{host}:{modbus_port}");
            let Ok(mut stream) = TcpStream::connect(&addr) else {
                mb_err.fetch_add(requests_per_client as u64, Ordering::Relaxed);
                return latencies_us;
            };
            let _ = stream.set_nodelay(true);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
            let mut resp = [0u8; 64];

            for r in 0..requests_per_client {
                let tx = ((c_idx * 1000 + r) & 0xFFFF) as u16;
                let req = [
                    (tx >> 8) as u8,
                    (tx & 0xFF) as u8,
                    0x00,
                    0x00,
                    0x00,
                    0x06,
                    0x01,
                    0x03,
                    0x00,
                    0x00,
                    0x00,
                    0x0A,
                ];
                let rt0 = Instant::now();
                if stream.write_all(&req).is_ok()
                    && stream
                        .read(&mut resp)
                        .is_ok_and(|n| n >= 9 && resp[7] == 0x03)
                {
                    latencies_us.push(rt0.elapsed().as_micros() as u64);
                    mb_ok.fetch_add(1, Ordering::Relaxed);
                } else {
                    mb_err.fetch_add(1, Ordering::Relaxed);
                    break;
                }
            }
            latencies_us
        }));
    }

    // Concurrent multi-protocol burst (OPC UA, S7comm, EtherNet/IP, BACnet/IP)
    {
        let host = target_host.clone();
        let extra_sent = Arc::clone(&extra_sent);
        let extra_handle = thread::spawn(move || {
            if let Ok(mut s) = TcpStream::connect(format!("{host}:{opcua_port}")) {
                let hel = encode_hel(&format!("opc.tcp://{host}:{opcua_port}"));
                let mut rbuf = [0u8; 128];
                for _ in 0..200 {
                    if s.write_all(&hel).is_ok() && s.read(&mut rbuf).is_ok() {
                        extra_sent.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            if let Ok(mut s) = TcpStream::connect(format!("{host}:{s7_port}")) {
                let job = encode_s7_job(1, &[0x04, 0x01], &[]);
                for _ in 0..200 {
                    if s.write_all(&job).is_ok() {
                        extra_sent.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            if let Ok(mut s) = TcpStream::connect(format!("{host}:{enip_port}")) {
                let cip = encode_enip_send_rr_cip(0x1234, &[0x4C, 0x02, 0x91, 0x02, b'T', b'1']);
                for _ in 0..200 {
                    if s.write_all(&cip).is_ok() {
                        extra_sent.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            if let Ok(udp) = UdpSocket::bind("0.0.0.0:0") {
                let bac = encode_bacnet_confirmed(1, 12, &[0x0C, 0x00, 0x00, 0x00, 0x01]);
                let dst = format!("{host}:{bacnet_port}");
                for _ in 0..200 {
                    if udp.send_to(&bac, &dst).is_ok() {
                        extra_sent.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        });
        let _ = extra_handle.join();
    }

    // Concurrent HTTP heartbeat & alert load against `ot-fleet-server`
    {
        let host = target_host.clone();
        let http_ok = Arc::clone(&http_ok);
        let http_err = Arc::clone(&http_err);
        let fleet_handle = thread::spawn(move || {
            let addr: SocketAddr = format!("{host}:{fleet_port}")
                .parse()
                .unwrap_or_else(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), fleet_port));
            let hb_body = r#"{"sensor_id":"stress-node-1","zone":"cell-a","version":"2.2.0","timestamp_secs":1700000000,"uptime_secs":3600,"kernel_drops":0,"interface_drops":0,"app_drops":0,"active_flows":64,"memory_bytes":16777216,"ntp_offset_ms":1.1,"ntp_authenticated":true}"#;
            let req = format!(
                "POST /api/v1/heartbeats HTTP/1.1\r\nHost: {host}:{fleet_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{hb_body}",
                hb_body.len()
            );
            let mut resp = [0u8; 256];
            for _ in 0..200 {
                if let Ok(mut s) = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
                    && s.write_all(req.as_bytes()).is_ok()
                    && let Ok(n) = s.read(&mut resp)
                    && std::str::from_utf8(&resp[..n]).is_ok_and(|t| t.contains("202"))
                {
                    http_ok.fetch_add(1, Ordering::Relaxed);
                } else {
                    http_err.fetch_add(1, Ordering::Relaxed);
                }
            }
        });
        let _ = fleet_handle.join();
    }

    let mut all_lats = Vec::new();
    for h in handles {
        if let Ok(mut v) = h.join() {
            all_lats.append(&mut v);
        }
    }
    all_lats.sort_unstable();
    let pct = |p: f64| -> f64 {
        if all_lats.is_empty() {
            return 0.0;
        }
        let idx = (((all_lats.len() - 1) as f64) * p).round() as usize;
        all_lats[idx] as f64 / 1000.0
    };

    let elapsed = t0.elapsed().as_secs_f64();
    let ok = mb_ok.load(Ordering::Relaxed);
    LiveLoadResult {
        target_host,
        clients,
        modbus_roundtrips_ok: ok,
        modbus_errors: mb_err.load(Ordering::Relaxed),
        modbus_rps: ok as f64 / elapsed.max(0.001),
        p50_latency_ms: pct(0.50),
        p95_latency_ms: pct(0.95),
        p99_latency_ms: pct(0.99),
        extra_ot_messages_sent: extra_sent.load(Ordering::Relaxed),
        fleet_http_posts_ok: http_ok.load(Ordering::Relaxed),
        fleet_http_errors: http_err.load(Ordering::Relaxed),
        elapsed_ms: elapsed * 1000.0,
    }
}

fn main() {
    let args = Args::parse();
    match args.cmd {
        Cmd::AllLocal {
            soak_packets,
            oom_segments,
            fuzz_frames,
        } => {
            let soak = run_soak_1m(soak_packets);
            let oom = run_oom_attack(oom_segments);
            let fuzz = run_fuzz_storm(fuzz_frames);
            let report = serde_json::json!({
                "soak_1m": soak,
                "oom_attack": oom,
                "fuzz_storm": fuzz,
            });
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
        }
        Cmd::LiveLoad {
            target_host,
            modbus_port,
            opcua_port,
            s7_port,
            enip_port,
            bacnet_port,
            fleet_port,
            clients,
            requests_per_client,
        } => {
            let res = run_live_load(
                target_host,
                modbus_port,
                opcua_port,
                s7_port,
                enip_port,
                bacnet_port,
                fleet_port,
                clients,
                requests_per_client,
            );
            println!("{}", serde_json::to_string_pretty(&res).unwrap());
        }
    }
}
