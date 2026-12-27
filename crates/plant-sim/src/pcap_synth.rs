//! Deterministic pure-Rust `.pcap` + `truth.jsonl` synthesizer for the emulated plant.
//!
//! Produces realistic Ethernet (ICS vendor MAC OUIs) + IPv4 + TCP/UDP wire traffic
//! including real per-flow sequence tracking, PDU segmentation, multi-PDU coalescing,
//! retransmissions, out-of-order segments, and controlled SPAN gaps.

use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::net::Ipv4Addr;
use std::path::Path;

use ot_proto_opcua::{
    build_minimal_x509_der, encode_ack, encode_clo, encode_hel, encode_msg_cleartext, encode_opn,
};
use ot_proto_ot_extra::bacnet::{
    encode_bacnet_confirmed, encode_bacnet_register_foreign_device, encode_bacnet_write_bdt,
    encode_bacnet_write_property,
};
use ot_proto_ot_extra::enip::encode_enip_send_rr_cip;
use ot_proto_ot_extra::s7comm::encode_s7_job;
use ot_proto_ot_extra::{
    PROFINET_DCP_HELLO_MAC, PROFINET_DCP_IDENTIFY_MAC, PROFINET_ETHERTYPE, encode_dnp3_request,
    encode_dnp3_response, encode_modbus_rtu, encode_profinet_dcp,
};

use crate::physics::{PlantState, XorShift64};
use crate::scenarios::{IncidentKind, PlantTimeline, TruthRecord};

const FLAG_FIN: u8 = 0x01;
const FLAG_SYN: u8 = 0x02;
const FLAG_PSH: u8 = 0x08;
const FLAG_ACK: u8 = 0x10;

// Realistic ICS hardware MAC OUIs
const MAC_G3_GW: [u8; 6] = [0xB8, 0x27, 0xEB, 0x10, 0x01, 0x05]; // Raspberry Pi Trading
const MAC_ENG_WS: [u8; 6] = [0x00, 0x90, 0xE8, 0x10, 0x01, 0x10]; // Moxa / Industrial WS
const MAC_PLC1_MODBUS: [u8; 6] = [0x00, 0x0E, 0x8C, 0x10, 0x01, 0x20]; // Siemens AG
const MAC_PLC2_S7: [u8; 6] = [0x00, 0x1B, 0x1B, 0x10, 0x01, 0x21]; // Siemens AG
const MAC_PLC3_ENIP: [u8; 6] = [0x00, 0x00, 0xBC, 0x10, 0x01, 0x22]; // Rockwell Automation
const MAC_BMS_BACNET: [u8; 6] = [0x00, 0x00, 0x54, 0x10, 0x01, 0x23]; // Schneider Electric
const MAC_OPCUA_SRV: [u8; 6] = [0x00, 0x24, 0x59, 0x10, 0x01, 0x30]; // ABB
const MAC_OFFICE: [u8; 6] = [0xAA, 0xBB, 0xCC, 0x99, 0x00, 0x50];
const MAC_SCANNER: [u8; 6] = [0xAA, 0xBB, 0xCC, 0x99, 0x00, 0x60];
const MAC_CONTRACTOR: [u8; 6] = [0x00, 0x50, 0x56, 0xAA, 0xBB, 0x99]; // Shadow contractor laptop in Cell A
const MAC_PIPEDREAM: [u8; 6] = [0xDE, 0xAD, 0xBE, 0xEF, 0x10, 0x45]; // Modular ICS toolkit host

const IP_G3_GW: Ipv4Addr = Ipv4Addr::new(10, 10, 1, 5);
const IP_ENG_WS: Ipv4Addr = Ipv4Addr::new(10, 10, 1, 10);
const IP_PLC1: Ipv4Addr = Ipv4Addr::new(10, 10, 1, 20);
const IP_PLC2: Ipv4Addr = Ipv4Addr::new(10, 10, 1, 21);
const IP_PLC3: Ipv4Addr = Ipv4Addr::new(10, 10, 1, 22);
const IP_BMS: Ipv4Addr = Ipv4Addr::new(10, 10, 1, 23);
const IP_OPCUA: Ipv4Addr = Ipv4Addr::new(10, 10, 1, 30);
const IP_CONTRACTOR: Ipv4Addr = Ipv4Addr::new(10, 10, 1, 99);
const IP_OFFICE: Ipv4Addr = Ipv4Addr::new(10, 10, 99, 50);
const IP_SCANNER: Ipv4Addr = Ipv4Addr::new(10, 10, 99, 60);
const IP_PIPEDREAM: Ipv4Addr = Ipv4Addr::new(10, 10, 99, 77);

/// Summary returned after synthesizing a full plant simulation `.pcap`.
#[derive(Debug, Clone)]
pub struct SynthSummary {
    pub packets_written: u64,
    pub normal_polls: u64,
    pub tcp_noise_events: u64,
    pub truth_records: Vec<TruthRecord>,
    pub final_state: PlantState,
}

struct PcapWriter {
    w: BufWriter<File>,
    packets: u64,
}

impl PcapWriter {
    fn create(path: impl AsRef<Path>) -> io::Result<Self> {
        if let Some(parent) = path.as_ref().parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let mut w = BufWriter::new(File::create(path)?);
        // Little-endian microsecond PCAP global header, Ethernet DLT_EN10MB (1)
        w.write_all(&0xA1B2_C3D4u32.to_le_bytes())?;
        w.write_all(&2u16.to_le_bytes())?;
        w.write_all(&4u16.to_le_bytes())?;
        w.write_all(&0i32.to_le_bytes())?;
        w.write_all(&0u32.to_le_bytes())?;
        w.write_all(&65_535u32.to_le_bytes())?;
        w.write_all(&1u32.to_le_bytes())?;
        Ok(Self { w, packets: 0 })
    }

    fn write_packet(&mut self, ts_secs: i64, ts_usec: u32, frame: &[u8]) -> io::Result<()> {
        let len = frame.len() as u32;
        self.w.write_all(&(ts_secs as u32).to_le_bytes())?;
        self.w.write_all(&ts_usec.to_le_bytes())?;
        self.w.write_all(&len.to_le_bytes())?;
        self.w.write_all(&len.to_le_bytes())?;
        self.w.write_all(frame)?;
        self.packets += 1;
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.w.flush()
    }
}

struct TcpSimFlow {
    c_mac: [u8; 6],
    s_mac: [u8; 6],
    c_ip: Ipv4Addr,
    c_port: u16,
    s_ip: Ipv4Addr,
    s_port: u16,
    c_seq: u32,
    s_seq: u32,
}

impl TcpSimFlow {
    #[allow(clippy::too_many_arguments)]
    fn open(
        pcap: &mut PcapWriter,
        ts: i64,
        usec: u32,
        c_mac: [u8; 6],
        s_mac: [u8; 6],
        c_ip: Ipv4Addr,
        c_port: u16,
        s_ip: Ipv4Addr,
        s_port: u16,
        init_seq: u32,
    ) -> io::Result<Self> {
        let syn = eth_ipv4_tcp(
            c_mac,
            s_mac,
            c_ip,
            c_port,
            s_ip,
            s_port,
            init_seq,
            0,
            FLAG_SYN,
            &[],
        );
        pcap.write_packet(ts, usec, &syn)?;
        let syn_ack = eth_ipv4_tcp(
            s_mac,
            c_mac,
            s_ip,
            s_port,
            c_ip,
            c_port,
            init_seq.wrapping_add(10_000),
            init_seq.wrapping_add(1),
            FLAG_SYN | FLAG_ACK,
            &[],
        );
        pcap.write_packet(ts, usec + 500, &syn_ack)?;
        Ok(Self {
            c_mac,
            s_mac,
            c_ip,
            c_port,
            s_ip,
            s_port,
            c_seq: init_seq.wrapping_add(1),
            s_seq: init_seq.wrapping_add(10_001),
        })
    }

    fn c2s(&mut self, pcap: &mut PcapWriter, ts: i64, usec: u32, payload: &[u8]) -> io::Result<()> {
        let pkt = eth_ipv4_tcp(
            self.c_mac,
            self.s_mac,
            self.c_ip,
            self.c_port,
            self.s_ip,
            self.s_port,
            self.c_seq,
            self.s_seq,
            FLAG_PSH | FLAG_ACK,
            payload,
        );
        pcap.write_packet(ts, usec, &pkt)?;
        self.c_seq = self.c_seq.wrapping_add(payload.len() as u32);
        Ok(())
    }

    fn s2c(&mut self, pcap: &mut PcapWriter, ts: i64, usec: u32, payload: &[u8]) -> io::Result<()> {
        let pkt = eth_ipv4_tcp(
            self.s_mac,
            self.c_mac,
            self.s_ip,
            self.s_port,
            self.c_ip,
            self.c_port,
            self.s_seq,
            self.c_seq,
            FLAG_PSH | FLAG_ACK,
            payload,
        );
        pcap.write_packet(ts, usec, &pkt)?;
        self.s_seq = self.s_seq.wrapping_add(payload.len() as u32);
        Ok(())
    }

    /// Send a client payload split across 2 TCP segments, optionally reversed (OOO) or retransmitted.
    fn c2s_noisy(
        &mut self,
        pcap: &mut PcapWriter,
        ts: i64,
        usec: u32,
        payload: &[u8],
        mode: u8,
    ) -> io::Result<()> {
        if payload.len() < 6 {
            return self.c2s(pcap, ts, usec, payload);
        }
        let split = payload.len() / 2;
        let first = &payload[..split];
        let second = &payload[split..];
        let seq1 = self.c_seq;
        let seq2 = self.c_seq.wrapping_add(split as u32);

        match mode % 3 {
            0 => {
                // Split across 2 segments in order
                let p1 = eth_ipv4_tcp(
                    self.c_mac,
                    self.s_mac,
                    self.c_ip,
                    self.c_port,
                    self.s_ip,
                    self.s_port,
                    seq1,
                    self.s_seq,
                    FLAG_PSH | FLAG_ACK,
                    first,
                );
                let p2 = eth_ipv4_tcp(
                    self.c_mac,
                    self.s_mac,
                    self.c_ip,
                    self.c_port,
                    self.s_ip,
                    self.s_port,
                    seq2,
                    self.s_seq,
                    FLAG_PSH | FLAG_ACK,
                    second,
                );
                pcap.write_packet(ts, usec, &p1)?;
                pcap.write_packet(ts, usec + 200, &p2)?;
            }
            1 => {
                // Out-of-order: second arrives before first
                let p2 = eth_ipv4_tcp(
                    self.c_mac,
                    self.s_mac,
                    self.c_ip,
                    self.c_port,
                    self.s_ip,
                    self.s_port,
                    seq2,
                    self.s_seq,
                    FLAG_PSH | FLAG_ACK,
                    second,
                );
                let p1 = eth_ipv4_tcp(
                    self.c_mac,
                    self.s_mac,
                    self.c_ip,
                    self.c_port,
                    self.s_ip,
                    self.s_port,
                    seq1,
                    self.s_seq,
                    FLAG_PSH | FLAG_ACK,
                    first,
                );
                pcap.write_packet(ts, usec, &p2)?;
                pcap.write_packet(ts, usec + 300, &p1)?;
            }
            _ => {
                // Normal send + duplicate TCP retransmission
                let p = eth_ipv4_tcp(
                    self.c_mac,
                    self.s_mac,
                    self.c_ip,
                    self.c_port,
                    self.s_ip,
                    self.s_port,
                    seq1,
                    self.s_seq,
                    FLAG_PSH | FLAG_ACK,
                    payload,
                );
                pcap.write_packet(ts, usec, &p)?;
                pcap.write_packet(ts, usec + 400, &p)?;
            }
        }
        self.c_seq = self.c_seq.wrapping_add(payload.len() as u32);
        Ok(())
    }

    fn close(&mut self, pcap: &mut PcapWriter, ts: i64, usec: u32) -> io::Result<()> {
        let fin_c = eth_ipv4_tcp(
            self.c_mac,
            self.s_mac,
            self.c_ip,
            self.c_port,
            self.s_ip,
            self.s_port,
            self.c_seq,
            self.s_seq,
            FLAG_FIN | FLAG_ACK,
            &[],
        );
        let fin_s = eth_ipv4_tcp(
            self.s_mac,
            self.c_mac,
            self.s_ip,
            self.s_port,
            self.c_ip,
            self.c_port,
            self.s_seq,
            self.c_seq.wrapping_add(1),
            FLAG_FIN | FLAG_ACK,
            &[],
        );
        pcap.write_packet(ts, usec, &fin_c)?;
        pcap.write_packet(ts, usec + 500, &fin_s)?;
        Ok(())
    }
}

/// Synthesize a complete deterministic plant capture `.pcap` and companion `truth.jsonl`.
pub fn synthesize_plant_pcap(
    timeline: &PlantTimeline,
    seed: u64,
    pcap_out: impl AsRef<Path>,
    truth_out: impl AsRef<Path>,
) -> io::Result<SynthSummary> {
    let mut rng = XorShift64::new(seed);
    let mut state = PlantState::new(timeline.start_epoch_secs);
    let mut pcap = PcapWriter::create(pcap_out)?;

    let mut normal_polls = 0u64;
    let mut tcp_noise_events = 0u64;
    let mut truth_records = Vec::new();
    let mut tx_id = 1u16;
    let mut ephemeral_port = 42_000u16;
    let mut latency_spike_until: Option<i64> = None;
    let mut plc1_silent_until: Option<i64> = None;

    // Persistent normal G3 -> PLC-1 Modbus polling flow
    let mut g3_flow = TcpSimFlow::open(
        &mut pcap,
        timeline.start_epoch_secs,
        1_000,
        MAC_G3_GW,
        MAC_PLC1_MODBUS,
        IP_G3_GW,
        50_100,
        IP_PLC1,
        502,
        10_000,
    )?;

    // Persistent normal G3 -> OPC UA encrypted Basic256Sha256 channel (0 alerts!)
    let mut opc_good_flow = TcpSimFlow::open(
        &mut pcap,
        timeline.start_epoch_secs,
        5_000,
        MAC_G3_GW,
        MAC_OPCUA_SRV,
        IP_G3_GW,
        50_200,
        IP_OPCUA,
        4840,
        20_000,
    )?;
    opc_good_flow.c2s(
        &mut pcap,
        timeline.start_epoch_secs,
        6_000,
        &encode_hel("opc.tcp://10.10.1.30:4840"),
    )?;
    opc_good_flow.s2c(&mut pcap, timeline.start_epoch_secs, 7_000, &encode_ack())?;
    opc_good_flow.c2s(
        &mut pcap,
        timeline.start_epoch_secs,
        8_000,
        &encode_opn(
            1,
            "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256",
            Some(b"G3-APPROVED-CERT-V1"),
            None,
        ),
    )?;

    // Persistent Engineering WS -> PLC-1 flow (reads + scheduled maintenance writes)
    let mut eng_flow = TcpSimFlow::open(
        &mut pcap,
        timeline.start_epoch_secs + 1,
        1_000,
        MAC_ENG_WS,
        MAC_PLC1_MODBUS,
        IP_ENG_WS,
        50_300,
        IP_PLC1,
        502,
        30_000,
    )?;

    // Sort scheduled incidents by offset_secs
    let mut incidents = timeline.incidents.clone();
    incidents.sort_by_key(|i| i.offset_secs);
    let mut next_inc_idx = 0usize;

    let step = timeline.poll_interval_secs.max(1);
    let mut offset = 0i64;
    while offset < timeline.duration_secs {
        let ts = timeline.start_epoch_secs + offset;
        state.step(step, &mut rng);

        if let Some(until) = latency_spike_until
            && ts >= until
        {
            state.plc1_latency_ms = 2;
            latency_spike_until = None;
        }
        if let Some(until) = plc1_silent_until
            && ts >= until
        {
            plc1_silent_until = None;
        }

        // 1. Normal background G3 Modbus polling (FC 0x03 Read Holding Registers 0..10)
        tx_id = tx_id.wrapping_add(1).max(1);
        let req = mbap_frame(tx_id, 1, &[0x03, 0x00, 0x00, 0x00, 0x0A]);
        let regs = state.plc1_holding_registers();
        let mut resp_pdu = Vec::with_capacity(22);
        resp_pdu.push(0x03);
        resp_pdu.push(20);
        for r in regs {
            resp_pdu.extend_from_slice(&r.to_be_bytes());
        }
        let resp = mbap_frame(tx_id, 1, &resp_pdu);

        if rng.chance(timeline.tcp_noise_rate) {
            let mode = (rng.next_u64() % 3) as u8;
            g3_flow.c2s_noisy(&mut pcap, ts, 10_000, &req, mode)?;
            tcp_noise_events += 1;
        } else {
            g3_flow.c2s(&mut pcap, ts, 10_000, &req)?;
        }
        if plc1_silent_until.is_none() {
            let resp_delay_us = state.plc1_latency_ms.saturating_mul(1_000).min(900_000);
            g3_flow.s2c(&mut pcap, ts, 10_000 + resp_delay_us, &resp)?;
        }
        normal_polls += 1;

        // Every 60 polls (~15 min), Engineering WS performs a legitimate FC 0x03 read
        if normal_polls.is_multiple_of(60) {
            tx_id = tx_id.wrapping_add(1).max(1);
            let eng_rd = mbap_frame(tx_id, 1, &[0x03, 0x00, 0x00, 0x00, 0x05]);
            eng_flow.c2s(&mut pcap, ts, 50_000, &eng_rd)?;
        }

        // 2. Dispatch any scheduled incidents falling inside `[offset, offset + step)`
        while next_inc_idx < incidents.len() && incidents[next_inc_idx].offset_secs < offset + step
        {
            let inc = &incidents[next_inc_idx];
            let inc_ts = timeline.start_epoch_secs + inc.offset_secs;
            ephemeral_port = ephemeral_port.wrapping_add(1).max(40_000);

            match &inc.kind {
                IncidentKind::ApprovedMaintenanceWrite { register, value } => {
                    tx_id = tx_id.wrapping_add(1).max(1);
                    let pdu = [
                        0x06,
                        (register >> 8) as u8,
                        (*register & 0xFF) as u8,
                        (value >> 8) as u8,
                        (*value & 0xFF) as u8,
                    ];
                    let frame = mbap_frame(tx_id, 1, &pdu);
                    eng_flow.c2s(&mut pcap, inc_ts, 100_000, &frame)?;
                    eng_flow.s2c(&mut pcap, inc_ts, 102_000, &frame)?;
                    state.apply_plc1_register_write(*register, *value);
                }
                IncidentKind::PlcLatencySpike {
                    latency_ms,
                    duration_secs,
                } => {
                    state.plc1_latency_ms = *latency_ms;
                    latency_spike_until = Some(inc_ts + *duration_secs);
                }
                IncidentKind::AccidentalItScan { probe_count } => {
                    let mut scan_flow = TcpSimFlow::open(
                        &mut pcap,
                        inc_ts,
                        100_000,
                        MAC_SCANNER,
                        MAC_PLC1_MODBUS,
                        IP_SCANNER,
                        ephemeral_port,
                        IP_PLC1,
                        502,
                        50_000,
                    )?;
                    for i in 0..*probe_count {
                        tx_id = tx_id.wrapping_add(1).max(1);
                        let addr = 9000u16.wrapping_add(i);
                        let probe = mbap_frame(
                            tx_id,
                            1,
                            &[0x03, (addr >> 8) as u8, (addr & 0xFF) as u8, 0x00, 0x01],
                        );
                        let exc = mbap_frame(tx_id, 1, &[0x83, 0x02]);
                        scan_flow.c2s(&mut pcap, inc_ts, 110_000 + u32::from(i) * 5_000, &probe)?;
                        scan_flow.s2c(&mut pcap, inc_ts, 112_000 + u32::from(i) * 5_000, &exc)?;
                    }
                    scan_flow.close(&mut pcap, inc_ts + 1, 10_000)?;
                }
                IncidentKind::SpanPacketLossGap => {
                    let mut gap_flow = TcpSimFlow::open(
                        &mut pcap,
                        inc_ts,
                        100_000,
                        MAC_G3_GW,
                        MAC_PLC1_MODBUS,
                        IP_G3_GW,
                        ephemeral_port,
                        IP_PLC1,
                        502,
                        60_000,
                    )?;
                    // Skip 12 bytes to simulate a dropped packet at the SPAN switch, then send next PDU + FIN
                    gap_flow.c_seq = gap_flow.c_seq.wrapping_add(12);
                    tx_id = tx_id.wrapping_add(1).max(1);
                    let after = mbap_frame(tx_id, 1, &[0x03, 0x00, 0x00, 0x00, 0x01]);
                    gap_flow.c2s(&mut pcap, inc_ts, 105_000, &after)?;
                    gap_flow.close(&mut pcap, inc_ts, 110_000)?;
                }
                IncidentKind::TransientPlcBusyException => {
                    // Single isolated ServerDeviceBusy (0x06) response: below exception-burst threshold -> 0 alerts!
                    tx_id = tx_id.wrapping_add(1).max(1);
                    let req = mbap_frame(tx_id, 1, &[0x03, 0x00, 0x00, 0x00, 0x0A]);
                    let busy = mbap_frame(tx_id, 1, &[0x83, 0x06]);
                    g3_flow.c2s(&mut pcap, inc_ts, 100_000, &req)?;
                    g3_flow.s2c(&mut pcap, inc_ts, 105_000, &busy)?;
                }
                IncidentKind::HmiRetryStorm { packet_count } => {
                    for i in 0..*packet_count {
                        tx_id = tx_id.wrapping_add(1).max(1);
                        let req = mbap_frame(tx_id, 1, &[0x03, 0x00, 0x00, 0x00, 0x05]);
                        let delta_s = i64::from(i / 35);
                        let delta_us = u32::from(i % 35) * 10_000;
                        eng_flow.c2s(&mut pcap, inc_ts + delta_s, 180_000 + delta_us, &req)?;
                    }
                }
                IncidentKind::BacnetWhoIsDiscovery => {
                    // Unconfirmed-Request (0x10), Who-Is (0x08) over BACnet/IP UDP 47808
                    let who_is = [0x81u8, 0x0B, 0x00, 0x08, 0x01, 0x00, 0x10, 0x08];
                    let p = eth_ipv4_udp(
                        MAC_OFFICE,
                        MAC_BMS_BACNET,
                        IP_OFFICE,
                        47808,
                        IP_BMS,
                        47808,
                        &who_is,
                    );
                    pcap.write_packet(inc_ts, 100_000, &p)?;
                }
                IncidentKind::ModbusDiscoveryFc43 => {
                    tx_id = tx_id.wrapping_add(1).max(1);
                    let mei = mbap_frame(tx_id, 1, &[0x2B, 0x0E, 0x01, 0x00]);
                    eng_flow.c2s(&mut pcap, inc_ts, 120_000, &mei)?;
                }
                IncidentKind::UnauthorizedModbusWrite { register, value } => {
                    let mut atk = TcpSimFlow::open(
                        &mut pcap,
                        inc_ts,
                        100_000,
                        MAC_OFFICE,
                        MAC_PLC1_MODBUS,
                        IP_OFFICE,
                        ephemeral_port,
                        IP_PLC1,
                        502,
                        70_000,
                    )?;
                    tx_id = tx_id.wrapping_add(1).max(1);
                    let wr = mbap_frame(
                        tx_id,
                        1,
                        &[
                            0x06,
                            (register >> 8) as u8,
                            (*register & 0xFF) as u8,
                            (value >> 8) as u8,
                            (*value & 0xFF) as u8,
                        ],
                    );
                    atk.c2s(&mut pcap, inc_ts, 105_000, &wr)?;
                    atk.close(&mut pcap, inc_ts, 110_000)?;
                    state.apply_plc1_register_write(*register, *value);
                    // Step 10 seconds so physics visibly reflects the over-pressure alarm
                    state.step(10, &mut rng);
                }
                IncidentKind::WriteOutsideChangeWindow { register, value } => {
                    tx_id = tx_id.wrapping_add(1).max(1);
                    let wr = mbap_frame(
                        tx_id,
                        1,
                        &[
                            0x06,
                            (register >> 8) as u8,
                            (*register & 0xFF) as u8,
                            (value >> 8) as u8,
                            (*value & 0xFF) as u8,
                        ],
                    );
                    eng_flow.c2s(&mut pcap, inc_ts, 130_000, &wr)?;
                    state.apply_plc1_register_write(*register, *value);
                }
                IncidentKind::G3GatewayCompromiseWrite { register, value } => {
                    tx_id = tx_id.wrapping_add(1).max(1);
                    let wr = mbap_frame(
                        tx_id,
                        1,
                        &[
                            0x06,
                            (register >> 8) as u8,
                            (*register & 0xFF) as u8,
                            (value >> 8) as u8,
                            (*value & 0xFF) as u8,
                        ],
                    );
                    g3_flow.c2s(&mut pcap, inc_ts, 140_000, &wr)?;
                    state.apply_plc1_register_write(*register, *value);
                }
                IncidentKind::ModbusRemoteRestartFc08 => {
                    tx_id = tx_id.wrapping_add(1).max(1);
                    let rst = mbap_frame(tx_id, 1, &[0x08, 0x00, 0x01, 0xFF, 0x00]);
                    eng_flow.c2s(&mut pcap, inc_ts, 150_000, &rst)?;
                    state.plc1_running = false;
                    state.refresh_alarms();
                }
                IncidentKind::ModbusFloodDos { packet_count } => {
                    for i in 0..*packet_count {
                        tx_id = tx_id.wrapping_add(1).max(1);
                        let req = mbap_frame(tx_id, 1, &[0x03, 0x00, 0x00, 0x00, 0x0A]);
                        let delta_s = i64::from(i / 35);
                        let delta_us = u32::from(i % 35) * 10_000;
                        g3_flow.c2s(&mut pcap, inc_ts + delta_s, 200_000 + delta_us, &req)?;
                    }
                }
                IncidentKind::OpcUaInsecureNoneWrite => {
                    let mut opc_bad = TcpSimFlow::open(
                        &mut pcap,
                        inc_ts,
                        100_000,
                        MAC_OFFICE,
                        MAC_OPCUA_SRV,
                        IP_OFFICE,
                        ephemeral_port,
                        IP_OPCUA,
                        4840,
                        80_000,
                    )?;
                    let mut stream = Vec::new();
                    stream.extend_from_slice(&encode_hel("opc.tcp://10.10.1.30:4840"));
                    stream.extend_from_slice(&encode_opn(
                        42,
                        "http://opcfoundation.org/UA/SecurityPolicy#None",
                        None,
                        None,
                    ));
                    stream.extend_from_slice(&encode_msg_cleartext(
                        42,
                        1,
                        2,
                        10,
                        673,
                        &[0x01, 0x02],
                    ));
                    stream.extend_from_slice(&encode_clo(42, 1));
                    opc_bad.c2s(&mut pcap, inc_ts, 105_000, &stream)?;
                    opc_bad.close(&mut pcap, inc_ts, 110_000)?;
                    state.opcua_security_none_active = true;
                }
                IncidentKind::OpcUaDeprecatedAndCertSwap => {
                    let mut opc_dep = TcpSimFlow::open(
                        &mut pcap,
                        inc_ts,
                        100_000,
                        MAC_G3_GW,
                        MAC_OPCUA_SRV,
                        IP_G3_GW,
                        ephemeral_port,
                        IP_OPCUA,
                        4840,
                        85_000,
                    )?;
                    let opn = encode_opn(
                        43,
                        "http://opcfoundation.org/UA/SecurityPolicy#Basic128Rsa15",
                        Some(b"SWAPPED-ROGUE-CERT-V2"),
                        None,
                    );
                    opc_dep.c2s(&mut pcap, inc_ts, 105_000, &opn)?;
                    opc_dep.close(&mut pcap, inc_ts, 110_000)?;
                    state.opcua_cert_version += 1;
                }
                IncidentKind::S7ProgramDownloadAndStop => {
                    let mut s7 = TcpSimFlow::open(
                        &mut pcap,
                        inc_ts,
                        100_000,
                        MAC_OFFICE,
                        MAC_PLC2_S7,
                        IP_OFFICE,
                        ephemeral_port,
                        IP_PLC2,
                        102,
                        90_000,
                    )?;
                    s7.c2s(
                        &mut pcap,
                        inc_ts,
                        105_000,
                        &encode_s7_job(1, &[0x1A, 0x00], &[]),
                    )?;
                    s7.close(&mut pcap, inc_ts, 107_000)?;

                    let mut s7_2 = TcpSimFlow::open(
                        &mut pcap,
                        inc_ts + 1,
                        100_000,
                        MAC_OFFICE,
                        MAC_PLC2_S7,
                        IP_OFFICE,
                        ephemeral_port.wrapping_add(1),
                        IP_PLC2,
                        102,
                        92_000,
                    )?;
                    s7_2.c2s(
                        &mut pcap,
                        inc_ts + 1,
                        105_000,
                        &encode_s7_job(2, &[0x29, 0x00, 0x00, 0x00, 0x00], &[]),
                    )?;
                    s7_2.close(&mut pcap, inc_ts + 1, 107_000)?;
                    state.plc2_program_version += 1;
                    state.plc2_running = false;
                    state.refresh_alarms();
                }
                IncidentKind::EnipWriteTagAndReset => {
                    let mut enip = TcpSimFlow::open(
                        &mut pcap,
                        inc_ts,
                        100_000,
                        MAC_OFFICE,
                        MAC_PLC3_ENIP,
                        IP_OFFICE,
                        ephemeral_port,
                        IP_PLC3,
                        44818,
                        95_000,
                    )?;
                    let wr =
                        encode_enip_send_rr_cip(0xCAFE_BABE, &[0x4D, 0x02, 0x91, 0x02, b'S', b'P']);
                    enip.c2s(&mut pcap, inc_ts, 105_000, &wr)?;
                    enip.close(&mut pcap, inc_ts, 107_000)?;

                    let mut enip2 = TcpSimFlow::open(
                        &mut pcap,
                        inc_ts + 1,
                        100_000,
                        MAC_OFFICE,
                        MAC_PLC3_ENIP,
                        IP_OFFICE,
                        ephemeral_port.wrapping_add(1),
                        IP_PLC3,
                        44818,
                        96_000,
                    )?;
                    let rst =
                        encode_enip_send_rr_cip(0xCAFE_BABE, &[0x05, 0x02, 0x20, 0x01, 0x24, 0x01]);
                    enip2.c2s(&mut pcap, inc_ts + 1, 105_000, &rst)?;
                    enip2.close(&mut pcap, inc_ts + 1, 107_000)?;
                    state.plc3_running = false;
                    state.refresh_alarms();
                }
                IncidentKind::BacnetTamperAndReinit => {
                    let wr = encode_bacnet_confirmed(1, 15, &[0x0C, 0x00, 0x00, 0x00, 0x01]);
                    let reinit = encode_bacnet_confirmed(2, 20, &[0x09, 0x00]);
                    let p1 = eth_ipv4_udp(
                        MAC_OFFICE,
                        MAC_BMS_BACNET,
                        IP_OFFICE,
                        47808,
                        IP_BMS,
                        47808,
                        &wr,
                    );
                    let p2 = eth_ipv4_udp(
                        MAC_OFFICE,
                        MAC_BMS_BACNET,
                        IP_OFFICE,
                        47808,
                        IP_BMS,
                        47808,
                        &reinit,
                    );
                    pcap.write_packet(inc_ts, 100_000, &p1)?;
                    pcap.write_packet(inc_ts, 105_000, &p2)?;
                    state.chiller_setpoint_c = 19.0;
                    state.bms_comms_enabled = false;
                    state.refresh_alarms();
                }
                IncidentKind::MalformedModbusTraffic => {
                    // Bad MBAP protocol_id=0x0007
                    let mut bad = vec![
                        0x00, 0x99, 0x00, 0x07, 0x00, 0x06, 0x01, 0x03, 0x00, 0x00, 0x00, 0x01,
                    ];
                    // Followed by FC 0x05 with invalid coil value 0x1234
                    bad.extend_from_slice(&mbap_frame(0x009A, 1, &[0x05, 0x00, 0x01, 0x12, 0x34]));
                    g3_flow.c2s(&mut pcap, inc_ts, 160_000, &bad)?;
                }
                IncidentKind::FrostyGoopRegisterTamper {
                    start_register,
                    count,
                } => {
                    // Compromised trusted Engineering WS writes holding registers outside learned 0..=20 bounds
                    for i in 0..(*count).max(1) {
                        tx_id = tx_id.wrapping_add(1).max(1);
                        let reg = start_register.saturating_add(i);
                        let val: u16 = 2650; // 265.0 C dangerous heating setpoint
                        let wr = mbap_frame(
                            tx_id,
                            1,
                            &[
                                0x06,
                                (reg >> 8) as u8,
                                (reg & 0xFF) as u8,
                                (val >> 8) as u8,
                                (val & 0xFF) as u8,
                            ],
                        );
                        eng_flow.c2s(&mut pcap, inc_ts, 110_000 + u32::from(i) * 5_000, &wr)?;
                        eng_flow.s2c(&mut pcap, inc_ts, 112_000 + u32::from(i) * 5_000, &wr)?;
                        state.apply_plc1_register_write(reg, val);
                    }
                    // Step physics so OvenOverTemp alarm visibly triggers
                    state.step(30, &mut rng);
                }
                IncidentKind::PlcConnectionExhaustion { flow_count } => {
                    // Misconfigured client opens N distinct short-lived TCP sockets to PLC-1 in 2 seconds
                    for i in 0..(*flow_count).max(1) {
                        let port = ephemeral_port.wrapping_add(i);
                        let mut f = TcpSimFlow::open(
                            &mut pcap,
                            inc_ts + i64::from(i / 6),
                            100_000 + u32::from(i % 6) * 50_000,
                            MAC_G3_GW,
                            MAC_PLC1_MODBUS,
                            IP_G3_GW,
                            port,
                            IP_PLC1,
                            502,
                            110_000 + u32::from(i) * 1_000,
                        )?;
                        tx_id = tx_id.wrapping_add(1).max(1);
                        let rd = mbap_frame(tx_id, 1, &[0x03, 0x00, 0x00, 0x00, 0x04]);
                        f.c2s(
                            &mut pcap,
                            inc_ts + i64::from(i / 6),
                            105_000 + u32::from(i % 6) * 50_000,
                            &rd,
                        )?;
                        f.close(
                            &mut pcap,
                            inc_ts + i64::from(i / 6),
                            110_000 + u32::from(i % 6) * 50_000,
                        )?;
                    }
                    ephemeral_port = ephemeral_port.wrapping_add(*flow_count);
                }
                IncidentKind::ContractorShadowLaptop => {
                    // Unapproved contractor laptop plugs directly into Cell A L2 (10.10.1.99) for read-only polling
                    let mut laptop = TcpSimFlow::open(
                        &mut pcap,
                        inc_ts,
                        100_000,
                        MAC_CONTRACTOR,
                        MAC_PLC1_MODBUS,
                        IP_CONTRACTOR,
                        ephemeral_port,
                        IP_PLC1,
                        502,
                        140_000,
                    )?;
                    for i in 0..3u16 {
                        tx_id = tx_id.wrapping_add(1).max(1);
                        let rd = mbap_frame(tx_id, 1, &[0x03, 0x00, 0x00, 0x00, 0x05]);
                        laptop.c2s(&mut pcap, inc_ts, 110_000 + u32::from(i) * 20_000, &rd)?;
                    }
                    laptop.close(&mut pcap, inc_ts + 1, 10_000)?;
                }
                IncidentKind::PipedreamMultiProtoSweep => {
                    // Stage A: Modbus/TCP FC 43 MEI reconnaissance
                    let mut pd_mb = TcpSimFlow::open(
                        &mut pcap,
                        inc_ts,
                        100_000,
                        MAC_PIPEDREAM,
                        MAC_PLC1_MODBUS,
                        IP_PIPEDREAM,
                        ephemeral_port,
                        IP_PLC1,
                        502,
                        150_000,
                    )?;
                    tx_id = tx_id.wrapping_add(1).max(1);
                    let mei = mbap_frame(tx_id, 1, &[0x2B, 0x0E, 0x01, 0x00]);
                    pd_mb.c2s(&mut pcap, inc_ts, 105_000, &mei)?;
                    pd_mb.close(&mut pcap, inc_ts, 110_000)?;

                    // Stage B: OPC UA SecurityPolicy#None + cleartext WriteRequest
                    let mut pd_opc = TcpSimFlow::open(
                        &mut pcap,
                        inc_ts,
                        200_000,
                        MAC_PIPEDREAM,
                        MAC_OPCUA_SRV,
                        IP_PIPEDREAM,
                        ephemeral_port.wrapping_add(1),
                        IP_OPCUA,
                        4840,
                        152_000,
                    )?;
                    let mut opc_stream = Vec::new();
                    opc_stream.extend_from_slice(&encode_hel("opc.tcp://10.10.1.30:4840"));
                    opc_stream.extend_from_slice(&encode_opn(
                        77,
                        "http://opcfoundation.org/UA/SecurityPolicy#None",
                        None,
                        None,
                    ));
                    opc_stream.extend_from_slice(&encode_msg_cleartext(
                        77,
                        1,
                        2,
                        10,
                        673,
                        &[0x01, 0x02],
                    ));
                    opc_stream.extend_from_slice(&encode_clo(77, 1));
                    pd_opc.c2s(&mut pcap, inc_ts, 205_000, &opc_stream)?;
                    pd_opc.close(&mut pcap, inc_ts, 210_000)?;

                    // Stage C: Siemens S7comm RequestDownload probe
                    let mut pd_s7 = TcpSimFlow::open(
                        &mut pcap,
                        inc_ts,
                        300_000,
                        MAC_PIPEDREAM,
                        MAC_PLC2_S7,
                        IP_PIPEDREAM,
                        ephemeral_port.wrapping_add(2),
                        IP_PLC2,
                        102,
                        154_000,
                    )?;
                    pd_s7.c2s(
                        &mut pcap,
                        inc_ts,
                        305_000,
                        &encode_s7_job(7, &[0x1A, 0x00], &[]),
                    )?;
                    pd_s7.close(&mut pcap, inc_ts, 310_000)?;
                    ephemeral_port = ephemeral_port.wrapping_add(3);
                }
                IncidentKind::ProfinetDcpBenignBoot => {
                    // Benign PROFINET DCP Hello (0xFEFC) + Control/Response (0x05/0x04) over 802.1Q VLAN (VID=0, PCP=6)
                    let hello =
                        encode_profinet_dcp(0xFEFC, 0x06, 0x00, 101, &[(0x02, 0x02, b"weld001")]);
                    let f1 = eth_vlan_l2(
                        MAC_PLC2_S7,
                        PROFINET_DCP_HELLO_MAC,
                        0xC000,
                        PROFINET_ETHERTYPE,
                        &hello,
                    );
                    let ack = encode_profinet_dcp(
                        0xFEFD,
                        0x04,
                        0x01,
                        102,
                        &[(0x05, 0x04, &[0x02, 0x02, 0x00])],
                    );
                    let f2 = eth_vlan_l2(MAC_PLC2_S7, MAC_ENG_WS, 0xC000, PROFINET_ETHERTYPE, &ack);
                    pcap.write_packet(inc_ts, 100_000, &f1)?;
                    pcap.write_packet(inc_ts, 105_000, &f2)?;
                }
                IncidentKind::ProfinetDcpResetAttack => {
                    // Rogue L2 Identify All + Set NameOfStation + ResetToFactory (0x05/0x06) over 802.1Q
                    let ident = encode_profinet_dcp(0xFEFE, 0x05, 0x00, 201, &[(0xFF, 0xFF, &[])]);
                    let f1 = eth_vlan_l2(
                        MAC_OFFICE,
                        PROFINET_DCP_IDENTIFY_MAC,
                        0xC000,
                        PROFINET_ETHERTYPE,
                        &ident,
                    );
                    let reset = encode_profinet_dcp(
                        0xFEFD,
                        0x04,
                        0x00,
                        202,
                        &[(0x02, 0x02, b"rogue01"), (0x05, 0x06, &[0x00, 0x04])],
                    );
                    let f2 =
                        eth_vlan_l2(MAC_OFFICE, MAC_PLC2_S7, 0xC000, PROFINET_ETHERTYPE, &reset);
                    pcap.write_packet(inc_ts, 100_000, &f1)?;
                    pcap.write_packet(inc_ts, 110_000, &f2)?;
                    state.plc2_running = false;
                    state.refresh_alarms();
                }
                IncidentKind::OpcUaExpiringCert => {
                    // Approved Engineering WS opens Basic256Sha256 with X.509 DER cert expiring in 10 days (2023-11-24)
                    let exp_der =
                        build_minimal_x509_der("221124000000Z", "231124000000Z", "eng-ws-01");
                    let mut opc_exp = TcpSimFlow::open(
                        &mut pcap,
                        inc_ts,
                        100_000,
                        MAC_ENG_WS,
                        MAC_OPCUA_SRV,
                        IP_ENG_WS,
                        ephemeral_port,
                        IP_OPCUA,
                        4840,
                        160_000,
                    )?;
                    let opn = encode_opn(
                        99,
                        "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256",
                        Some(&exp_der),
                        None,
                    );
                    opc_exp.c2s(&mut pcap, inc_ts, 105_000, &opn)?;
                    opc_exp.close(&mut pcap, inc_ts, 110_000)?;
                }
                IncidentKind::ModbusRtuNormalPoll => {
                    // Normal Modbus RTU-over-TCP polling through Moxa NPort serial gateway on TCP/4001 (address 0x0000 collision guard!)
                    let mut rtu_f = TcpSimFlow::open(
                        &mut pcap,
                        inc_ts,
                        100_000,
                        MAC_G3_GW,
                        MAC_PLC1_MODBUS,
                        IP_G3_GW,
                        ephemeral_port,
                        IP_PLC1,
                        4001,
                        165_000,
                    )?;
                    let req = encode_modbus_rtu(1, &[0x03, 0x00, 0x00, 0x00, 0x04]);
                    let resp = encode_modbus_rtu(
                        1,
                        &[0x03, 0x08, 0x00, 0x64, 0x00, 0x65, 0x00, 0x66, 0x00, 0x67],
                    );
                    rtu_f.c2s(&mut pcap, inc_ts, 105_000, &req)?;
                    rtu_f.s2c(&mut pcap, inc_ts, 109_000, &resp)?;
                    rtu_f.close(&mut pcap, inc_ts, 115_000)?;
                }
                IncidentKind::Dnp3NormalReadPoll => {
                    // Benign SCADA master DNP3 READ (0x01) + outstation RESPONSE (0x81) on TCP/20000
                    let mut dnp_f = TcpSimFlow::open(
                        &mut pcap,
                        inc_ts,
                        100_000,
                        MAC_G3_GW,
                        MAC_PLC1_MODBUS,
                        IP_G3_GW,
                        ephemeral_port,
                        IP_PLC1,
                        20000,
                        170_000,
                    )?;
                    let rd = encode_dnp3_request(1, 10, 0x01, &[0x3C, 0x01, 0x06]);
                    let resp = encode_dnp3_response(10, 1, &[]);
                    dnp_f.c2s(&mut pcap, inc_ts, 105_000, &rd)?;
                    dnp_f.s2c(&mut pcap, inc_ts, 109_000, &resp)?;
                    dnp_f.close(&mut pcap, inc_ts, 115_000)?;
                }
                IncidentKind::Dnp3DirectOperateAndRestart => {
                    // Destructive DNP3 sequence: DISABLE_UNSOLICITED (0x15) + DIRECT_OPERATE (0x05) + COLD_RESTART (0x0D)
                    let mut dnp_a = TcpSimFlow::open(
                        &mut pcap,
                        inc_ts,
                        100_000,
                        MAC_OFFICE,
                        MAC_PLC1_MODBUS,
                        IP_OFFICE,
                        ephemeral_port,
                        IP_PLC1,
                        20000,
                        175_000,
                    )?;
                    dnp_a.c2s(
                        &mut pcap,
                        inc_ts,
                        105_000,
                        &encode_dnp3_request(1, 10, 0x15, &[0x3C, 0x02, 0x06]),
                    )?;
                    dnp_a.close(&mut pcap, inc_ts, 108_000)?;

                    let mut dnp_b = TcpSimFlow::open(
                        &mut pcap,
                        inc_ts,
                        200_000,
                        MAC_OFFICE,
                        MAC_PLC1_MODBUS,
                        IP_OFFICE,
                        ephemeral_port.wrapping_add(1),
                        IP_PLC1,
                        20000,
                        177_000,
                    )?;
                    dnp_b.c2s(
                        &mut pcap,
                        inc_ts,
                        205_000,
                        &encode_dnp3_request(1, 10, 0x05, &[0x0C, 0x01, 0x28, 0x01, 0x00]),
                    )?;
                    dnp_b.close(&mut pcap, inc_ts, 208_000)?;

                    let mut dnp_c = TcpSimFlow::open(
                        &mut pcap,
                        inc_ts,
                        300_000,
                        MAC_OFFICE,
                        MAC_PLC1_MODBUS,
                        IP_OFFICE,
                        ephemeral_port.wrapping_add(2),
                        IP_PLC1,
                        20000,
                        179_000,
                    )?;
                    dnp_c.c2s(
                        &mut pcap,
                        inc_ts,
                        305_000,
                        &encode_dnp3_request(1, 10, 0x0D, &[]),
                    )?;
                    dnp_c.close(&mut pcap, inc_ts, 308_000)?;
                    ephemeral_port = ephemeral_port.wrapping_add(3);
                }
                IncidentKind::RemoteAccessVncBreach => {
                    // Unauthorized VNC RFB handshake crossing Enterprise IT -> OT Engineering/HMI (Oldsmar / CISA AA25-343A)
                    let mut vnc = TcpSimFlow::open(
                        &mut pcap,
                        inc_ts,
                        100_000,
                        MAC_OFFICE,
                        MAC_ENG_WS,
                        IP_OFFICE,
                        ephemeral_port,
                        IP_ENG_WS,
                        5900,
                        185_000,
                    )?;
                    vnc.c2s(&mut pcap, inc_ts, 105_000, b"RFB 003.008\n")?;
                    vnc.close(&mut pcap, inc_ts, 110_000)?;
                }
                IncidentKind::PlcLivenessSilence { duration_secs } => {
                    // PLC-1 goes silent (e.g. watchdog freeze after scan) for `duration_secs`
                    plc1_silent_until = Some(inc_ts + *duration_secs);
                }
                IncidentKind::BacnetNormalControlAndRelinquish => {
                    // Approved BMS (IP_ENG_WS) sends ReadProperty, WriteProperty Priority 14, Priority 1 NULL Relinquish, and decoy 0x49 0x01 at Priority 16 (0 alerts!)
                    let rd = encode_bacnet_confirmed(1, 12, &[0x0C, 0x00, 0x00, 0x00, 0x01]);
                    let wp14 = encode_bacnet_write_property(
                        2,
                        0x0040_0001,
                        85,
                        &[0x44, 0x40, 0xE0, 0x00, 0x00],
                        Some(14),
                    );
                    let relinq = encode_bacnet_write_property(3, 0x0040_0001, 85, &[0x00], Some(1));
                    let decoy = encode_bacnet_write_property(
                        4,
                        0x0040_0001,
                        85,
                        &[0x44, 0x49, 0x01, 0x00, 0x00],
                        Some(16),
                    );
                    for (idx, payload) in [rd, wp14, relinq, decoy].iter().enumerate() {
                        let pkt = eth_ipv4_udp(
                            MAC_ENG_WS,
                            MAC_BMS_BACNET,
                            IP_ENG_WS,
                            47808,
                            IP_BMS,
                            47808,
                            payload,
                        );
                        pcap.write_packet(inc_ts, 100_000 + (idx as u32) * 5_000, &pkt)?;
                    }
                }
                IncidentKind::BacnetBbmdHijack => {
                    // Unauthorized Write-BDT (0x01) + Register-Foreign-Device (0x05)
                    let bdt =
                        encode_bacnet_write_bdt(&[([10, 10, 99, 50], 47808, [255, 255, 255, 255])]);
                    let rfd = encode_bacnet_register_foreign_device(60);
                    let p1 = eth_ipv4_udp(
                        MAC_OFFICE,
                        MAC_BMS_BACNET,
                        IP_OFFICE,
                        47808,
                        IP_BMS,
                        47808,
                        &bdt,
                    );
                    let p2 = eth_ipv4_udp(
                        MAC_OFFICE,
                        MAC_BMS_BACNET,
                        IP_OFFICE,
                        47808,
                        IP_BMS,
                        47808,
                        &rfd,
                    );
                    pcap.write_packet(inc_ts, 100_000, &p1)?;
                    pcap.write_packet(inc_ts, 105_000, &p2)?;
                }
                IncidentKind::BacnetLifeSafetyOverride => {
                    // WriteProperty latching Life Safety Priority 1 (0.0% chilled-water valve) blocking Priority 8 operator recovery!
                    let p1 = encode_bacnet_write_property(
                        50,
                        0x0040_0001,
                        85,
                        &[0x44, 0x00, 0x00, 0x00, 0x00],
                        Some(1),
                    );
                    let pkt = eth_ipv4_udp(
                        MAC_ENG_WS,
                        MAC_BMS_BACNET,
                        IP_ENG_WS,
                        47808,
                        IP_BMS,
                        47808,
                        &p1,
                    );
                    pcap.write_packet(inc_ts, 100_000, &pkt)?;
                    state.chiller_setpoint_c = 22.0;
                    state.step(20, &mut rng);
                }
            }

            truth_records.push(TruthRecord {
                id: inc.id.clone(),
                ts_secs: inc_ts,
                category: inc.kind.category(),
                description: inc.description.clone(),
                expected_rule_id: inc.kind.expected_rule_id().map(str::to_owned),
                attack_technique: inc.kind.attack_technique().map(str::to_owned),
                physical_alarms_after: state.active_alarms.clone(),
            });
            next_inc_idx += 1;
        }

        offset += step;
    }

    let end_ts = timeline.start_epoch_secs + timeline.duration_secs;
    g3_flow.close(&mut pcap, end_ts, 1_000)?;
    opc_good_flow.close(&mut pcap, end_ts, 2_000)?;
    eng_flow.close(&mut pcap, end_ts, 3_000)?;
    pcap.flush()?;

    // Write truth.jsonl
    if let Some(parent) = truth_out.as_ref().parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut tf = BufWriter::new(File::create(truth_out)?);
    for rec in &truth_records {
        writeln!(tf, "{}", serde_json::to_string(rec).unwrap())?;
    }
    tf.flush()?;

    Ok(SynthSummary {
        packets_written: pcap.packets,
        normal_polls,
        tcp_noise_events,
        truth_records,
        final_state: state,
    })
}

fn mbap_frame(tx: u16, unit: u8, pdu: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(7 + pdu.len());
    out.extend_from_slice(&tx.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&((1 + pdu.len()) as u16).to_be_bytes());
    out.push(unit);
    out.extend_from_slice(pdu);
    out
}

fn ipv4_checksum(hdr: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in hdr.chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[allow(clippy::too_many_arguments)]
fn eth_ipv4_tcp(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let ip_total = (20 + 20 + payload.len()) as u16;
    let mut pkt = Vec::with_capacity(14 + usize::from(ip_total));
    pkt.extend_from_slice(&dst_mac);
    pkt.extend_from_slice(&src_mac);
    pkt.extend_from_slice(&0x0800u16.to_be_bytes());

    let ip_start = pkt.len();
    pkt.push(0x45);
    pkt.push(0x00);
    pkt.extend_from_slice(&ip_total.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&0x4000u16.to_be_bytes());
    pkt.push(64);
    pkt.push(6); // TCP
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&src_ip.octets());
    pkt.extend_from_slice(&dst_ip.octets());
    let csum = ipv4_checksum(&pkt[ip_start..ip_start + 20]);
    pkt[ip_start + 10..ip_start + 12].copy_from_slice(&csum.to_be_bytes());

    pkt.extend_from_slice(&src_port.to_be_bytes());
    pkt.extend_from_slice(&dst_port.to_be_bytes());
    pkt.extend_from_slice(&seq.to_be_bytes());
    pkt.extend_from_slice(&ack.to_be_bytes());
    pkt.push(5 << 4);
    pkt.push(flags);
    pkt.extend_from_slice(&65_535u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(payload);
    pkt
}

fn eth_ipv4_udp(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let ip_total = 20 + udp_len;
    let mut pkt = Vec::with_capacity(14 + usize::from(ip_total));
    pkt.extend_from_slice(&dst_mac);
    pkt.extend_from_slice(&src_mac);
    pkt.extend_from_slice(&0x0800u16.to_be_bytes());

    let ip_start = pkt.len();
    pkt.push(0x45);
    pkt.push(0x00);
    pkt.extend_from_slice(&ip_total.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&0x4000u16.to_be_bytes());
    pkt.push(64);
    pkt.push(17); // UDP
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&src_ip.octets());
    pkt.extend_from_slice(&dst_ip.octets());
    let csum = ipv4_checksum(&pkt[ip_start..ip_start + 20]);
    pkt[ip_start + 10..ip_start + 12].copy_from_slice(&csum.to_be_bytes());

    pkt.extend_from_slice(&src_port.to_be_bytes());
    pkt.extend_from_slice(&dst_port.to_be_bytes());
    pkt.extend_from_slice(&udp_len.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(payload);
    pkt
}

/// Build an 802.1Q VLAN-tagged Layer-2 Ethernet frame (e.g., PROFINET DCP EtherType `0x8892`).
fn eth_vlan_l2(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    tci: u16,
    ethertype: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(18 + payload.len());
    pkt.extend_from_slice(&dst_mac);
    pkt.extend_from_slice(&src_mac);
    pkt.extend_from_slice(&0x8100u16.to_be_bytes());
    pkt.extend_from_slice(&tci.to_be_bytes());
    pkt.extend_from_slice(&ethertype.to_be_bytes());
    pkt.extend_from_slice(payload);
    pkt
}
