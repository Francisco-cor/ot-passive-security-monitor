#![no_main]

use std::net::{IpAddr, Ipv4Addr};

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use ot_flow::{FlowConfig, FlowTable, TcpFlags, TcpSegment};

#[derive(Debug, Arbitrary)]
struct FuzzSegment<'a> {
    src_port: u16,
    seq: u32,
    flags_byte: u8,
    ts_delta: u8,
    payload: &'a [u8],
}

fuzz_target!(|segments: Vec<FuzzSegment<'_>>| {
    const MAX_FLOW: usize = 2048;
    const MAX_GLOBAL: usize = 4096;
    let mut table = FlowTable::new(FlowConfig {
        max_bytes_per_flow: MAX_FLOW,
        max_global_bytes: MAX_GLOBAL,
        max_flows: 16,
        idle_timeout_secs: 60,
        server_port_hint: 502,
    });
    let mut out = Vec::new();
    let mut ts = 1_700_000_000i64;

    for s in segments.iter().take(256) {
        ts = ts.saturating_add(i64::from(s.ts_delta));
        let seg = TcpSegment {
            src_mac: None,
            dst_mac: None,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            src_port: 40000 + (s.src_port % 8),
            dst_port: 502,
            seq: s.seq,
            ack: 0,
            flags: TcpFlags::from_byte(s.flags_byte),
            payload: &s.payload[..s.payload.len().min(512)],
        };
        out.clear();
        table.ingest_segment(ts, &seg, &mut out);
        let st = table.stats();
        assert!(st.current_buffered_bytes <= MAX_GLOBAL);
    }
    out.clear();
    table.flush_all(&mut out);
    assert_eq!(table.stats().current_buffered_bytes, 0);
});
