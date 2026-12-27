use std::net::{IpAddr, Ipv4Addr};

use ot_flow::{
    FlowConfig, FlowTable, GapReason, StreamEvent, TcpFlags, TcpSegment, TcpStreamReassembler,
};
use proptest::prelude::*;

fn seg<'a>(seq: u32, flags: TcpFlags, payload: &'a [u8]) -> TcpSegment<'a> {
    TcpSegment {
        src_mac: None,
        dst_mac: None,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 20)),
        src_port: 50000,
        dst_port: 502,
        seq,
        ack: 1,
        flags,
        payload,
    }
}

fn syn_flags() -> TcpFlags {
    TcpFlags {
        syn: true,
        ..Default::default()
    }
}

fn psh_ack() -> TcpFlags {
    TcpFlags {
        psh: true,
        ack: true,
        ..Default::default()
    }
}

fn fin_ack() -> TcpFlags {
    TcpFlags {
        fin: true,
        ack: true,
        ..Default::default()
    }
}

#[test]
fn reassembles_out_of_order_and_retransmissions() {
    let mut r = TcpStreamReassembler::new(4096);
    let mut out = Vec::new();

    // SYN seq=100 -> next_seq = 101
    r.push(100, syn_flags(), &[], 4096, &mut out);
    // Out-of-order third chunk [108..112) = "ijkl"
    r.push(108, psh_ack(), b"ijkl", 4096, &mut out);
    assert!(out.is_empty());
    assert_eq!(r.buffered_bytes(), 4);

    // Out-of-order overlapping second chunk [104..110) = "efghij" (overlaps "ij")
    r.push(104, psh_ack(), b"efghij", 4096, &mut out);
    assert!(out.is_empty());
    assert_eq!(r.buffered_bytes(), 8);

    // First chunk [101..105) = "abcd" -> wait: [101..104) is "abc", overlap at 104 ('d' vs 'e' trimmed)
    r.push(101, psh_ack(), b"abc", 4096, &mut out);
    assert_eq!(out, vec![StreamEvent::Data(b"abcefghijkl".to_vec())]);
    assert_eq!(r.buffered_bytes(), 0);

    // Full retransmission of already-delivered bytes -> ignored
    out.clear();
    r.push(101, psh_ack(), b"abcefgh", 4096, &mut out);
    assert!(out.is_empty());
    assert!(r.retransmitted_bytes >= 7);

    // Partial retransmission overlapping next_seq=112
    r.push(110, psh_ack(), b"klMNOP", 4096, &mut out);
    assert_eq!(out, vec![StreamEvent::Data(b"MNOP".to_vec())]);
}

#[test]
fn handles_u32_sequence_wraparound() {
    let mut r = TcpStreamReassembler::new(4096);
    let mut out = Vec::new();

    // SYN at u32::MAX - 3 -> next_seq = u32::MAX - 2 (0xFFFF_FFFD)
    r.push(u32::MAX - 3, syn_flags(), &[], 4096, &mut out);
    // Out-of-order segment after wrap-around at seq = 2 ("WORLD")
    r.push(2, psh_ack(), b"WORLD", 4096, &mut out);
    assert!(out.is_empty());

    // Segment crossing u32::MAX -> 0 boundary: seq = 0xFFFF_FFFD, len = 5 ("HELLO")
    r.push(u32::MAX - 2, psh_ack(), b"HELLO", 4096, &mut out);
    assert_eq!(out, vec![StreamEvent::Data(b"HELLOWORLD".to_vec())]);
    assert_eq!(r.buffered_bytes(), 0);
}

#[test]
fn bounded_memory_on_never_closing_flow() {
    let max_flow = 1024;
    let max_global = 2048;
    let mut table = FlowTable::new(FlowConfig {
        max_bytes_per_flow: max_flow,
        max_global_bytes: max_global,
        max_flows: 16,
        idle_timeout_secs: 300,
        server_port_hint: 502,
    });
    let mut events = Vec::new();

    // Open flow with SYN (seq=1000) and never send FIN/RST
    table.ingest_segment(10, &seg(1000, syn_flags(), &[]), &mut events);

    // Continuously send out-of-order 200-byte chunks leaving a permanent gap at seq=1001
    let payload = [0xAAu8; 200];
    for i in 1u32..=200 {
        events.clear();
        let ooo_seq = 1001 + i * 300; // permanent gaps between chunks
        table.ingest_segment(
            10 + i64::from(i),
            &seg(ooo_seq, psh_ack(), &payload),
            &mut events,
        );
        let st = table.stats();
        assert!(
            st.current_buffered_bytes <= max_flow,
            "per-flow cap exceeded: {} > {}",
            st.current_buffered_bytes,
            max_flow
        );
        assert!(
            st.peak_buffered_bytes <= max_flow,
            "peak per-flow cap exceeded: {} > {}",
            st.peak_buffered_bytes,
            max_flow
        );
    }

    let st = table.stats();
    assert!(
        st.total_gaps > 0,
        "gaps must be reported when evicting past cap"
    );
    assert_eq!(st.active_flows, 1);
}

#[test]
fn bounded_global_memory_across_many_flows() {
    let max_flow = 1024;
    let max_global = 2048;
    let mut table = FlowTable::new(FlowConfig {
        max_bytes_per_flow: max_flow,
        max_global_bytes: max_global,
        max_flows: 64,
        idle_timeout_secs: 300,
        server_port_hint: 502,
    });
    let mut events = Vec::new();
    let payload = [0x55u8; 512];

    for port in 40000u16..40020 {
        let mut s_syn = seg(100, syn_flags(), &[]);
        s_syn.src_port = port;
        table.ingest_segment(1, &s_syn, &mut events);

        let mut s_ooo = seg(200, psh_ack(), &payload);
        s_ooo.src_port = port;
        table.ingest_segment(1, &s_ooo, &mut events);

        let st = table.stats();
        assert!(
            st.current_buffered_bytes <= max_global,
            "global cap exceeded: {} > {}",
            st.current_buffered_bytes,
            max_global
        );
    }

    assert!(table.stats().peak_buffered_bytes <= max_global);
}

#[test]
fn fin_with_gap_flushes_and_emits_gap_event() {
    let mut r = TcpStreamReassembler::new(4096);
    let mut out = Vec::new();

    r.push(10, syn_flags(), &[], 4096, &mut out);
    // Skip seq 11..15 (4 missing bytes), send seq 15..19
    r.push(15, psh_ack(), b"TAIL", 4096, &mut out);
    r.push(19, fin_ack(), &[], 4096, &mut out);

    assert_eq!(
        out,
        vec![
            StreamEvent::Gap {
                missing_bytes: 4,
                reason: GapReason::StreamClosedWithGap
            },
            StreamEvent::Data(b"TAIL".to_vec()),
            StreamEvent::Closed,
        ]
    );
}

#[test]
fn idle_flow_expiration_reclaims_memory() {
    let mut table = FlowTable::new(FlowConfig {
        max_bytes_per_flow: 4096,
        max_global_bytes: 4096,
        max_flows: 10,
        idle_timeout_secs: 60,
        server_port_hint: 502,
    });
    let mut out = Vec::new();
    table.ingest_segment(100, &seg(1, syn_flags(), &[]), &mut out);
    table.ingest_segment(100, &seg(50, psh_ack(), b"BUFFERED"), &mut out);
    assert_eq!(table.stats().current_buffered_bytes, 8);

    let expired = table.expire_idle(200, &mut out);
    assert_eq!(expired, 1);
    assert_eq!(table.stats().active_flows, 0);
    assert_eq!(table.stats().current_buffered_bytes, 0);
}

proptest! {
    #[test]
    fn reassembles_any_chunking_permutation_with_duplicates(
        data in prop::collection::vec(any::<u8>(), 1..=512),
        chunk_sizes in prop::collection::vec(1usize..=64, 1..=32),
        init_seq in any::<u32>(),
        reverse_order in any::<bool>(),
    ) {
        // Split data into segments
        let mut segments: Vec<(u32, Vec<u8>)> = Vec::new();
        let mut pos = 0usize;
        let mut idx = 0usize;
        while pos < data.len() {
            let sz = chunk_sizes[idx % chunk_sizes.len()].min(data.len() - pos);
            let seq = init_seq.wrapping_add(1).wrapping_add(pos as u32);
            segments.push((seq, data[pos..pos + sz].to_vec()));
            pos += sz;
            idx += 1;
        }
        // Duplicate the first segment to exercise retransmission handling
        if let Some(first) = segments.first().cloned() {
            segments.push(first);
        }
        if reverse_order {
            segments.reverse();
        }

        let mut r = TcpStreamReassembler::new(65_536);
        let mut out = Vec::new();
        r.push(init_seq, syn_flags(), &[], 65_536, &mut out);
        for (s, payload) in &segments {
            r.push(*s, psh_ack(), payload, 65_536, &mut out);
        }

        let mut reassembled = Vec::new();
        for ev in out {
            if let StreamEvent::Data(bytes) = ev {
                reassembled.extend_from_slice(&bytes);
            }
        }
        prop_assert_eq!(reassembled, data);
        prop_assert_eq!(r.buffered_bytes(), 0);
    }
}
