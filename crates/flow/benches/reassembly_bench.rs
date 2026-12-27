use std::hint::black_box;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use ot_flow::{TcpFlags, TcpStreamReassembler};

fn bench_tcp_reassembly(c: &mut Criterion) {
    let flags = TcpFlags {
        psh: true,
        ack: true,
        ..Default::default()
    };
    let payload = [0x42u8; 64];

    let mut group = c.benchmark_group("tcp_reassembly");
    group.throughput(Throughput::Elements(1000));
    group.bench_function("in_order_1000_segments", |b| {
        b.iter(|| {
            let mut r = TcpStreamReassembler::new(65_536);
            let mut out = Vec::with_capacity(16);
            let mut seq = 1000u32;
            for _ in 0..1000 {
                out.clear();
                r.push(seq, flags, black_box(&payload), 65_536, &mut out);
                seq = seq.wrapping_add(payload.len() as u32);
            }
            black_box(r.buffered_bytes())
        })
    });

    group.bench_function("out_of_order_pairs_1000_segments", |b| {
        b.iter(|| {
            let mut r = TcpStreamReassembler::new(65_536);
            let mut out = Vec::with_capacity(16);
            let mut seq = 1000u32;
            for _ in 0..500 {
                out.clear();
                let next_seq = seq.wrapping_add(payload.len() as u32);
                r.push(next_seq, flags, black_box(&payload), 65_536, &mut out);
                r.push(seq, flags, black_box(&payload), 65_536, &mut out);
                seq = next_seq.wrapping_add(payload.len() as u32);
            }
            black_box(r.buffered_bytes())
        })
    });
    group.finish();
}

criterion_group!(benches, bench_tcp_reassembly);
criterion_main!(benches);
