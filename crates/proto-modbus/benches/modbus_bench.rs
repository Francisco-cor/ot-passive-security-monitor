use std::hint::black_box;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use ot_proto_modbus::{Direction, ModbusStreamDecoder, parse_frame};

fn bench_modbus_parsers(c: &mut Criterion) {
    // FC 0x03 Read Holding Registers Request (12 bytes)
    let fc03_req: [u8; 12] = [
        0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x03, 0x00, 0x6B, 0x00, 0x03,
    ];
    // FC 0x10 Write Multiple Registers Request (21 bytes)
    let fc10_req: [u8; 21] = [
        0x00, 0x02, 0x00, 0x00, 0x00, 0x0F, 0x01, 0x10, 0x00, 0x01, 0x00, 0x04, 0x08, 0x00, 0x0A,
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
    ];
    // 10 concatenated frames in a single TCP segment (120 bytes)
    let mut batch = Vec::with_capacity(120);
    for _ in 0..10 {
        batch.extend_from_slice(&fc03_req);
    }

    let mut group = c.benchmark_group("modbus_zero_copy");
    group.throughput(Throughput::Elements(1));
    group.bench_function("parse_fc03_request", |b| {
        b.iter(|| parse_frame(black_box(&fc03_req), Direction::Request).unwrap())
    });
    group.bench_function("parse_fc10_write_request", |b| {
        b.iter(|| parse_frame(black_box(&fc10_req), Direction::Request).unwrap())
    });
    group.throughput(Throughput::Elements(10));
    group.bench_function("stream_decode_10_frames", |b| {
        let mut decoder = ModbusStreamDecoder::new(Direction::Request, 4096);
        let mut out = Vec::with_capacity(16);
        b.iter(|| {
            out.clear();
            decoder.push(black_box(&batch), &mut out);
            black_box(out.len())
        })
    });
    group.finish();
}

criterion_group!(benches, bench_modbus_parsers);
criterion_main!(benches);
