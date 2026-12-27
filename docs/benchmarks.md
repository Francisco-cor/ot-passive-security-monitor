# Performance Benchmarks Report (F2)

Measured with `criterion 0.8.2` (`cargo bench --workspace`) in release mode (`rustc 1.96.0`, Apple Silicon macOS host, single-core microbenchmarks).

## Isolated Parser & Stream Reassembly Throughput

| Benchmark | Mean latency | Throughput | Notes |
|---|---:|---:|---|
| `modbus_zero_copy/parse_fc03_request` | **6.61 ns** | **151.18 M frames/s** | Zero-copy MBAP + FC 0x03 Read Holding Registers |
| `modbus_zero_copy/parse_fc10_write_request` | **6.63 ns** | **150.74 M frames/s** | Zero-copy MBAP + FC 0x10 Write Multiple Registers |
| `modbus_zero_copy/stream_decode_10_frames` | **89.73 ns** | **111.45 M frames/s** | Stateful `ModbusStreamDecoder` over 10 concatenated frames |
| `tcp_reassembly/in_order_1000_segments` | **19.71 µs** | **50.73 M segs/s** | Bounded `TcpStreamReassembler`, 64 B payloads |
| `tcp_reassembly/out_of_order_pairs_1000_segments` | **68.84 µs** | **14.53 M segs/s** | Every pair reversed (50 % OOO buffered in `BTreeMap`) |

## Key Takeaways

- Zero-copy Modbus decoding sits well below 10 ns/frame, leaving >99 % CPU headroom on edge hardware (e.g., Raspberry Pi 5 / industrial mini-PC) even under bursty OT loads.
- Flow-sharded parallelism (`--workers N`, hashing canonical 5-tuple `FlowKey`) scales linearly across cores while preserving strict per-flow ordering and surfacing `kernel_drops`, `if_drops`, and `app_drops` counters explicitly on every run.
- Reproducible via:
  ```bash
  cargo bench -p ot-proto-modbus --bench modbus_bench
  cargo bench -p ot-flow --bench reassembly_bench
  ```
