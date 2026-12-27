# Performance Benchmarks Report (F2 & v2.2 End-to-End)

Measured in release mode (`rustc 1.96.0`, Apple Silicon macOS host).

## 1. Isolated Parser & Stream Reassembly (`criterion 0.8.2`)

| Benchmark | Mean latency | Throughput | Notes |
|---|---:|---:|---|
| `modbus_zero_copy/parse_fc03_request` | **6.61 ns** | **151.18 M frames/s** | Zero-copy MBAP + FC 0x03 Read Holding Registers |
| `modbus_zero_copy/parse_fc10_write_request` | **6.63 ns** | **150.74 M frames/s** | Zero-copy MBAP + FC 0x10 Write Multiple Registers |
| `modbus_zero_copy/stream_decode_10_frames` | **89.73 ns** | **111.45 M frames/s** | Stateful `ModbusStreamDecoder` over 10 concatenated frames |
| `tcp_reassembly/in_order_1000_segments` | **19.71 µs** | **50.73 M segs/s** | Bounded `TcpStreamReassembler`, 64 B payloads |
| `tcp_reassembly/out_of_order_pairs_1000_segments` | **68.84 µs** | **14.53 M segs/s** | Every pair reversed (50 % OOO buffered in `BTreeMap`) |

## 2. Full-Pipeline End-to-End Throughput (72-Hour Emulated Plant `.pcap`, Release Binary)

Input: `53,695 packets` (`4.61 MiB`, `25,920` normal polls, `1,292` noisy TCP events including split PDUs, out-of-order delivery, and `5,448 B` retransmissions, plus 9 labeled maintenance/fault/attack incidents). Measurements include process startup, YAML config parsing, and libpcap disk I/O.

| Mode | Wall-clock time | Sustained throughput | Drops | Peak OOO RAM |
|---|---:|---:|---:|---:|
| `ot-monitor --detect` (full 5-proto + rules + dedup + IEC 62443 + MAC OUI) | **80.5 ms** | **667 kpps** | **0** | **6 B** |
| `ot-monitor --workers 1` (raw decode + TCP reassembly) | **70.2 ms** | **765 kpps** | **0** | **6 B** |
| `ot-monitor --workers 4` (flow-sharded parallel workers) | **64.8 ms** | **828 kpps** | **0** | **6 B** |

## Reproducing

```bash
# Microbenchmarks
cargo bench -p ot-proto-modbus --bench modbus_bench
cargo bench -p ot-flow --bench reassembly_bench

# Full 72-hour digital twin throughput
cargo build --release -p ot-plant-sim -p ot-monitor
./target/release/ot-plant-sim --mode pcap --timeline config/plant_timeline_72h_soak.yaml --out-pcap /tmp/plant_72h.pcap --out-truth /tmp/plant_72h.truth.jsonl --seed 2026
./target/release/ot-monitor --pcap /tmp/plant_72h.pcap --detect --registry config/registry_lab.yaml --rules config/rules/modbus_default.yaml --change-windows config/change_windows.yaml --iec62443 config/iec62443_plant.yaml > /dev/null
```
