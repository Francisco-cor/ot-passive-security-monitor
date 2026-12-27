# G4 · Monitor pasivo de seguridad OT

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust 2024](https://img.shields.io/badge/Rust-Edition%202024-orange.svg)](Cargo.toml)

Sensor pasivo de seguridad para redes industriales (OT/ICS) escrito en Rust seguro (edición 2024). Escucha tráfico desde un TAP óptico/cobre o puerto espejo (SPAN), rearma flujos TCP con memoria acotada, decodifica **Modbus/TCP** y **OPC UA**, construye inventario pasivo y líneas base por zona, detecta técnicas **MITRE ATT&CK for ICS**, evalúa zonas y conduits **IEC 62443-3-2** y exporta alertas **OCSF** a un SIEM.

> **Principio inviolable:** Este sensor **nunca transmite** paquetes hacia la red monitoreada ni opera en línea (inline / IPS).

---

## Límites de seguridad y legales

- **Solo modo pasivo:** Sin escaneos activos ni sondeos a PLCs. La interfaz de captura se configura sin dirección IP ni ARP ([`deploy/scripts/setup-capture-nic.sh`](deploy/scripts/setup-capture-nic.sh)).
- **Autorización por escrito:** No conectes este software a ninguna red ajena sin autorización escrita del propietario (alcance, fechas, retención y destrucción de datos; en México, arts. 211 bis 1 y ss. del Código Penal Federal).
- **Minimización de datos (LFPDPPP y secreto industrial):** Solo metadatos de protocolo; cifrado en reposo y constancia verificable de borrado al finalizar pilotos ([`crates/ops/src/retention.rs`](crates/ops/src/retention.rs)).
- **Sin herramientas ofensivas:** No incluye scripts ofensivos reutilizables ni guías de evasión.

---

## Arquitectura del workspace

```text
crates/
  capture/      # Frontera libpcap offline/live con contadores de descarte visibles (única crate con FFI)
  flow/         # #![forbid(unsafe_code)] · L2/L3/L4 + tabla de flujos 5-tupla + rearmado TCP acotado
  proto-modbus/ # #![forbid(unsafe_code)] · decoder zero-copy Modbus/TCP (100 % FCs públicos + excepciones)
  proto-opcua/  # #![forbid(unsafe_code)] · decoder zero-copy OPC UA UACP + analizador de políticas + evals F4
  events/       # #![forbid(unsafe_code)] · eventos normalizados + timestamps RFC 3339 UTC
  detect/       # #![forbid(unsafe_code)] · inventario pasivo (OUI), línea base por zona, reglas YAML ATT&CK y OCSF
  ops/          # #![forbid(unsafe_code)] · actualizaciones firmadas Ed25519 con rollback, flota, NTP y retención
  iec62443/     # #![forbid(unsafe_code)] · zonas/conduits IEC 62443-3-2, mapeo 3-3, puntaje de riesgo y G1/G2/G3
  cli/          # #![forbid(unsafe_code)] · binario `ot-monitor` + pipeline paralelo por shard de flujo
config/         # Reglas YAML, registro aprobado de laboratorio, ventanas de cambio y modelo IEC 62443
deploy/         # systemd endurecido (CAP_NET_RAW), Dockerfile musl, script NIC sin IP y chrony NTS
docs/           # ADRs (401–404), benchmarks, triage diferencial, runbooks e informe OPC UA
evals/          # Reporte versionado de precisión, recall y MTTD
fuzz/           # Targets libFuzzer + arbitrary (`cargo-fuzz`) y corpus semilla
tests/fixtures/ # Capturas .pcap deterministas (segmentación 2/3, multi-PDU, OOO/retransmisión, malformados)
```

---

## Rendimiento medido (F2 · `criterion`)

Detalles completos en [`docs/benchmarks.md`](docs/benchmarks.md).

| Benchmark | Latencia media | Throughput |
|---|---:|---:|
| `modbus_zero_copy/parse_fc03_request` | **6.61 ns** | **151.18 M frames/s** |
| `modbus_zero_copy/parse_fc10_write_request` | **6.63 ns** | **150.74 M frames/s** |
| `modbus_zero_copy/stream_decode_10_frames` | **89.73 ns** | **111.45 M frames/s** |
| `tcp_reassembly/in_order_1000_segments` | **19.71 µs** | **50.73 M segs/s** |
| `tcp_reassembly/out_of_order_pairs_1000_segments` | **68.84 µs** | **14.53 M segs/s** |

## Evaluación de detección (F4 · Compuerta de CI)

Reporte completo en [`evals/REPORT.md`](evals/REPORT.md) y [`evals/latest_report.json`](evals/latest_report.json).
Tasa de falsos positivos en 24 h de operación normal: **0 / día**.

| Escenario | MITRE ATT&CK for ICS | Precisión | Recall | MTTD |
|---|---|---:|---:|---:|
| `S1_discovery_fc43` | T0846 / T0888 | 1.00 | 1.00 | < 1.0 s |
| `S2_unauthorized_setpoint_write` | T0855 / T0836 | 1.00 | 1.00 | < 1.0 s |
| `S3_remote_restart_fc08` | T0816 | 1.00 | 1.00 | < 1.0 s |
| `S4_opcua_insecure_none_write` | T0830 / T0855 | 1.00 | 1.00 | < 1.0 s |
| `S5_modbus_flood_dos` | T0814 | 1.00 | 1.00 | 1.0 s |

---

## Uso rápido

```bash
# Ejecutar toda la suite (unitarias, proptest, diferencial sawp-modbus, inventario, evals F4, ops F5, IEC 62443 F6)
cargo test --workspace

# Verificar clippy estricto
cargo clippy --workspace --all-targets -- -D warnings

# Decodificar una captura pcap con 4 workers por shard de flujo
cargo run -p ot-monitor -- --pcap tests/fixtures/modbus_split_2_segments.pcap --workers 4

# Captura pasiva en vivo sobre una interfaz sin IP (requiere CAP_NET_RAW)
sudo ./deploy/scripts/setup-capture-nic.sh eth1
ot-monitor --interface eth1 --sensor sensor-cell-a-01 --zone cell-a --workers 2
```

---

## Fases completadas

- [x] **F0 (`v0.0-university`)**: Prototipo básico leyendo `.pcap` en puerto 502 (1 PDU por paquete).
- [x] **F1 (`v0.1.0-f1`)**: ADRs 401–404, `#![forbid(unsafe_code)]`, parser Modbus/TCP zero-copy (100 % FCs públicos), rearmado TCP acotado, `proptest` y fixtures `.pcap`.
- [x] **F2 (`v0.2.0-f2`)**: Targets `cargo-fuzz` + `arbitrary`, pruebas diferenciales contra `sawp-modbus` y `tshark`, captura en vivo con contadores de descarte, pipeline paralelo por flujo, `deny.toml`, CI (Miri/audit/SBOM) y benchmarks `criterion`.
- [x] **F3 (`v0.3.0-f3`)**: Inventario pasivo con OUI conciliado contra registro YAML, línea base por zona y ventanas de mantenimiento, motor declarativo de reglas ATT&CK for ICS y alertas OCSF (JSON + RFC 5424 Syslog).
- [x] **F4 (`v0.4.0-f4`)**: Decoder zero-copy OPC UA binario (`HEL`/`ACK`/`OPN`/`MSG`/`CLO`), detección de `SecurityMode::None` / políticas obsoletas / cambio de certificado, 5 escenarios de ataque y compuerta de evaluación en CI.
- [x] **F5 (`v0.5.0-f5`)**: systemd endurecido (`CAP_NET_RAW`), Dockerfile musl, script de NIC pasiva sin IP, actualizaciones firmadas Ed25519 con rollback automático, telemetría de flota + NTP autenticado, retención/borrado y runbooks.
- [x] **F6 (`v1.0.0-f6`)**: Zonas y conduits IEC 62443-3-2 como código, mapeo IEC 62443-3-3, puntaje de riesgo por activo, contratos de integración con G1/G2/G3 e informe técnico ([`docs/reports/opcua-visibility-vs-encryption.md`](docs/reports/opcua-visibility-vs-encryption.md)).
