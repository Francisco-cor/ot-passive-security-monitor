# G4 · Monitor pasivo de seguridad OT

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust 2024](https://img.shields.io/badge/Rust-Edition%202024-orange.svg)](Cargo.toml)

Sensor pasivo de seguridad para redes industriales (OT/ICS) escrito en Rust seguro (edición 2024). Escucha tráfico desde un TAP óptico/cobre o puerto espejo (SPAN), rearma flujos TCP con memoria acotada, decodifica **Modbus/TCP**, **OPC UA**, **Siemens S7comm**, **Rockwell EtherNet/IP (CIP)** y **BACnet/IP**, construye inventario pasivo con identificación de fabricante por OUI MAC, aprende líneas base por zona, correlaciona transacciones solicitud–respuesta, detecta técnicas **MITRE ATT&CK for ICS**, aplica zonas y conduits **IEC 62443-3-2**, exporta alertas **OCSF** (JSONL rotado + Syslog RFC 5424 con spool persistente en disco) e incluye una **consola de flota (`ot-fleet-server`)**.

> **Principio inviolable:** Este sensor **nunca transmite** paquetes hacia la red monitoreada ni opera en línea (inline / IPS).

---

## Límites de seguridad y legales

- **Solo modo pasivo:** Sin escaneos activos ni sondeos a PLCs. La interfaz de captura se configura sin dirección IP ni ARP ([`deploy/scripts/setup-capture-nic.sh`](deploy/scripts/setup-capture-nic.sh)).
- **Autorización por escrito:** No conectes este software a ninguna red ajena sin autorización escrita del propietario (alcance, fechas, retención y destrucción de datos; en México, arts. 211 bis 1 y ss. del Código Penal Federal).
- **Minimización de datos (LFPDPPP y secreto industrial):** Solo metadatos de protocolo; cifrado en reposo y constancia verificable de borrado al finalizar pilotos ([`crates/ops/src/retention.rs`](crates/ops/src/retention.rs)).
- **Sin herramientas ofensivas:** No incluye scripts ofensivos reutilizables ni guías de evasión.

---

## Arquitectura del workspace (11 crates)

```text
crates/
  capture/        # Frontera libpcap offline/live con contadores de descarte visibles (única crate con FFI)
  flow/           # #![forbid(unsafe_code)] · L2 MAC/VLAN, IPv4/IPv6, TCP/UDP, DPI ligero y rearmado TCP acotado
  proto-modbus/   # #![forbid(unsafe_code)] · decoder zero-copy Modbus/TCP (100 % FCs públicos + excepciones)
  proto-opcua/    # #![forbid(unsafe_code)] · decoder zero-copy OPC UA UACP + analizador de políticas + evals F4
  proto-ot-extra/ # #![forbid(unsafe_code)] · decoders zero-copy S7comm (TCP 102), EtherNet/IP CIP (TCP 44818), BACnet/IP (UDP 47808)
  events/         # #![forbid(unsafe_code)] · esquema de eventos normalizados + timestamps RFC 3339 UTC
  detect/         # #![forbid(unsafe_code)] · inventario pasivo (MAC OUI), línea base, correlator, dedup, reglas ATT&CK y OCSF
  ops/            # #![forbid(unsafe_code)] · firmas Ed25519 + rollback, flota, chronyc NTP, SIEM rotado/Syslog + DiskSpool
  iec62443/       # #![forbid(unsafe_code)] · zonas/conduits IEC 62443-3-2, mapeo 3-3, puntaje de riesgo y G1/G2/G3
  fleet-server/   # #![forbid(unsafe_code)] · plano de control `axum` + dashboard web embebido + inyector en vivo
  plant-sim/      # #![forbid(unsafe_code)] · gemelo digital de planta industrial (física, .pcap 24h/72h y servidores OT vivos)
  cli/            # #![forbid(unsafe_code)] · binario `ot-monitor` (modo raw paralelo y modo piloto multiprotocolo)
config/           # Reglas YAML, registro aprobado de laboratorio, ventanas de cambio y modelo IEC 62443
deploy/           # systemd endurecido (CAP_NET_RAW), Dockerfile musl, script NIC sin IP y chrony NTS
docs/             # ADRs (401–404), benchmarks, triage diferencial, runbooks e informe OPC UA
evals/            # Reporte versionado de precisión, recall y MTTD
fuzz/             # Targets libFuzzer + arbitrary (`cargo-fuzz`) y corpus semilla
tests/fixtures/   # Capturas .pcap deterministas (Modbus segmentado/OOO/malformados + piloto multiprotocolo)
```

---

## Rendimiento medido (`criterion`)

Detalles completos en [`docs/benchmarks.md`](docs/benchmarks.md).

| Benchmark | Latencia media | Throughput |
|---|---:|---:|
| `modbus_zero_copy/parse_fc03_request` | **6.61 ns** | **151.18 M frames/s** |
| `modbus_zero_copy/parse_fc10_write_request` | **6.63 ns** | **150.74 M frames/s** |
| `modbus_zero_copy/stream_decode_10_frames` | **89.73 ns** | **111.45 M frames/s** |
| `tcp_reassembly/in_order_1000_segments` | **19.71 µs** | **50.73 M segs/s** |
| `tcp_reassembly/out_of_order_pairs_1000_segments` | **68.84 µs** | **14.53 M segs/s** |

## Evaluación de detección (Compuerta de CI)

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
# 1. Ejecutar toda la suite (unitarias, proptest, sawp-modbus, evals F4, piloto E2E 5 protocolos, stress 100k segs, fleet API)
cargo test --workspace

# 2. Verificar formato y clippy estricto
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# 3. Modo piloto multiprotocolo (Modbus + OPC UA + S7comm + EtherNet/IP + BACnet/IP + MAC OUI + IEC 62443 + SIEM)
cargo run -p ot-monitor -- \
  --pcap tests/fixtures/pilot_multi_protocol.pcap \
  --detect \
  --registry config/registry_lab.yaml \
  --rules config/rules/modbus_default.yaml \
  --iec62443 config/iec62443_plant.yaml \
  --alerts-out /tmp/g4-alerts.jsonl \
  --inventory-out /tmp/g4-inventory.json

# 4. Modo shadow / calibración de primera semana (aprende línea base sin disparar alertas al SOC)
cargo run -p ot-monitor -- \
  --pcap tests/fixtures/pilot_multi_protocol.pcap \
  --shadow \
  --registry config/registry_lab.yaml \
  --learn-baseline-out /tmp/cell-a-baseline.yaml

# 5. Consola de flota y dashboard web embebido (http://127.0.0.1:8080)
cargo run -p ot-fleet-server

# 6. Gemelo digital de planta industrial (24 h deterministas a .pcap + truth.jsonl en < 1 s)
cargo run -p ot-plant-sim -- --mode pcap --timeline config/plant_timeline_24h.yaml --out-pcap /tmp/plant_24h.pcap --out-truth /tmp/plant_24h.truth.jsonl

# 7. Gemelo digital en tiempo real (5 servidores OT vivos + física 1 Hz + inyector HTTP en :8090)
cargo run -p ot-plant-sim -- --mode live
# O levantar todo el laboratorio aislado con Docker:
docker compose -f deploy/docker-compose.lab.yml up --build

# 8. Captura pasiva en vivo sobre interfaz sin IP (Linux con CAP_NET_RAW)
sudo ./deploy/scripts/setup-capture-nic.sh eth1
ot-monitor --interface eth1 --detect --sensor sensor-cell-a-01 --zone cell-a \
  --registry /etc/ot-monitor/registry.yaml \
  --signed-rules /etc/ot-monitor/rules.signed.json --verify-key <64-hex-ed25519-pubkey> \
  --syslog-target 10.10.2.50:514 --syslog-tcp
```

---

## Roadmap completado

- [x] **F0 (`v0.0-university`)**: Prototipo básico leyendo `.pcap` en puerto 502 (1 PDU por paquete).
- [x] **F1 (`v0.1.0-f1`)**: ADRs 401–404, `#![forbid(unsafe_code)]`, parser Modbus/TCP zero-copy (100 % FCs públicos), rearmado TCP acotado, `proptest` y fixtures `.pcap`.
- [x] **F2 (`v0.2.0-f2`)**: Targets `cargo-fuzz` + `arbitrary`, pruebas diferenciales contra `sawp-modbus` y `tshark`, captura en vivo con contadores de descarte, pipeline paralelo por flujo, `deny.toml`, CI (Miri/audit/SBOM) y benchmarks `criterion`.
- [x] **F3 (`v0.3.0-f3`)**: Inventario pasivo con OUI conciliado contra registro YAML, línea base por zona y ventanas de mantenimiento, motor declarativo de reglas ATT&CK for ICS y alertas OCSF (JSON + RFC 5424 Syslog).
- [x] **F4 (`v0.4.0-f4`)**: Decoder zero-copy OPC UA binario (`HEL`/`ACK`/`OPN`/`MSG`/`CLO`), detección de `SecurityMode::None` / políticas obsoletas / cambio de certificado, 5 escenarios de ataque y compuerta de evaluación en CI.
- [x] **F5 (`v0.5.0-f5`)**: systemd endurecido (`CAP_NET_RAW`), Dockerfile musl, script de NIC pasiva sin IP, actualizaciones firmadas Ed25519 con rollback automático, telemetría de flota + NTP autenticado, retención/borrado y runbooks.
- [x] **F6 (`v1.0.0-f6`)**: Zonas y conduits IEC 62443-3-2 como código, mapeo IEC 62443-3-3, puntaje de riesgo por activo, contratos de integración con G1/G2/G3 e informe técnico ([`docs/reports/opcua-visibility-vs-encryption.md`](docs/reports/opcua-visibility-vs-encryption.md)).
- [x] **v2.0 Pilot-Ready (`v2.0.0-pilot-ready`)**: Cableado completo del binario `ot-monitor` (5 protocolos OT: Modbus/TCP, OPC UA, S7comm, EtherNet/IP CIP, BACnet/IP), propagación real de MAC OUI + DPI ligero, correlator Modbus Request↔Response, deduplicación de alertas, modo shadow, `RotatedJsonlSink` + `SyslogSiemClient` con `DiskSpool`, `chronyc` tracking, `SIGINT`/`SIGTERM`, consola web `ot-fleet-server` (`axum`), prueba E2E multiprotocolo y stress test de 102,400 segmentos acotados.
- [x] **v2.1 Digital Twin Plant (`v2.1.0-plant-twin`)**: Gemelo digital de planta industrial ([`crates/plant-sim`](crates/plant-sim/src/lib.rs)) con física de 4 subsistemas (prensa, horno PID, banda, chiller), turnos, ventanas de mantenimiento, ruido TCP real, fallas operativas y kill-chain ATT&CK; síntesis 24 h/72 h + evaluación automática en CI (**recall 1.00, 0 falsos positivos, MTTD ≤ 1 s**), servidores OT vivos, inyector HTTP en dashboard y [`deploy/docker-compose.lab.yml`](deploy/docker-compose.lab.yml).
