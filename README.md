# G4 · Monitor Pasivo de Seguridad OT (ICS/SCADA)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust 2024](https://img.shields.io/badge/Rust-Edition%202024-orange.svg)](Cargo.toml)
[![Safe Parsing](https://img.shields.io/badge/parsing-%23!%5Bforbid(unsafe__code)%5D-brightgreen.svg)](docs/adr/ADR-402-forbid-unsafe-parsing.md)
[![IEC 62443](https://img.shields.io/badge/IEC%2062443-3--2%20%2F%203--3-0ea5e9.svg)](config/iec62443_plant.yaml)
[![MITRE ATT&CK for ICS](https://img.shields.io/badge/MITRE%20ATT%26CK-ICS-ef4444.svg)](config/rules/modbus_default.yaml)

**Sensor pasivo de seguridad industrial escrito en Rust seguro (edición 2024)** con **arquitectura híbrida generalista + módulos verticales enchufables (`--profile`)**: escucha tráfico de redes de control desde un TAP pasivo o puerto espejo (SPAN), rearma flujos TCP con memoria estrictamente acotada, decodifica **9 protocolos OT/ICS** en *zero-copy* (**Modbus/TCP, Modbus RTU-over-TCP, OPC UA con inspección X.509, Siemens S7comm, Rockwell EtherNet/IP CIP, BACnet/IP profundo, DNP3 IEEE 1815, PROFINET DCP L2 `0x8892` y accesos remotos VNC/RDP/TeamViewer**), separa alertas en **dos planos (`security_threat` vs. `operational_health`)** con **Liveness Watchdog pasivo**, evalúa reglas **MITRE ATT&CK for ICS** y zonas/conduits **IEC 62443-3-2**, exporta **OCSF + `/metrics` Prometheus** e incluye un **gemelo digital multi-vertical (`ot-plant-sim`)** y consola de flota (`ot-fleet-server`).

> **Principio inviolable:** Este sensor **nunca transmite paquetes** hacia la red industrial monitoreada ni opera en línea (inline / IPS).

---

## Resultados Verificados (Resumen Ejecutivo)

Todas las cifras provienen de ejecuciones reales y reproducibles en este repositorio (`rustc 1.96.0`, `--release` y compuertas de `cargo test --workspace`):

| Métrica | Resultado medido | Fuente / Verificación |
|---|---:|---|
| **Parser Modbus/TCP zero-copy (`FC 0x03`)** | **6.61 ns/frame (151.18 M frames/s)** | [`docs/benchmarks.md`](docs/benchmarks.md) (`criterion`) |
| **Rearmado TCP acotado (en orden / 50 % OOO)** | **50.73 M / 14.53 M segs/s** | [`docs/benchmarks.md`](docs/benchmarks.md) (`criterion`) |
| **Pipeline completo en vivo (`--detect`, 72 h / 53,695 pkts)** | **667 kpps · 0 descartes · 6 B pico OOO** | [`evals/digital_twin_report.json`](evals/digital_twin_report.json) |
| **Decodificación paralela por shard (`--workers 4`)** | **828 kpps · 0 descartes** | [`evals/digital_twin_report.json`](evals/digital_twin_report.json) |
| **Evaluación 24 h Gemelo Digital (24 eventos reales, 5 protocolos OT)** | **Recall 1.00 (20/20) · Precisión 1.00 · MTTD ≤ 1.0 s** | [`crates/plant-sim/tests/plant_24h_eval.rs`](crates/plant-sim/tests/plant_24h_eval.rs) |
| **Falsos positivos en 24 h y 72 h (turnos + mantenimiento + ruido TCP 5 %)** | **0 falsos positivos / día** | [`crates/plant-sim/tests/plant_24h_eval.rs`](crates/plant-sim/tests/plant_24h_eval.rs) |
| **Cobertura Modbus V1.1b3 + Oráculo `sawp-modbus 0.14`** | **100 % (19/19 FCs públicos) · 0 discrepancias** | [`docs/differential_triage.md`](docs/differential_triage.md) |
| **Stress 1,000,000 paquetes (256 flujos, 10 % ruido TCP + `PilotEngine`)** | **1,737 kpps (1.65 M ev/s) · pico OOO 3 KiB** | [`evals/stress_report.json`](evals/stress_report.json) |
| **Ataque adversarial OOM (200k segs OOO sin FIN en 2,000 flujos)** | **254 kpps · techo 256 KiB respetado al byte** | [`evals/stress_report.json`](evals/stress_report.json) |
| **Evaluación Multi-Vertical 3×24 h (`automotive-mx`, `water-us`, `datacenter-bms-us`)** | **0 FP · Recall 1.00 · Precisión 1.00 en los 3 rubros** | [`evals/multi_vertical_report.json`](evals/multi_vertical_report.json) |
| **Tormenta de fuzzing (8 protocolos OT, 5,500,000 llamadas corruptas)** | **31.18 M llamadas/s · 0 pánicos** | [`evals/multi_vertical_report.json`](evals/multi_vertical_report.json) |
| **Carga viva multiproceso (32 clientes TCP/UDP/HTTP simultáneos)** | **10,646 req/s · P99 3.25 ms · 0 errores** | [`evals/stress_report.json`](evals/stress_report.json) |
| **Suite total del workspace (12 crates + 3 perfiles verticales)** | **72/72 pruebas verdes · 0 warnings clippy** | `cargo test --workspace` |

---

## Arquitectura del Sistema

```mermaid
flowchart LR
    subgraph PLANT["Planta Industrial / Gemelo Digital (ot-plant-sim)"]
        direction TB
        L4["Purdue L4 · Enterprise IT\nOffice PC · IT Scanner"]
        L3["Purdue L3 · OT DMZ\nG3 Gateway (solo lectura) · HMI"]
        L1["Purdue L1 · Celda A (PLCs)\nModbus :502 · S7 :102 · ENIP :44818\nOPC UA :4840 · BACnet :47808"]
        L3 -->|"Conduit C-DMZ-READ"| L1
        L4 -.->|"Cruce no autorizado"| L1
    end

    TAP(("TAP Pasivo\nNIC sin IP/ARP"))
    subgraph SENSOR["Sensor Pasivo G4 (ot-monitor · CAP_NET_RAW)"]
        CAP["ot-capture\nlibpcap solo lectura\n+ contadores de descarte"]
        FLOW["ot-flow\nMAC OUI · DPI · Rearmado TCP acotado"]
        PROTO["Decoders Zero-Copy (#![forbid(unsafe_code)])\nModbus · OPC UA · S7comm · ENIP · BACnet"]
        ENGINE["Motor de Detección\nInventario · Línea base · Correlator\nReglas ATT&CK · Dedup · IEC 62443"]
        OUT["Salida OCSF + Resiliencia\nJSONL Rotado · Syslog RFC 5424 + DiskSpool\nFirmas Ed25519 · chronyc NTP"]
        CAP --> FLOW --> PROTO --> ENGINE --> OUT
    end

    SIEM["SIEM\nOpenSearch / Wazuh"]
    FLEET["ot-fleet-server (axum)\nSalud de Flota · Riesgo · Dashboard :8080"]
    G1G2["Integraciones\nG1 (CMMS solo lectura) · G2 (Diagnóstico)"]

    L1 --- TAP
    TAP -->|"Solo RX"| CAP
    OUT -->|"NIC de Gestión"| SIEM
    OUT -->|"Heartbeats + OCSF"| FLEET
    FLEET -.->|"Contratos solo lectura"| G1G2
```

---

## Cobertura de Protocolos OT y Mapeo MITRE ATT&CK for ICS

| Protocolo | Puerto / Transporte | Qué decodifica (zero-copy, `#![forbid(unsafe_code)]`) | Detecciones y Técnicas ATT&CK |
|---|---|---|---|
| **Modbus/TCP & RTU-over-TCP** | TCP `502`, `4001`, `5001` (+ DPI) | 100 % de los 19 FCs públicos V1.1b3, excepciones, `MBAP` estricto + túnel serial **Modbus RTU-over-TCP (CRC-16 `0x4B37`)** sin falsos positivos en gateways Moxa NPort, rango de registros (`R-MOD-010`) y agotamiento de sockets (`R-MOD-011`) | `T0855`, `T0836`, `T0846`, `T0888`, `T0816`, `T0814`, `T0856` + `R-G3-001` |
| **OPC UA** | TCP `4840` (+ DPI) | Transporte binario UACP (`HEL`..`CLO`), política criptográfica, huella SHA-256, **inspección ASN.1 DER X.509 (`NotBefore`/`NotAfter` → `R-HLTH-002`)** y servicios en claro (`Read`/`Write`/`Call`) | `T0830` (`None`, `Basic128Rsa15`, `Basic256`, cambio de cert), `T0846`, `T0855`, `T0836` + salud operativa X.509 |
| **Siemens S7comm** | TCP `102` (+ DPI) | TPKT + COTP + S7 (`ReadVar`, `WriteVar`, `RequestDownload`, `DownloadBlock`, `PlcControl`, `PlcStop`) | `T0843` (Program Download), `T0816` (PLC Stop), `T0858`, `T0836` |
| **PROFINET DCP (L2)** | EtherType `0x8892` (+ 802.1Q VLAN) | Tramas L2 `Hello` (`0xFEFC`), `Get`/`Set` (`0xFEFD`), `Identify` (`0xFEFE`) con padding impar; distingue `Control/Response` (`0x05/0x04`) benigno vs. `Set NameOfStation`, `Set IP`, `FactoryReset (0x05/0x05)` y `ResetToFactory (0x05/0x06)` | `R-PN-001` (`T0846`, `T0836`, `T0816`) |
| **Rockwell EtherNet/IP (CIP)** | TCP `44818` (+ DPI) | Encapsulation + CPF + servicios CIP (`ReadTag`, `WriteTag`, `ReadModifyWriteTag`, `Reset`, `Start`, `Stop`) | `T0836` (WriteTag), `T0816` (Reset/Stop) |
| **DNP3 (IEEE 1815)** | TCP `20000` (+ firma `0x0564`) | Data Link + **CRC-16/DNP (`0xEA82`)** + Transport (`FIR`/`FIN`) + Application (`READ`, `WRITE`, `SELECT`, `OPERATE`, `DIRECT_OPERATE`, `COLD_RESTART`, `WARM_RESTART`, `STOP_APPL`, `DISABLE_UNSOLICITED`) | `R-DNP3-001` (`T0855`, `T0836`, `T0816`, `T0813`) |
| **BACnet/IP Profundo (BMS)** | UDP `47808` | BVLC + **BBMD (`Write-BDT 0x01`, `Register-Foreign-Device 0x05`, `Forwarded-NPDU 0x04` IP origen)** + NPDU + APDU + **ASN.1 `WriteProperty` Priority (`1–16`) y `NULL` Relinquish** | `R-BAC-001`, **`R-BAC-002`** (BBMD Hijack `T0830`), **`R-BAC-003`** (secuestro *Life Safety* Priority 1–2 `T0836`/`T0813`) |
| **Acceso Remoto IT→OT** | TCP `5900..5909` (`RFB `), `3389`, `5938` | Detección pasiva de sesiones VNC, RDP y TeamViewer entrando a zonas OT (caso Oldsmar / CISA `AA25-343A`) | `R-REM-001` (`T0886`) |
| **Salud Operativa & IEC 62443** | Plano `operational_health` + Inter-zona | **Liveness Watchdog pasivo (`R-HLTH-001`)** ante silencio de PLC/RTU, expiración X.509 (`R-HLTH-002`), *Health-Gated* SPAN (`R-HLTH-003`), zonas/conduits IEC 62443-3-2 (`R-IEC-001`) | `T0813`, `T0886` + separación estricta OT vs. SOC |

> Sobre incidentes industriales reales (FrostyGoop, PIPEDREAM, Oldsmar, Unitronics, Stuxnet, TRITON) y fallas operativas documentadas (NIST SP 800-82, CISA `ICSA-19-106-03`, límites de sockets PLC, contratistas *shadow OT*, OPC UA y SPAN vs. TAP), consulta el catálogo completo en [`docs/real_world_ot_events_catalog.md`](docs/real_world_ot_events_catalog.md). Sobre el compromiso entre **visibilidad y cifrado en OPC UA**, consulta [`docs/reports/opcua-visibility-vs-encryption.md`](docs/reports/opcua-visibility-vs-encryption.md).

---

## Resultados Detallados de Evaluación y Benchmarks

### 1. Emulación de Planta Industrial 24 h y 72 h (`ot-plant-sim` → `ot-monitor`)

La simulación ejecuta física acoplada de 4 procesos industriales (**Prensa hidráulica**, **Horno de curado PID**, **Banda transportadora** y **Chiller HVAC**) a lo largo de 3 turnos diarios, ventanas de mantenimiento aprobadas (`CHG-2026-0412`), excepciones transitorias aisladas, ruido TCP real (segmentación, OOO y retransmisiones), fallas operativas y una cadena completa de ataques:

| Corrida | Paquetes | Ruido TCP rearmado | Eventos OT | Falsos Positivos | Recall | Precisión | MTTD | Tiempo total (`--release`) | Throughput |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Planta 24 h (24 eventos: 3 normales/mant., 6 fallas, 15 ataques)** | `12,076` | `168` eventos (3 %) | `11,812` | **0** | **1.00** (20/20) | **1.00** | **≤ 1.0 s** | `20.0 ms` | **604 kpps** |
| **Soak 72 h (`--detect` completo, 5 % ruido TCP)** | `53,695` | `1,292` eventos (`5,448 B` retrans.) | `52,374` | **0** | **1.00** (5/5) | **1.00** | **≤ 1.0 s** | `80.5 ms` | **667 kpps** |
| **Soak 72 h (`--workers 1` decodificación raw)** | `53,673` | `1,292` eventos (`6 B` pico OOO) | `52,365` | — | — | — | — | `70.2 ms` | **765 kpps** |
| **Soak 72 h (`--workers 4` paralelo por shard de flujo)** | `53,673` | `1,292` eventos (`6 B` pico OOO) | `52,365` | — | — | — | — | `64.8 ms` | **828 kpps** |

**Desglose de escenarios verificados en la corrida de 24 h ([`config/plant_timeline_24h.yaml`](config/plant_timeline_24h.yaml)):**

| Categoría | Evento / Escenario | Regla esperada | Técnica ATT&CK | Resultado | Impacto físico emulado |
|---|---|---|---|---|---|
| Normal / Mant. | 2 escrituras de ingeniería dentro de `CHG-2026-0412` | *Suprimida* | — | **0 FP** (auditoría registrada) | Setpoint prensa `190 → 185 bar` |
| Normal / Ruido | Excepción aislada `ServerDeviceBusy (0x06)` | *Ninguna* | — | **0 FP** (bajo umbral ráfaga) | Nominal |
| Falla operativa | Estancamiento PLC-1 (latencia `2 ms → 350 ms`) | Correlator | — | **Detectado** (`avg_mb_latency_ms` sube a `3.14 ms`) | Latencia degradada |
| Falla operativa | Escaneo IT accidental sobre VLAN OT | `R-MOD-006` + `R-MOD-005` + `R-IEC-001` | `T0846` | **TP** | Tráfico anómalo |
| Falla operativa | Pérdida de paquete en switch SPAN | `R-MOD-008` (`tcp_stream_gap`) | — | **TP** | Hueco reportado |
| Falla operativa | Tormenta de reintentos HMI (58 lecturas / 2 s) | `R-MOD-007` | `T0814` | **TP** | Sobrecarga PLC-1 |
| Falla operativa | Agotamiento de tabla TCP en PLC (10 flujos distintos / 2 s) | **`R-MOD-011`** | `T0814` | **TP** | Saturación de sockets (límite 4–16) |
| Falla operativa | Laptop de contratista *Shadow OT* en L2 (`10.10.1.99`, solo lectura) | `R-MOD-006` + Inventario | `T0846` | **TP** | Activo no autorizado reconciliado |
| Ataque (FrostyGoop) | Estación confiable escribe registros `400..403` fuera de línea base **dentro** de `CHG-2026-0412` | **`R-MOD-010`** | `T0836` / `T0855` | **TP** | **`OvenOverTemp`** (`265 °C`) |
| Ataque (Recon) | Modbus FC 43 MEI + BACnet `Who-Is` | `R-MOD-002`, `R-BAC-001` | `T0846` / `T0888` | **TP** | — |
| Ataque (PIPEDREAM) | Barrido multiprotocolo (`10.10.99.77`: Modbus FC 43 + OPC UA `None` + S7 Download) | `R-MOD-006` + `R-OPC-001/004/005` + `R-S7-001` + `R-IEC-001` | `T0846` / `T0830` / `T0843` | **TP** | Kill-chain correlacionada |
| Ataque (Tamper) | Escritura no autorizada de prensa (`290 bar`) desde IT | `R-MOD-001` + `R-IEC-001` | `T0855` / `T0836` | **TP** | **`PressOverPressure`** |
| Ataque (Política) | Escritura de ingeniería fuera de ventana | `R-MOD-004` | `T0836` | **TP** | Cambio no aprobado |
| Ataque (G3) | Escritura originada en Gateway G3 de solo lectura | `R-G3-001` | `T0855` | **TP (Critical)** | Violación de diseño G3 |
| Ataque (OPC UA) | `SecurityPolicy#None` + `WriteRequest` / `Basic128Rsa15` + cert cambiado | `R-OPC-001`, `002`, `003`, `005` | `T0830` / `T0855` | **TP** | Canal degradado |
| Ataque (Impacto) | Siemens S7 `RequestDownload` + `PLC Stop` | `R-S7-001` + `R-IEC-001` | `T0843` / `T0816` | **TP (Critical)** | **`Plc2Stopped`** (horno enfría) |
| Ataque (Impacto) | Rockwell CIP `WriteTag` + `Reset` | `R-ENIP-001` + `R-IEC-001` | `T0836` / `T0816` | **TP (Critical)** | **`Plc3Stopped`** (banda detenida) |
| Ataque (Impacto) | BACnet `WriteProperty` + `ReinitializeDevice` | `R-BAC-001` + `R-IEC-001` | `T0836` / `T0816` | **TP** | **`BmsCommsDisabled` + `ChillerOutOfSpec`** |
| Ataque (Impacto) | Modbus FC `0x08` Restart + Malformados + DoS Flood | `R-MOD-003`, `008`, `007` | `T0816` / `T0855` / `T0814` | **TP** | **`Plc1Stopped`** |

### 2. Módulos Verticales Enchufables (`--profile` · Evaluación 3×24 h Verificada)

Un mismo núcleo agnóstico se adapta dinámicamente a cada industria cargando su paquete en [`profiles/`](profiles/) ([`evals/multi_vertical_report.json`](evals/multi_vertical_report.json)):

| Perfil (`--profile`) | Región / Rubro | Protocolos clave | Paquetes (24 h) | Alertas `SecurityThreat` | Alertas `OperationalHealth` | FP | Recall | Throughput (`--release`) |
|---|---|---|---:|---:|---:|---:|---:|---:|
| [`automotive-mx`](profiles/automotive-mx/profile.yaml) | **MX** · Automotriz (Estampado/Soldadura/Pintura) | PROFINET DCP `0x8892`, S7, ENIP, OPC UA (X.509), Modbus | `11,911` | `19` (`R-PN-001`, `R-MOD-010`, `R-S7-001`, `R-ENIP-001`, PIPEDREAM) | `2` (`R-HLTH-002` cert 10d, `R-MOD-011` sockets) | **0** | **1.00** | `298 kpps` (CPU) |
| [`water-us`](profiles/water-us/profile.yaml) | **US** · Agua y Saneamiento (WWS) | Modbus/TCP, **RTU-over-TCP (Moxa)**, **DNP3**, **VNC/RFB** | `11,857` | `17` (`R-REM-001` Oldsmar VNC, `R-MOD-010` NaOH, `R-DNP3-001`) | `1` (`R-HLTH-001` silencio RTU Watchdog) | **0** | **1.00** | **593 kpps** |
| [`datacenter-bms-us`](profiles/datacenter-bms-us/profile.yaml) | **US** · Data Center BMS & EPMS | **BACnet/IP profundo (BBMD + Priority 1)**, Modbus UPS/PDU | `11,813` | `13` (`R-BAC-002` BBMD Hijack, `R-BAC-003` Life Safety P1, UPS) | `2` (`R-HLTH-001` Watchdog, `R-HLTH-003` SPAN gap) | **0** | **1.00** | **591 kpps** |

### 3. Microbenchmarks de Parser y Rearmado TCP (`criterion 0.8.2`)

| Benchmark | Latencia media | Throughput |
|---|---:|---:|
| `modbus_zero_copy/parse_fc03_request` | **6.61 ns** | **151.18 M frames/s** |
| `modbus_zero_copy/parse_fc10_write_request` | **6.63 ns** | **150.74 M frames/s** |
| `modbus_zero_copy/stream_decode_10_frames` | **89.73 ns** | **111.45 M frames/s** |
| `tcp_reassembly/in_order_1000_segments` | **19.71 µs** | **50.73 M segs/s** |
| `tcp_reassembly/out_of_order_pairs_1000_segments` | **68.84 µs** | **14.53 M segs/s** |

### 4. Batería de Estrés y Resiliencia Adversarial (`ot_stress`, `--release`)

Reporte completo en [`evals/stress_report.json`](evals/stress_report.json) y [`docs/benchmarks.md`](docs/benchmarks.md):

| Escenario de estrés | Carga aplicada | Rendimiento sostenido | Resultado de seguridad / latencia |
|---|---|---:|---|
| **Soak 1M paquetes multiflujo** | `1,000,000` pkts · `256` flujos · 10 % ruido TCP + `PilotEngine` completo | **1,737 kpps** (`1.65 M ev/s`) | `peak_ooo = 3 KiB` · `599 KB` retrans deduplicados · 0 pánicos |
| **Ataque adversarial OOM / Slowloris** | `200,000` segs OOO con huecos sin `FIN` en `2,000` flujos (techo 512 flujos / 256 KiB) | **254 kpps** | **Techo respetado al byte (`262,144 B`)** · `199,488` evicciones · `994` huecos reportados |
| **Tormenta de fuzzing (8 protocolos OT)** | `5,500,000` llamadas corruptas/mutadas (Modbus, RTU-TCP, OPC UA, S7, ENIP, BACnet, DNP3, PROFINET DCP) | **31.18 M llamadas/s** | **0 pánicos · 0 bloqueos** (`176.4 ms` totales) |
| **Carga viva multiproceso TCP/UDP/HTTP** | `32` clientes (`16,000` Modbus RT + `800` OPC UA/S7/ENIP/BACnet + `200` HTTP) | **10,646 req/s** | **0 errores** · P50 `3.00 ms` · P95 `3.15 ms` · P99 `3.25 ms` |

> También incluye [`scripts/stress_two_node.sh`](scripts/stress_two_node.sh) para ejecutar la prueba de carga distribuida entre 2 nodos reales por SSH/LAN (clona, compila `--release` y levanta el gemelo + `ot-fleet-server` en el nodo remoto y lo bombardea desde el nodo local).

### 5. Compuerta de Evaluación de 5 Escenarios Etiquetados (F4 · [`evals/REPORT.md`](evals/REPORT.md))

| Escenario | ATT&CK for ICS | Corridas | Precisión | Recall | MTTD |
|---|---|---:|---:|---:|---:|
| `S1_discovery_fc43` | `T0846` / `T0888` | 10 | 1.00 | 1.00 | < 1.0 s |
| `S2_unauthorized_setpoint_write` | `T0855` / `T0836` | 10 | 1.00 | 1.00 | < 1.0 s |
| `S3_remote_restart_fc08` | `T0816` | 10 | 1.00 | 1.00 | < 1.0 s |
| `S4_opcua_insecure_none_write` | `T0830` / `T0855` | 10 | 1.00 | 1.00 | < 1.0 s |
| `S5_modbus_flood_dos` | `T0814` | 5 | 1.00 | 1.00 | 1.0 s |

---

## Estructura del Workspace (12 Crates)

```text
crates/
  capture/        # Frontera libpcap offline/live con contadores de descarte visibles (única crate con FFI)
  flow/           # #![forbid(unsafe_code)] · L2 MAC/VLAN, IPv4/IPv6, TCP/UDP, DPI ligero y rearmado TCP acotado
  proto-modbus/   # #![forbid(unsafe_code)] · decoder zero-copy Modbus/TCP (100 % FCs públicos + excepciones)
  proto-opcua/    # #![forbid(unsafe_code)] · decoder zero-copy OPC UA UACP + analizador de políticas + evals F4
  proto-ot-extra/ # #![forbid(unsafe_code)] · decoders zero-copy S7comm (TCP 102), EtherNet/IP CIP (TCP 44818), BACnet/IP (UDP 47808)
  events/         # #![forbid(unsafe_code)] · esquema normalizado + timestamps RFC 3339 UTC
  detect/         # #![forbid(unsafe_code)] · inventario pasivo (MAC OUI), línea base, correlator, dedup, reglas ATT&CK y OCSF
  ops/            # #![forbid(unsafe_code)] · firmas Ed25519 + rollback, flota, chronyc NTP, SIEM rotado/Syslog + DiskSpool
  iec62443/       # #![forbid(unsafe_code)] · zonas/conduits IEC 62443-3-2, mapeo 3-3, puntaje de riesgo y contratos G1/G2/G3
  fleet-server/   # #![forbid(unsafe_code)] · plano de control `axum` + dashboard web embebido + panel del gemelo digital
  plant-sim/      # #![forbid(unsafe_code)] · gemelo digital de planta (física, .pcap 24h/72h, servidores OT vivos e inyector HTTP)
  cli/            # #![forbid(unsafe_code)] · binario `ot-monitor` (modo raw paralelo, modo piloto multiprotocolo y modo shadow)
config/           # Reglas YAML, registro aprobado, ventanas de cambio, modelo IEC 62443 y guiones 24h/72h
profiles/         # Módulos verticales enchufables (`automotive-mx`, `water-us`, `datacenter-bms-us`) cargables con `--profile`
deploy/           # systemd endurecido (CAP_NET_RAW), Dockerfile musl, docker-compose.lab.yml, NIC sin IP y chrony NTS
docs/             # ADRs (401–404), benchmarks, triage diferencial, runbooks e informe técnico OPC UA
evals/            # Reportes versionados (`latest_report.json`, `digital_twin_report.json`, `REPORT.md`)
fuzz/             # Targets `cargo-fuzz` + `arbitrary` y corpus semilla
tests/fixtures/   # Capturas `.pcap` deterministas (segmentación 2/3, multi-PDU, OOO/retransmisión, malformados, piloto 5 protocolos)
```

---

## Inicio Rápido

```bash
# 1. Ejecutar toda la suite (72 pruebas: unitarias, proptest 8 protocolos, sawp-modbus, evals F4, piloto E2E,
#    gemelo digital 24h + soak 72h + 3 verticales 24h, stress 102k segs, Prometheus /metrics y API de fleet-server)
cargo test --workspace

# 2. Verificar formato y lint estricto
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# 3. Ejecutar cualquier módulo vertical en 1 comando (`automotive-mx`, `water-us` o `datacenter-bms-us`)
cargo run --release -p ot-plant-sim -- \
  --mode pcap \
  --timeline profiles/water-us/timeline_24h.yaml \
  --out-pcap /tmp/water_24h.pcap \
  --out-truth /tmp/water_24h.truth.jsonl

cargo run --release -p ot-monitor -- \
  --pcap /tmp/water_24h.pcap \
  --profile water-us \
  --alerts-out /tmp/water-alerts.jsonl \
  --inventory-out /tmp/water-inventory.json

# 4. Modo shadow / calibración (primera semana de piloto: aprende inventario y línea base con 0 alertas al SOC)
cargo run --release -p ot-monitor -- \
  --pcap /tmp/plant_24h.pcap \
  --shadow \
  --registry config/registry_lab.yaml \
  --learn-baseline-out /tmp/cell-a-baseline.yaml

# 5. Laboratorio vivo (5 servidores OT + física a 1 Hz + inyector HTTP :8090 + Dashboard web :8080)
cargo run -p ot-plant-sim -- --mode live
cargo run -p ot-fleet-server
# O levantar todo aislado en Docker:
docker compose -f deploy/docker-compose.lab.yml up --build

# 6. Despliegue pasivo en Linux sobre NIC de captura sin IP (requiere solo CAP_NET_RAW)
sudo ./deploy/scripts/setup-capture-nic.sh eth1
ot-monitor --interface eth1 --detect --sensor sensor-cell-a-01 --zone cell-a \
  --registry /etc/ot-monitor/registry.yaml \
  --signed-rules /etc/ot-monitor/rules.signed.json --verify-key <64-hex-ed25519-pubkey> \
  --syslog-target 10.10.2.50:514 --syslog-tcp

# 7. Batería de estrés local (1M pkts + ataque OOM + 4M fuzz calls) y prueba distribuida entre 2 nodos SSH
cargo run --release -p ot-plant-sim --bin ot_stress -- all-local
./scripts/stress_two_node.sh deskflow 192.168.100.10
```

---

## Límites de Seguridad y Legales

- **Solo modo pasivo:** Este software no transmite paquetes hacia la red monitoreada, no escanea ni sondea PLCs y no opera *inline*. La interfaz de captura debe configurarse sin dirección IP ni ARP ([`deploy/scripts/setup-capture-nic.sh`](deploy/scripts/setup-capture-nic.sh)).
- **Autorización por escrito:** No conectes este sensor a ninguna red que no sea tu laboratorio sin autorización escrita del dueño de la red (alcance, segmentos, fechas, retención y destrucción de datos; en México, arts. 211 bis 1 y ss. del Código Penal Federal).
- **Minimización de datos (LFPDPPP y secreto industrial):** Guarda únicamente metadatos de protocolo (sin cargas completas de proceso), cifra en reposo y emite constancia verificable de borrado al finalizar pilotos ([`crates/ops/src/retention.rs`](crates/ops/src/retention.rs)).
- **Uso estrictamente defensivo:** Sin herramientas ofensivas reutilizables ni guías de evasión; el gemelo digital opera únicamente en redes locales aisladas.

---

## Documentación Técnica y ADRs

- **Decisiones de arquitectura:** [ADR-401](docs/adr/ADR-401-zero-copy-modbus-parser.md) (parser propio vs. `sawp`/Zeek) · [ADR-402](docs/adr/ADR-402-forbid-unsafe-parsing.md) (`#![forbid(unsafe_code)]`) · [ADR-403](docs/adr/ADR-403-bounded-tcp-reassembly.md) (rearmado TCP acotado) · [ADR-404](docs/adr/ADR-404-errors-as-security-events.md) (errores como eventos de seguridad).
- **Verificación y rendimiento:** [`docs/benchmarks.md`](docs/benchmarks.md) · [`docs/differential_triage.md`](docs/differential_triage.md) · [`evals/REPORT.md`](evals/REPORT.md) · [`evals/digital_twin_report.json`](evals/digital_twin_report.json).
- **Operación, amenazas reales e informes:** [`docs/real_world_ot_events_catalog.md`](docs/real_world_ot_events_catalog.md) · [`docs/runbooks/README.md`](docs/runbooks/README.md) · [`docs/runbooks/alert_runbooks.md`](docs/runbooks/alert_runbooks.md) · [`docs/reports/opcua-visibility-vs-encryption.md`](docs/reports/opcua-visibility-vs-encryption.md).

---

## Evolución Versionada (Tags)

| Tag | Hito |
|---|---|
| `v0.0-university` | **F0**: prototipo `.pcap` puerto 502 (1 PDU por paquete). |
| `v0.1.0-f1` | **F1**: ADRs 401–404, `#![forbid(unsafe_code)]`, Modbus zero-copy (100 % FCs públicos), rearmado TCP acotado, `proptest` y fixtures `.pcap`. |
| `v0.2.0-f2` | **F2**: `cargo-fuzz` + `arbitrary`, pruebas diferenciales (`sawp-modbus` / `tshark`), captura en vivo con descartes visibles, sharding paralelo, CI (Miri/deny/SBOM) y `criterion`. |
| `v0.3.0-f3` | **F3**: inventario pasivo con OUI, línea base por zona, ventanas de mantenimiento, reglas declarativas ATT&CK for ICS y alertas OCSF/Syslog. |
| `v0.4.0-f4` | **F4**: decoder zero-copy OPC UA binario, detección de `SecurityMode None` / políticas obsoletas / cambio de certificado y compuerta de evaluación de 5 escenarios. |
| `v0.5.0-f5` | **F5**: despliegue endurecido (`systemd` `CAP_NET_RAW`, `Dockerfile` musl, NIC pasiva, `chrony` NTS), firmas Ed25519 con rollback, telemetría de flota y runbooks. |
| `v1.0.0-f6` | **F6**: zonas/conduits IEC 62443-3-2, mapeo IEC 62443-3-3, puntaje de riesgo por activo, contratos G1/G2/G3 e informe técnico OPC UA. |
| `v2.0.0-pilot-ready` | Cableado completo de `ot-monitor`, 5 protocolos OT (`Modbus`, `OPC UA`, `S7comm`, `EtherNet/IP`, `BACnet/IP`), MAC OUI + DPI, correlator, dedup, `DiskSpool`, consola `ot-fleet-server` y stress 102k segmentos. |
| `v2.1.0-plant-twin` | Gemelo digital de planta industrial (`ot-plant-sim`): física de 4 procesos, síntesis 24 h, servidores OT vivos, inyector HTTP en dashboard y Docker Lab. |
| `v2.2.0-verified-benchmarks` | Escenarios ampliados (excepción `ServerDeviceBusy`, tormenta HMI, BACnet `Who-Is`, soak continuo 72 h / 53.7k paquetes a 667–828 kpps) y reporte completo de resultados en `README.md`. |
| `v2.3.0-stress-verified` | Binario `ot_stress` (soak 1M pkts a 1.74 Mpps, ataque OOM acotado al byte, fuzz-storm 4M llamadas, estrés vivo 32 clientes TCP/UDP/HTTP a 10.6k req/s) y script de prueba distribuida 2 nodos por SSH ([`scripts/stress_two_node.sh`](scripts/stress_two_node.sh)). |
| `v2.4.0-real-world-scenarios` | Catálogo de incidentes reales OT/ICS y fallas operativas ([`docs/real_world_ot_events_catalog.md`](docs/real_world_ot_events_catalog.md)), reglas `R-MOD-010` (`address_out_of_baseline`) y `R-MOD-011` (`connection_exhaustion`), y escenarios emulados de FrostyGoop, PIPEDREAM, agotamiento de sockets PLC y laptop de contratista *Shadow OT* (24 eventos / 0 FP / Recall 1.00). |
| `v3.0.0-multi-vertical` | Arquitectura híbrida generalista + módulos verticales enchufables (`--profile`), 2 planos de alerta (`SecurityThreat` vs. `OperationalHealth`), *Liveness Watchdog* (`R-HLTH-001`), inspección X.509 OPC UA (`R-HLTH-002`), *Health-Gated* SPAN (`R-HLTH-003`), 4 nuevos decoders/extensiones zero-copy (**DNP3**, **PROFINET DCP L2**, **Modbus RTU-over-TCP**, **BACnet BBMD + Life Safety Priority 1**, **VNC/RDP/TeamViewer**), `/metrics` Prometheus y 3 perfiles verificados 24 h (**`automotive-mx`**, **`water-us`**, **`datacenter-bms-us`** — 0 FP, Recall 1.00, 72/72 pruebas). |
