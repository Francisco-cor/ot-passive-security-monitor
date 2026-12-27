# G4 · Monitor pasivo de seguridad OT

Sensor pasivo de seguridad para redes industriales (OT/ICS) escrito en Rust (edición 2024). Escucha tráfico en modo estrictamente pasivo (TAP o puerto SPAN), rearma flujos TCP con memoria acotada, decodifica protocolos industriales (Modbus/TCP y posteriormente OPC UA) y produce eventos estructurados para detección y SIEM.

> **Nunca transmite hacia la red monitoreada.**

## Límites de seguridad y legales

- **Solo modo pasivo:** Este software no transmite paquetes hacia la red que vigila, no escanea ni sondea PLCs, y no opera en línea (inline / IPS). La interfaz de captura debe configurarse sin dirección IP ni ARP.
- **Autorización por escrito:** No conectes este sensor a ninguna red que no sea de tu propiedad o laboratorio sin autorización escrita explícita del dueño de la red (alcance, segmentos, fechas, manejo y destrucción de datos). En México, el acceso no autorizado a sistemas protegidos está tipificado en el Código Penal Federal (arts. 211 bis 1 y ss.).
- **Privacidad y secreto industrial:** Las capturas industriales pueden contener parámetros de proceso y datos personales (LFPDPPP). Minimiza la retención a metadatos de protocolo y nunca publiques capturas de plantas reales sin autorización expresa.
- **Uso exclusivo defensivo:** Este repositorio no incluye herramientas ofensivas ni guías de evasión.

## Estructura del workspace (Fase F1)

```text
crates/
  capture/      # Frontera libpcap offline (única crate donde se permite FFI/unsafe vía dependencia)
  flow/         # #![forbid(unsafe_code)] · tabla de flujos por 5-tupla y rearmado TCP acotado
  proto-modbus/ # #![forbid(unsafe_code)] · decoder Modbus/TCP zero-copy (100 % FCs públicos + excepciones)
  events/       # #![forbid(unsafe_code)] · esquema de eventos normalizados + JSON
  cli/          # #![forbid(unsafe_code)] · CLI `ot-monitor` (pcap -> eventos NDJSON)
docs/adr/       # Decisiones de arquitectura (ADR-401 a ADR-404)
tests/fixtures/ # Capturas .pcap deterministas (segmentación, multi-PDU, OOO/retransmisión, malformados)
scripts/        # Generador determinista de fixtures (`generate_fixtures.py`)
```

## Decisiones de arquitectura (ADRs)

- [ADR-401](docs/adr/ADR-401-zero-copy-modbus-parser.md): Parser propio zero-copy con `sawp-modbus` y Wireshark como oráculos diferenciales.
- [ADR-402](docs/adr/ADR-402-forbid-unsafe-parsing.md): `#![forbid(unsafe_code)]` en todas las crates de parsing y procesamiento.
- [ADR-403](docs/adr/ADR-403-bounded-tcp-reassembly.md): Rearmado de flujos TCP por 5-tupla con cuotas estrictas de memoria por flujo y globales.
- [ADR-404](docs/adr/ADR-404-errors-as-security-events.md): Errores de protocolo y huecos TCP emitidos como eventos `malformed`.

## Uso rápido

```bash
# Ejecutar toda la suite (unitarias de FCs públicos, proptest, rearmado TCP y fixtures pcap)
cargo test --workspace

# Verificar clippy sin advertencias
cargo clippy --workspace --all-targets -- -D warnings

# Decodificar una captura pcap a NDJSON
cargo run -p ot-monitor -- --pcap tests/fixtures/modbus_split_2_segments.pcap
```

Ejemplo de evento emitido:

```json
{"ts":"2023-11-14T22:13:20.003000Z","sensor":"sensor-lab-01","zone":"cell-a","flow_id":"flw_7d1041dd37c5a824","src":"10.10.1.5:50127","dst":"10.10.1.20:502","proto":"modbus_tcp","direction":"request","transaction_id":31,"unit_id":1,"function_code":3,"op":"READ","address_range":{"start":999,"count":1}}
```

## Avance por fases

Ver el plan completo en [`G4_monitor_seguridad_ot.md`](G4_monitor_seguridad_ot.md).

- [x] **F0 (`v0.0-university`)**: Prototipo básico leyendo `.pcap` en puerto 502 (1 PDU por paquete).
- [x] **F1**: Workspace seguro (`#![forbid(unsafe_code)]` en parsing), decoder Modbus/TCP zero-copy (100 % de FCs públicos + excepciones), rearmado TCP acotado en memoria, `proptest` y fixtures `.pcap`.
- [ ] **F2**: Fuzzing continuo (`cargo-fuzz`), pruebas diferenciales (`sawp-modbus` / `tshark`), Miri, captura en vivo y benchmarks.
- [ ] **F3–F6**: Inventario pasivo, línea base por zona, motor de reglas ATT&CK for ICS, OPC UA, empaquetado endurecido y modelo IEC 62443.
