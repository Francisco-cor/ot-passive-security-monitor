# ADR-402: `#![forbid(unsafe_code)]` en todas las crates de parsing y procesamiento

- **Estado:** Aceptado
- **Fecha:** 2026-12-27
- **Fase:** F1

## Contexto

Los parsers de red son una superficie clásica de vulnerabilidades de corrupción de memoria (desbordamientos de búfer, lecturas fuera de límites, use-after-free). En sensores de seguridad que escuchan redes industriales, un fallo de memoria en el parser puede causar ceguera silenciosa (caída del sensor) o compromiso del propio nodo de monitoreo.

## Decisión

Declarar `#![forbid(unsafe_code)]` a nivel de crate en:
- `crates/proto-modbus` (y futuros parsers como OPC UA)
- `crates/flow` (decodificación L2/L3/L4 y rearmado TCP)
- `crates/events`
- `crates/cli`

La única frontera donde se permite código `unsafe` (a través de dependencias FFI como `libpcap` o, en F2+, sockets `AF_PACKET`) queda aislada exclusivamente en `crates/capture`.

## Consecuencias

- **Positivas:** El compilador impide cualquier bloque `unsafe` accidental en todo el código que toca bytes provenientes de la red; facilita verificación con Miri sobre `proto-modbus` y `flow` en F2.
- **Costos:** El parsing de cabeceras Ethernet/IP/TCP y Modbus usa slicing verificado (`get`, `split_at_checked`, `from_be_bytes`) en lugar de casts de punteros; el overhead es despreciable frente a la garantía de seguridad de memoria.
