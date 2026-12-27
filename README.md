# G4 · Monitor pasivo de seguridad OT

Sensor pasivo de seguridad para redes industriales (OT/ICS) escrito en Rust (edición 2024). Escucha tráfico en modo estrictamente pasivo (TAP o puerto SPAN), rearma flujos TCP con memoria acotada, decodifica protocolos industriales (Modbus/TCP y posteriormente OPC UA) y produce eventos estructurados para detección y SIEM.

> **Nunca transmite hacia la red monitoreada.**

## Límites de seguridad y legales

- **Solo modo pasivo:** Este software no transmite paquetes hacia la red que vigila, no escanea ni sondea PLCs, y no opera en línea (inline / IPS). La interfaz de captura debe configurarse sin dirección IP ni ARP.
- **Autorización por escrito:** No conectes este sensor a ninguna red que no sea de tu propiedad o laboratorio sin autorización escrita explícita del dueño de la red (alcance, segmentos, fechas, manejo y destrucción de datos). En México, el acceso no autorizado a sistemas protegidos está tipificado en el Código Penal Federal (arts. 211 bis 1 y ss.).
- **Privacidad y secreto industrial:** Las capturas industriales pueden contener parámetros de proceso y datos personales (LFPDPPP). Minimiza la retención a metadatos de protocolo y nunca publiques capturas de plantas reales sin autorización expresa.
- **Uso exclusivo defensivo:** Este repositorio no incluye herramientas ofensivas ni guías de evasión.

## Fases

Ver el plan completo en [`G4_monitor_seguridad_ot.md`](G4_monitor_seguridad_ot.md).

- **F0 (`v0.0-university`)**: Lectura básica de `.pcap` filtrando puerto TCP 502 (asumiendo 1 PDU por paquete).
- **F1 (actual)**: Arquitectura multi-crate en Rust 2024 con `#![forbid(unsafe_code)]` en parsing, decoder Modbus/TCP zero-copy (100 % de códigos de función públicos + excepciones), rearmado TCP acotado y eventos `malformed` como señal de seguridad.
