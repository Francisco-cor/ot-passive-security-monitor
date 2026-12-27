# ADR-401: Parser propio zero-copy para Modbus/TCP con `sawp-modbus` como oráculo

- **Estado:** Aceptado
- **Fecha:** 2026-12-27
- **Fase:** F1

## Contexto

Un monitor pasivo de seguridad OT decodifica tráfico potencialmente malformado u hostil. Existen analizadores maduros como Zeek (con paquetes ICS como `icsnpp-modbus`) y bibliotecas en Rust como `sawp-modbus` (del Canadian Centre for Cyber Security).

## Decisión

Implementar un decoder propio zero-copy en `crates/proto-modbus` sobre slices `&'a [u8]` sin asignaciones en heap durante el parseo, cubriendo el 100 % de los códigos de función públicos de la especificación Modbus V1.1b3 y las respuestas de excepción.

Usar `sawp-modbus` y el disector de Wireshark (`tshark`) como **oráculos en pruebas diferenciales** (Fase F2) en lugar de delegar el parseo de producción a terceros.

## Comparación con alternativas

- **Zeek + `icsnpp-modbus`:** Excelente para despliegue rápido en un SOC generalista, pero sus analizadores históricos en C++/BinPAC/Spicy introducen una huella de memoria y runtime distinta, no se integran directamente como librería embebible en un binario estático Rust de bajo consumo para edge OT (p. ej. Raspberry Pi 5), y no permiten modelar el contrato exacto de eventos normalizados y evaluación en CI que requiere G4.
- **`sawp-modbus` directamente:** Resuelve el parseo básico con buena filosofía de seguridad, pero el propósito central de G4 es dominar el diseño de parsers seguros de protocolos industriales y emitir motivos granulares de malformación y metadatos de seguridad (rangos de direcciones, clasificación `READ/WRITE/DIAG/OTHER`, subfunciones de diagnóstico y MEI).

## Consecuencias

- **Positivas:** Control total sobre la API zero-copy, clasificación semántica de seguridad y reporte de errores como datos; cero asignaciones en el camino crítico de parseo.
- **Costos:** Mantenimiento propio del parser y responsabilidad de validar paridad contra `sawp-modbus` y Wireshark en F2 mediante fuzzing y pruebas diferenciales.
