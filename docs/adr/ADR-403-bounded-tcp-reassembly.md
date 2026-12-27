# ADR-403: Rearmado de flujos TCP con memoria acotada

- **Estado:** Aceptado
- **Fecha:** 2026-12-27
- **Fase:** F1

## Contexto

TCP es un flujo de bytes, no de mensajes. Suponer "un PDU Modbus por paquete TCP" falla en escenarios reales y adversarios:
1. Un PDU Modbus puede fragmentarse en 2 o más segmentos TCP (incluso partiendo el encabezado MBAP de 7 bytes).
2. Múltiples PDUs Modbus (pipelining o coalescencia Nagle) pueden llegar concatenados en un único segmento TCP.
3. Segmentos pueden llegar fuera de orden, retransmitidos (parcial o totalmente solapados) o perderse creando huecos (gaps).

Sin límites estrictos, un atacante o un flujo que nunca cierra con segmentos fuera de orden podría agotar la memoria del sensor (DoS al monitor).

## Decisión

Implementar en `crates/flow` una tabla de flujos por 5-tupla (`src_ip`, `src_port`, `dst_ip`, `dst_port`, `proto=TCP`) con rearmado independiente por dirección (`ClientToServer` y `ServerToClient`), sujeto a cuotas estrictas:
- `max_bytes_per_flow`: cuota máxima de bytes retenidos (búfer de flujo + segmentos fuera de orden) por flujo.
- `max_global_bytes`: cuota máxima agregada en toda la tabla de flujos.
- `max_flows`: número máximo de flujos simultáneos (expiración por inactividad y evicción controlada si se alcanza el techo).

Política de huecos y cuotas:
- Las retransmisiones idénticas o solapadas se recortan sin duplicar datos.
- El sensor soporta enganche a mitad de conexión (*mid-stream pickup*), común en monitoreo pasivo.
- Si un hueco impide avanzar y el búfer alcanzaría el límite configurado, o si llega `FIN`/`RST` con segmentos pendientes tras un hueco, se emite un evento explícito de hueco/desborde (`StreamGap` / `malformed`) y se avanza o descarta de forma determinista para garantizar que la memoria **nunca** supere los límites configurados.
- Los PDUs Modbus se delimitan exclusivamente mediante el campo `Length` del encabezado MBAP sobre el flujo rearmado, nunca por fronteras de paquete.

## Consecuencias

- **Positivas:** Decodificación fiel ante segmentación, pipelining y retransmisiones; inmunidad ante fugas de memoria por conexiones largas o tráfico hostil.
- **Costos:** Si existe pérdida real de paquetes en el enlace monitoreado, el sensor reportará explícitamente el hueco en lugar de ocultarlo, y re-sincronizará el flujo de forma conservadora.
