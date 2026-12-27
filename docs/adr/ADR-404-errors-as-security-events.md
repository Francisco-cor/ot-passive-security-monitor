# ADR-404: Errores de protocolo como eventos de seguridad (`malformed`)

- **Estado:** Aceptado
- **Fecha:** 2026-12-27
- **Fase:** F1

## Contexto

En software tradicional de red, un paquete malformado suele descartarse silenciosamente o registrarse solo en logs de depuración. En seguridad OT, el tráfico malformado es una señal de alta prioridad: puede indicar fuzzing, reconocimiento agresivo, intentos de explotar pilas TCP/Modbus frágiles en PLCs, fallos de firmware o corrupción de enlace.

## Decisión

Ningún mensaje malformado ni anomalía de rearmado se descarta en silencio. Todo error de framing MBAP (por ejemplo, `protocol_id != 0`, longitud `< 2` o `> 254`), error de estructura de PDU (longitud inconsistente con `byte_count`, cantidad fuera de rango, payload truncado), o anomalía de flujo TCP (hueco, desborde de búfer) se convierte en un evento normalizado con el campo `malformed` poblado con un motivo estructurado y legible.

## Consecuencias

- **Positivas:** Visibilidad completa hacia el SIEM y reglas de detección posteriores; facilita auditoría y triage forense mediante `flow_id`.
- **Costos:** El decoder debe poder recuperarse tras un error en el flujo sin bloquear la decodificación de flujos paralelos ni consumir CPU de forma desproporcionada.
