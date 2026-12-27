# Informe Técnico: Visibilidad vs. cifrado en OPC UA — lo que un monitor pasivo puede y no puede ver

- **Proyecto:** G4 · Monitor pasivo de seguridad OT
- **Fecha:** 2026-12-27
- **Referencia de código:** `crates/proto-opcua`, `crates/proto-opcua/tests/eval_suite.rs`

---

## 1. Resumen ejecutivo

Una de las tensiones más importantes en ciberseguridad industrial moderna ocurre al migrar de protocolos heredados en texto claro (como Modbus/TCP) hacia **OPC UA** con cifrado (`SignAndEncrypt`). Un monitor pasivo de red —que nunca actúa como proxy *inline* ni descifra tráfico rompiendo autenticación mutua— **pierde visibilidad sobre el servicio interno y los valores de proceso cuando el cifrado está bien configurado**.

Lejos de ser un defecto del sensor, este comportamiento es exactamente lo deseable: **si un monitor pasivo pudiera leer `WriteRequest` dentro de un canal `Basic256Sha256 + SignAndEncrypt`, el cifrado estaría roto**. El valor de un monitor pasivo moderno sobre OPC UA consiste en:
1. Verificar de forma continua que el cifrado realmente esté habilitado y use políticas vigentes.
2. Detectar regresiones, configuraciones débiles (`SecurityMode::None`, `Basic128Rsa15`, `Basic256`), clientes no aprobados y rotación/suplantación de certificados.
3. Inspeccionar servicios (`Read`, `Write`, `Call`) únicamente en los canales heredados o mal configurados que aún viajan sin cifrado.

---

## 2. Matriz de visibilidad observada en laboratorio (`crates/proto-opcua`)

Los resultados provienen directamente de la decodificación UACP (`HEL`, `ACK`, `OPN`, `MSG`, `CLO`) ejecutada en `crates/proto-opcua/tests/eval_suite.rs`:

| Campo / Señal | `SecurityPolicy#None` (`SecurityMode::None`) | `Basic128Rsa15` / `Basic256` (`SignAndEncrypt`) | `Basic256Sha256` / `Aes256_Sha256_RsaPss` (`SignAndEncrypt`) |
|---|:---:|:---:|:---:|
| IPs, puertos, `flow_id`, cadencia y tamaños de chunk | Visible | Visible | Visible |
| `HEL` (`endpoint_url`) y `ACK` | Visible | Visible | Visible |
| `OPN` (`security_policy_uri`, `secure_channel_id`) | Visible (**Alerta `R-OPC-001`**) | Visible (**Alerta `R-OPC-002`**) | Visible (cumple política) |
| Certificado del emisor (huella SHA-256) | Ausente (`None`) | Visible (cambios → **`R-OPC-003`**) | Visible (cambios → **`R-OPC-003`**) |
| Tipo de servicio (`Read`, `Write`, `Call`, `Browse`) | **Visible** (`R-OPC-005` en `Write`/`Call`) | **No visible** (cifrado) | **No visible** (cifrado) |
| Setpoints / NodeIds escritos | Visible | **No visible** (cifrado) | **No visible** (cifrado) |

---

## 3. Implicaciones operativas para arquitectura OT (IEC 62443)

1. **No debilites OPC UA para "darle visibilidad" al IDS.** Degradar un canal a `SecurityMode::None` o `Sign` expone la planta a modificación de parámetros en tránsito (`T0830` / `T0855`).
2. **Defensa en profundidad (red + servidor):**
   - El **monitor pasivo (G4)** garantiza cumplimiento criptográfico, detecta clientes no autorizados (`R-OPC-004`), alerta flujos que cruzan conduits no definidos (IEC 62443-3-2) y vigila cualquier caída a `SecurityMode::None`.
   - El **servidor OPC UA** (o el historiador/PLC) aporta los eventos de auditoría de aplicación (`AuditWriteUpdateEventType`) hacia el SIEM para visibilidad fina sobre qué usuario escribió qué nodo dentro de sesiones cifradas.
3. **Evaluación medida (F4):** En el escenario `S4_opcua_insecure_none_write` del laboratorio aislado, G4 detectó el 100 % (10/10, recall `1.00`, precisión `1.00`, MTTD `< 1.0 s`) de las sesiones abiertas en `SecurityMode::None` y sus escrituras en claro, manteniendo **0 falsos positivos** sobre tráfico cifrado `Basic256Sha256` proveniente de clientes aprobados.
