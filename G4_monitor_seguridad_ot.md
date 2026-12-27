# G4 · Monitor pasivo de seguridad OT — plan por fases

Rust (edición 2024) · captura pasiva · Modbus/TCP y OPC UA · fuzzing · IEC 62443 · MITRE ATT&CK for ICS
Versión 1 · 2026-12-11 · Antes "N2" en `cv/proyectos_nuevos.md`. Se construye después de G3 F2 (necesita tráfico real de laboratorio).

---

## 0. Encuadre

**Qué es.** Un sensor que escucha en silencio el tráfico de una red industrial (puerto espejo o TAP), decodifica Modbus/TCP y OPC UA, arma un inventario de activos observados, aprende una línea base por zona y rol, y alerta lo que se sale: escrituras desde equipos que no son de ingeniería, códigos de función nuevos, reinicios remotos, escaneos, OPC UA sin seguridad. Exporta a un SIEM. **Nunca transmite hacia la red que vigila.**

**A quién le habla.** Seguridad IT/OT en plantas (Lennox, Vertiv y Ford pedían ciberseguridad IT/OT), proveedores de monitoreo OT, equipos de detección, y vacantes de Rust de sistemas donde la seguridad de memoria es el argumento. Junta tus dos nichos fuertes, industrial y seguridad, y es el único lugar del portafolio donde Rust tiene razón de ser: parsers sobre tráfico que puede ser hostil.

**Supuestos.** 25 h/semana. Sin planta real: el tráfico sale del laboratorio de G3 (OpenPLC, simulador OPC UA, gateway) más capturas públicas de ICS. Toda prueba activa (escaneos, ataques simulados) ocurre **solo** en tu laboratorio aislado.

**Escalera de nivel.**

| Fase | Nivel | Semanas | Entregable visible |
|---|---|---|---|
| F0 | Universitario | 0.5 | Lee un pcap e imprime códigos de función Modbus |
| F1 | Junior sólido | 2 | Parser zero-copy, rearmado TCP, seguimiento de flujos |
| F2 | Mid | 2 | Fuzzing continuo, pruebas diferenciales, captura en vivo con números de rendimiento |
| F3 | Mid+ | 2 | Inventario, línea base por zona, motor de reglas, alertas OCSF a SIEM |
| F4 | SDE II fuerte | 2.5 | OPC UA, escenarios de ataque en laboratorio, precisión/recall y tiempo de detección medidos |
| F5 | Senior | 2 | Sensor endurecido y desplegable, flota, actualizaciones firmadas, operación |
| F6 | Senior+ | 3 | Modelo de zonas y conduits IEC 62443, puntaje de riesgo, integración con G1/G3, informe técnico |

Total ~14 semanas.

---

## Límites de seguridad y legales (leer antes de escribir código)

**Seguridad física**
- **Solo pasivo en cualquier red que no sea tuya.** Escanear o "sondear" un PLC en producción puede detenerlo o dejarlo en un estado raro; hay casos documentados de PLCs que fallan con escaneos comunes. El sensor no envía un solo paquete a la red monitoreada: interfaz de captura sin IP, sin ARP, sin respuestas.
- **TAP pasivo antes que SPAN.** Un TAP no afecta la red si el sensor falla. Un SPAN depende de la configuración del switch, y cambiarla en planta es responsabilidad de la planta, no tuya.
- **Nunca en línea (inline).** El sensor no bloquea tráfico. Un IPS en una red de control puede cortar un comando legítimo.
- **Cambios en planta solo dentro de una ventana de mantenimiento aprobada** y con la persona responsable de la red presente.

**Legal (México; verifícalo con un abogado antes de un piloto)**
- **Autorización por escrito del dueño de la red** con alcance (qué segmentos, qué fechas, qué datos), quién la firma y cómo se destruyen los datos al final. Sin esto no se conecta nada. El acceso no autorizado a sistemas protegidos está tipificado en el Código Penal Federal (artículos 211 bis 1 y siguientes).
- **Datos:** las capturas contienen valores de proceso (recetas, velocidades, setpoints), que son secreto industrial, y nombres de equipos y usuarios, que pueden ser datos personales (LFPDPPP). Minimiza: guarda metadatos y campos de protocolo, no cargas completas; retención definida; cifrado en reposo.
- **Nunca publiques capturas de una planta real**, ni anonimizadas, sin permiso explícito. Las evals públicas usan solo tu laboratorio y capturas públicas.
- **Divulgación responsable:** si encuentras una vulnerabilidad en un equipo de un fabricante, va al equipo de seguridad (PSIRT) del fabricante o a CISA, no a un post ni a GitHub.
- **Lo que no va en el repo:** guías de evasión de detección o herramientas ofensivas contra PLCs. Los escenarios de ataque del laboratorio se describen por técnica y se ejecutan con scripts mínimos contra tu simulador.

---

## F0 · Universitario (0.5 semana)

Leer un pcap con la crate `pcap`, filtrar el puerto 502 e imprimir dirección origen y destino, unit id y código de función, suponiendo un PDU por paquete. Tag `v0.0-university`. (La suposición "un PDU por paquete" es falsa, y F1 existe para corregirla.)

---

## F1 · Parser y flujos (2 semanas) — junior sólido

### ADRs
- **ADR-401 Parser propio zero-copy, con `sawp-modbus` como referencia.** `sawp` (del Centro Canadiense de Ciberseguridad) existe y está pensado para sensores. *Por qué uno propio:* el ejercicio es el parser; `sawp` sirve como oráculo en pruebas diferenciales (F2). *Costo:* mantener el tuyo.
- **ADR-402 `#![forbid(unsafe_code)]` en todas las crates de parsing.** La única frontera insegura es la captura (FFI de libpcap o AF_PACKET), aislada en su propia crate.
- **ADR-403 Rearmado de flujos TCP:** tabla de flujos por 5-tupla con ventanas de rearmado acotadas (memoria máxima por flujo y global), manejo de retransmisiones, segmentos fuera de orden y huecos. Los PDUs Modbus se extraen del flujo rearmado por la longitud del encabezado MBAP, no por paquete.
- **ADR-404 Errores como datos:** un mensaje malformado no se descarta en silencio; se registra como evento `malformed` con el motivo, porque en seguridad lo malformado es señal.

### Estructura
```
crates/
  capture/      (pcap/AF_PACKET; único lugar con unsafe permitido vía dependencias)
  flow/         (tabla de flujos, rearmado TCP, expiración)
  proto-modbus/ (MBAP + PDU, todos los códigos de función públicos, excepciones)
  events/       (tipos de evento normalizados)
  cli/          (lectura de pcap → eventos JSON)
```
Evento normalizado: `{ts, sensor, zone, flow_id, src, dst, proto, unit_id, function_code, op[READ|WRITE|DIAG|OTHER], address_range, exception?, malformed?}`.

### Pruebas
Unitarias por código de función con bytes reales, proptest (generar PDUs válidos → serializar → parsear → igualdad), pcaps fijos con PDUs partidos en 2 y 3 segmentos y varios PDUs en un segmento.

### Criterios de salida
- 100 % de códigos de función públicos de Modbus decodificados con prueba.
- Rearmado correcto en los casos de segmentación y retransmisión del set de pruebas.
- Memoria acotada: un flujo que nunca cierra no crece por encima del límite configurado.

**Viñeta (EN).** *Wrote a zero-copy Modbus/TCP decoder in safe Rust (forbid(unsafe_code)) with bounded TCP stream reassembly, treating malformed traffic as security events rather than discarding it.*

**Preguntas.**
- ¿Por qué no basta con un PDU por paquete?
- ¿Cómo acotas memoria en el rearmado TCP? ¿Qué haces con los huecos?
- ¿Dónde permites `unsafe` y por qué?
- ¿Por qué no simplemente usar Zeek?

---

## F2 · Robustez y rendimiento (2 semanas) — mid

### Fuzzing y verificación
- `cargo-fuzz` (libFuzzer) por parser, con fuzzing guiado por estructura (`arbitrary`) y corpus semilla de pcaps reales del laboratorio y públicos.
- Corrida de fuzzing nocturna en CI (30 min por objetivo), corpus y crashes versionados; cada crash se vuelve prueba de regresión.
- **Pruebas diferenciales** contra `sawp-modbus` y contra el disector de Wireshark (`tshark -T json`): mismo pcap, mismos campos; las diferencias se triagean y documentan.
- Miri sobre las crates de parsing; `cargo-deny` (licencias y advisories), `cargo-audit`, SBOM con `cargo-cyclonedx`.

### Captura en vivo y rendimiento
- Captura por AF_PACKET (o libpcap) en una interfaz sin IP; contadores de paquetes descartados por el kernel y por la aplicación **siempre visibles**: un sensor que pierde paquetes en silencio da falsa confianza.
- Pipeline con canales acotados y contrapresión; parseo en paralelo por flujo (hash de flujo → worker) para conservar el orden dentro de cada flujo.
- Benchmarks con `criterion` (parser aislado) y con tcpreplay a velocidad creciente (sistema completo) en Raspberry Pi 5 y en mini PC: paquetes/s sostenidos sin pérdida.

### Criterios de salida
- ≥ 1 h de fuzzing acumulado por objetivo sin crashes abiertos; cada crash histórico con prueba de regresión.
- Diferencias con tshark en el set de referencia: 0 sin explicar.
- Reporte de rendimiento publicado: pps sin pérdida por plataforma y CPU usada.

**Viñeta (EN).** *Hardened the protocol decoders with continuous structure-aware fuzzing (cargo-fuzz), differential testing against Wireshark and CCCS's sawp, and Miri; the live sensor sustains [X] kpps with zero drops on a Raspberry Pi 5.*

**Preguntas.**
- ¿Qué encontraste con fuzzing? ¿Por qué no basta con pruebas unitarias?
- ¿Qué es una prueba diferencial y qué haces cuando dos implementaciones no coinciden?
- ¿Cómo sabes que tu sensor no está perdiendo paquetes?
- ¿Cómo paralelizas sin romper el orden de un flujo?

---

## F3 · Inventario, línea base y detección (2 semanas) — mid+

### Inventario pasivo
Activos observados por MAC/IP, fabricante por OUI, roles inferidos (maestro Modbus, esclavo, servidor y cliente OPC UA, estación de ingeniería), unit ids, códigos de función y rangos de registros usados. **El inventario observado es evidencia, no el registro oficial:** se compara contra un registro aprobado (en YAML o tomado de los activos de G1) y solo se revisan las diferencias.

### Línea base
Por zona y por rol, no global: pares origen–destino, códigos de función por par, rangos de direcciones, frecuencia por hora y por turno. Periodo de aprendizaje con fecha de cierre, y la línea base se versiona como cualquier otro artefacto. Las ventanas de cambio (mantenimiento) se cargan desde un calendario para suprimir alertas esperadas con trazabilidad.

### Reglas (semántica de protocolo, no solo puertos)
| Detección | Ejemplo | MITRE ATT&CK for ICS |
|---|---|---|
| Escritura desde host que no es de ingeniería | FC 6/16 desde una PC de oficina | T0855 Unauthorized Command Message, T0836 Modify Parameter |
| Código de función nuevo para el par | FC 8 o 43 nunca vistos | T0846 Remote System Discovery, T0888 Remote System Information Discovery |
| Reinicio o diagnóstico remoto | FC 8 subfunción de reinicio | T0816 Device Restart/Shutdown |
| Escritura fuera de ventana de cambio | Escrituras de madrugada sin cambio aprobado | T0836 |
| Ráfaga de excepciones | Muchas respuestas de excepción seguidas | Escaneo o mal funcionamiento |
| Interlocutor nuevo | IP nunca vista hablando con un PLC | T0846 |
| Volumen anómalo | Inundación hacia un PLC | T0814 Denial of Service |

Las reglas se escriben en un DSL declarativo (YAML) con pruebas por regla (pcap de entrada → alerta esperada).

### Salida
Alertas en formato OCSF (o ECS) por syslog/HTTP a un SIEM; en el laboratorio, OpenSearch o Wazuh. Cada alerta lleva los campos de protocolo, la zona, la regla, la técnica ATT&CK y el `flow_id` para pivotar.

### Criterios de salida
- Inventario del laboratorio 100 % conciliado con el registro aprobado.
- Cada regla con al menos un pcap positivo y uno negativo en CI.
- 24 h de tráfico normal del laboratorio con 0 alertas fuera de ventanas de cambio (tasa de falsos positivos medida).

**Viñeta (EN).** *Built passive asset inventory, per-zone behavioral baselines and protocol-aware detection rules mapped to MITRE ATT&CK for ICS, exporting OCSF alerts to a SIEM; zero false positives over a 24-hour normal-operations capture.*

**Preguntas.**
- ¿Por qué una línea base por zona y no global?
- ¿Cómo bajas falsos positivos sin cegar al sensor?
- ¿Inventario pasivo vs. activo: qué ve y qué no ve cada uno?
- ¿Cómo pruebas una regla de detección?

---

## F4 · OPC UA y evaluación de detección (2.5 semanas) — SDE II fuerte

### OPC UA
- Decodificar el transporte binario: `HEL`/`ACK`, `OPN` (con política y modo de seguridad), `MSG`, `CLO`.
- **Hallazgo clave para la entrevista:** con `SignAndEncrypt`, el sensor solo ve metadatos (quién, cuándo, tamaño, política). Eso está bien y es lo correcto. Lo detectable es la configuración débil: canales con `SecurityMode None`, políticas obsoletas (Basic128Rsa15, Basic256), certificados que cambian, clientes nuevos. Sin cifrado, se decodifican servicios (Read, Write, Call) y se aplican las mismas reglas de escritura que en Modbus.
- Es exactamente la tensión que vive la industria: cifrar bien le quita visibilidad al monitoreo. Saber explicarla es seniority.

### Escenarios de ataque en el laboratorio (aislado)
Contenedor "atacante" en la red del laboratorio que ejecuta, con scripts mínimos: descubrimiento (FC 43), escritura de setpoints, reinicio remoto, cliente OPC UA nuevo con `SecurityMode None`, inundación. Cada corrida se etiqueta con hora de inicio y fin. G3 corre en paralelo como tráfico legítimo.

### Evaluación (mismo rigor que las evals de G2)
- Precisión y recall por regla sobre escenarios etiquetados.
- **Tiempo medio de detección** (desde el primer paquete del ataque a la alerta).
- Falsos positivos por día sobre tráfico normal.
- Reporte versionado en `evals/` y tabla en el README; la compuerta de CI falla si baja el recall de un escenario o suben los falsos positivos.

### Criterios de salida
- 5 escenarios, recall ≥ 0.9 cada uno, precisión publicada.
- Tiempo medio de detección publicado (objetivo: segundos, no minutos).
- Detección de OPC UA inseguro verificada con el simulador configurado en `None` a propósito.

**Viñeta (EN).** *Added OPC UA secure-channel analysis (flagging SecurityMode None and deprecated policies) and an attack-scenario lab; detection is evaluated in CI for precision, recall and mean time to detect ([X] s).*

**Preguntas.**
- Si OPC UA va cifrado, ¿qué puede ver tu sensor?
- ¿Cómo mides que tu detector funciona?
- ¿Qué técnica de ATT&CK for ICS cubre cada regla y cuáles no cubres?
- ¿Cuál es el costo de un falso positivo en planta?

---

## F5 · Sensor de producción (2 semanas) — senior

### Alcance
- **Despliegue:** binario estático (musl) con systemd endurecido (`NoNewPrivileges`, `ProtectSystem=strict`, solo la capacidad `CAP_NET_RAW`), o contenedor con la misma restricción. Dos interfaces: gestión (con IP) y captura (sin IP).
- **Actualizaciones firmadas** con rollback; configuración y reglas firmadas y versionadas.
- **Flota:** varios sensores con heartbeat, versión, contadores de descarte y salud; consola mínima (axum + PostgreSQL) o solo el SIEM con dashboards.
- **Tiempo:** NTP autenticado, offset monitoreado, todo en UTC; sin tiempo confiable, las alertas no sirven como evidencia.
- **Retención:** datos calientes buscables y archivo separado; cifrado en reposo; borrado al terminar un piloto con constancia.
- **Operación:** runbook por tipo de alerta, dueño de cada revisión, cadencia (reglas semanal, línea base mensual, sensores cuando cambia la topología).

### Piloto (opcional, solo con autorización escrita)
Si la planta del piloto de G1 acepta: TAP pasivo en un segmento, en ventana de mantenimiento, 2 semanas, solo metadatos, con informe final de inventario y hallazgos de configuración para ellos. Si no hay planta, F5 se cierra con el laboratorio y lo dices tal cual.

### Criterios de salida
- Sensor instalado desde cero en hardware limpio en < 30 min siguiendo el README.
- Actualización firmada y rollback ejercitados.
- Prueba de 72 h: 0 crashes, memoria estable, descartes reportados.

**Viñeta (EN).** *Packaged the sensor as a hardened static binary (capture interface without IP, CAP_NET_RAW only) with signed updates, fleet health telemetry, authenticated time sync and per-alert runbooks; 72-hour soak with zero crashes.*

**Preguntas.**
- ¿Cómo garantizas que tu sensor no transmite a la red de control?
- ¿TAP o SPAN y por qué?
- ¿Qué permisos mínimos necesita y cómo los aplicas?
- ¿Qué le entregaste a la planta al terminar?

---

## F6 · Senior+ (3 semanas)

- **Zonas y conduits (IEC 62443-3-2):** modelo declarativo de la red (zonas, conduits, niveles de seguridad objetivo); el sensor alerta flujos que cruzan conduits no definidos. Mapeo de funciones del sensor a requisitos de IEC 62443-3-3 (monitoreo continuo, eventos auditables).
- **Puntaje de riesgo por activo:** criticidad (de G1), exposición (interlocutores, protocolos sin seguridad), alertas recientes.
- **Integración:** eventos de seguridad visibles en la página del activo en G1 (solo lectura); G3 vigilado como cualquier otro equipo (una escritura desde el gateway = alerta); G2 explica una alerta citando la técnica ATT&CK y la documentación del activo, sin ejecutar nada.
- **Rendimiento avanzado (opcional):** AF_XDP o eBPF para captura, medido contra AF_PACKET.
- **Informe técnico:** "Visibilidad vs. cifrado en OPC UA: lo que un monitor pasivo puede y no puede ver", con datos del laboratorio.

**Viñeta (EN).** *Modeled IEC 62443 zones and conduits as code, scored asset risk from criticality and exposure, and surfaced security findings in the maintenance platform's asset view.*

**Preguntas.**
- ¿Qué es un nivel de seguridad objetivo en IEC 62443?
- ¿Cómo priorizas 300 hallazgos en una planta?
- ¿Tu sensor es un IDS o algo más? ¿Qué no hace?
- ¿Cómo convences a un jefe de planta de instalar algo en su red?

---

## Integración con G1, G2 y G3

| Con | Qué fluye | Contrato |
|---|---|---|
| G1 | Registro aprobado de activos y criticidad → sensor; eventos de seguridad → página del activo | API de G1 de solo lectura (`assets:read`) y `security-events:write` acotado a sugerencias informativas |
| G2 | Explicación de alertas con citas | Igual que el diagnóstico de G2; sin herramientas de escritura |
| G3 | El gateway es tráfico monitoreado | Toda escritura originada en el gateway es alerta: prueba cruzada de su diseño de solo lectura |

---

## Riesgos

| Riesgo | Mitigación |
|---|---|
| Que alguien lo use en una red ajena | README con los límites legales; modo pasivo sin opción de transmitir |
| Tráfico solo de laboratorio | Capturas públicas de ICS + escenarios publicados; decirlo sin rodeos en el CV |
| Reinventar Zeek | El valor está en parser seguro + evaluación medida + integración con mantenimiento; un ADR compara con Zeek y sus analizadores ICS |
| Fuzzing sin hallazgos "se ve vacío" | Publicar horas, cobertura y corpus; cero crashes con cobertura alta también es un resultado |
| Alcance de OPC UA | Solo transporte binario y servicios de lectura/escritura; nada de PubSub en esta versión |
| Publicar algo que sirva para atacar | Escenarios descritos por técnica; sin herramientas ofensivas reutilizables en el repo |

---

## Fuentes revisadas (últimos 6 meses donde aplica)
- Errores comunes en monitoreo OT pasivo con Zeek y analizadores ICS (9 dic 2026) — https://securityboulevard.com/2026/12/passive-ot-network-monitoring-with-zeek-and-ics-protocol-analysers-common-mistakes/
- `sawp`, biblioteca de parsing para sensores de seguridad — https://docs.rs/crate/sawp/latest
- Inventario pasivo vs. activo en PLCs (SANS) — https://www.sans.edu/cyber-research/ics-asset-inventory-passive-active-siemens-s7-1200-plcs
- Herramientas abiertas en entornos ICS — https://www.sans.edu/cyber-research/open-source-tools-used-modern-ics-environment
