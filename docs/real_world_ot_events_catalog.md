# Catálogo de Eventos Reales OT/ICS: Incidentes Cibernéticos, Fallas Operativas y Cobertura de G4

Este catálogo documenta eventos reales verificados en redes industriales (energía, manufactura, automotriz, agua/saneamiento, petroquímica y HVAC/BMS) entre 2010 y 2026, junto con las fallas operativas no maliciosas y trampas de falsos positivos más frecuentes en planta. Cada caso se mapea directamente a lo que el sensor pasivo **G4 (`ot-monitor`)** observa en el cable, qué regla o módulo dispara, cómo lo emula nuestro gemelo digital (`ot-plant-sim`) y **qué puntos ciegos honestos tiene un monitor estrictamente pasivo**.

---

## Parte 1 · Incidentes Cibernéticos OT/ICS Documentados (2010–2026)

### 1.1 FrostyGoop (enero 2024 — Calefacción distrital de Lviv, Ucrania)
- **Fecha y sector:** 22–23 de enero de 2024; energía municipal / calefacción distrital (más de **600 edificios de apartamentos** sin calefacción durante ~48 horas en temperaturas bajo cero).
- **Importancia técnica:** Noveno malware específico de ICS documentado y el **primero en producir impacto físico directamente mediante Modbus/TCP nativo (`TCP/502`)** contra controladores ENCO, sin necesidad de exploits de memoria.
- **Comportamiento observable en el cable (TAP/SPAN):**
  - Sesiones `TCP/502` originadas desde hosts ajenos al HMI/SCADA o mediante una estación comprometida.
  - Lecturas y escrituras directas sobre *holding registers* (`FC 0x03`, `FC 0x06`, `FC 0x10`) fuera del mapa de direcciones habitual o de las ventanas de mantenimiento, provocando lecturas de temperatura erróneas y falla del sistema de calefacción.
- **MITRE ATT&CK for ICS:** Software [`S1165`](https://attack.mitre.org/software/S1165/) · Tácticas *Execution*, *Impair Process Control* (`T0855`, `T0836`), *Impact*.
- **Cobertura en G4:**
  - `R-MOD-001` (escritura desde host no de ingeniería), `R-MOD-006` (nuevo par IP hacia PLC), `R-MOD-004` (escritura fuera de ventana de cambio) y **`R-MOD-010` (`address_out_of_baseline`)** — detecta escrituras sobre registros fuera del rango aprendido en la línea base **incluso si el atacante abusa de una estación de ingeniería legítima dentro de una ventana de mantenimiento aprobada**.
  - Escenario emulado en el gemelo digital: `FrostyGoopRegisterTamper` (`INC-ATK-FROSTYGOOP` en [`config/plant_timeline_24h.yaml`](../config/plant_timeline_24h.yaml)).
- **Puntos ciegos pasivos:** El compromiso inicial en IT/VPN o tráfico dentro de un túnel cifrado antes de emerger como Modbus/TCP en claro en la VLAN OT.
- **Fuentes verificadas:**
  - MITRE ATT&CK for ICS — FrostyGoop (`S1165`): https://attack.mitre.org/software/S1165/
  - Dragos Threat Intelligence & Year in Review: https://www.dragos.com

### 1.2 PIPEDREAM / INCONTROLLER (divulgado en abril 2022)
- **Fecha y sector:** Divulgado en abril de 2022 (descubierto antes de despliegue masivo); infraestructura crítica multisectorial (energía, manufactura, agua). Atribuido por Dragos al grupo `CHERNOVITE`.
- **Importancia técnica:** Primer *framework* modular reutilizable (“navaja suiza” para OT) capaz de atacar múltiples fabricantes y protocolos estándar.
- **Comportamiento observable en el cable:**
  - Barridos de descubrimiento multiprotocolo en subredes OT: **Modbus/TCP (`502`)**, **OPC UA (`4840`)**, **CODESYS**, y protocolos de PLCs Schneider Electric / Omron.
  - Enumeración de endpoints OPC UA, uso de `SecurityPolicy#None` o credenciales por defecto, lectura/escritura de tags y detención o corrupción del estado del controlador.
- **MITRE ATT&CK for ICS:** Software [`S1045`](https://attack.mitre.org/software/S1045/) · *Discovery* (`T0846`, `T0888`), *Lateral Movement* (`T0886`), *Impair Process Control* (`T0855`, `T0836`).
- **Cobertura en G4:**
  - Detección correlacionada multiprotocolo: `R-MOD-002` / `R-MOD-006`, `R-OPC-001` / `R-OPC-004` / `R-OPC-005`, `R-S7-001` y `R-IEC-001` (cruce de zona/conduit IEC 62443-3-2).
  - Escenario emulado en el gemelo digital: `PipedreamMultiProtoSweep` (`INC-ATK-PIPEDREAM`).
- **Puntos ciegos pasivos:** Abuso local de drivers vulnerables en Windows (BYOVD) en la estación de ingeniería y payloads dentro de canales OPC UA con `SignAndEncrypt` (donde G4 inspecciona metadatos de handshake, certificado X.509 y política criptográfica, pero no los valores cifrados).
- **Fuentes verificadas:**
  - CISA Joint Advisory `AA22-103A`: https://www.cisa.gov/news-events/cybersecurity-advisories/aa22-103a
  - MITRE ATT&CK for ICS — INCONTROLLER (`S1045`): https://attack.mitre.org/software/S1045/

### 1.3 Planta de Agua de Oldsmar (2021) y Ataques a PLCs Unitronics / CyberAv3ngers (2023–2024)
- **Fechas y sectores:**
  - *Oldsmar (5 feb 2021):* Planta potabilizadora en Florida (EE. UU.). Acceso remoto (TeamViewer) sobre HMI para elevar el setpoint de hidróxido de sodio de **100 ppm a 11,100 ppm** (revertido a tiempo por un operador).
  - *Unitronics / CyberAv3ngers (nov 2023–2024):* Actores afiliados al IRGC explotaron PLCs/HMIs Unitronics Vision expuestos a Internet con contraseñas por defecto (ej. Municipal Water Authority of Aliquippa, PA), deshabilitando bombas y alterando pantallas.
- **Comportamiento observable en el cable:**
  - Enlaces externos/ruteados conectando directo a puertos de gestión o control PLC/HMI.
  - Escrituras de setpoint fuera de rango o fuera de ventana en el enlace HMI → PLC en texto claro.
- **MITRE ATT&CK for ICS:** *Initial Access*, *Impair Process Control* (`T0836`, `T0855`), *Inhibit Response Function*.
- **Cobertura en G4:** `R-MOD-001`, `R-MOD-004`, `R-MOD-010` (escritura fuera del rango base de registros), `R-IEC-001` (violación de conduit Purdue L4 → L1).
- **Puntos ciegos pasivos:** Sesiones de escritorio remoto cifradas (TeamViewer TLS) o manipulación física directa sobre la consola local del HMI si el enlace HMI ↔ PLC no atraviesa el segmento monitoreado por el TAP.
- **Fuentes verificadas:**
  - CISA Advisory `AA21-042A` (Oldsmar): https://www.cisa.gov/news-events/cybersecurity-advisories/aa21-042a
  - CISA Joint Advisory `AA23-335A` (IRGC / Unitronics PLCs): https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-335a

### 1.4 Campañas Históricas de Referencia: Stuxnet (2010), TRITON/TRISIS (2017) e Industroyer/2 (2016/2022)
- **Casos:**
  - **Stuxnet (2010, [`S0603`](https://attack.mitre.org/software/S0603/)):** Descarga de bloques de programa vía **Siemens S7comm (`TCP/102`)** a PLCs S7-300/400 y falsificación de telemetría.
  - **TRITON / TRISIS / HatMan (2017, [`S1009`](https://attack.mitre.org/software/S1009/)):** Modificación de memoria/lógica en Sistemas Instrumentados de Seguridad (SIS Triconex) vía protocolo propietario TriStation; disparó paro de planta en una petroquímica.
  - **Industroyer (2016) / Industroyer2 (2022, [`S1072`](https://attack.mitre.org/software/S1072/)):** Comandos nativos IEC-104/IEC-101/OPC DA para abrir interruptores de subestaciones eléctricas en Ucrania.
- **Cobertura en G4:** Decoder zero-copy `S7comm` (`crates/proto-ot-extra`) detectando `RequestDownload` (`0x1A`), `DownloadBlock` (`0x1B`), `PlcStop` (`0x29`) y `PlcControl` (`0x28`) mediante **`R-S7-001`** (`T0843`, `T0816`, `T0858`), además de detección de respuestas Modbus falsificadas (`R-MOD-009` / `T0856` vía `TransactionCorrelator`).
- **Puntos ciegos pasivos:** Infección inicial por USB en redes aisladas (*air-gap*), DLLs alteradas localmente antes de transmitir o protocolos propietarios cifrados/no decodificados (ej. TriStation, S7comm-plus cifrado).
- **Fuentes verificadas:**
  - MITRE ATT&CK: [`S0603`](https://attack.mitre.org/software/S0603/) (Stuxnet), [`S1009`](https://attack.mitre.org/software/S1009/) (Triton), [`S1072`](https://attack.mitre.org/software/S1072/) (Industroyer2)
  - CISA Joint Advisory `AA22-110A`: https://www.cisa.gov/news-events/cybersecurity-advisories/aa22-110a
  - CISA `MAR-17-352-01` & `ICSA-18-107-02` (HatMan/Triconex): https://www.cisa.gov

### 1.5 Tendencias Recientes 2024–2026 (CISA `AA25-343A` y Dragos Year in Review)
- **Manufactura como blanco principal:** Absorbe ~50–60 % del ransomware industrial debido a redes IT/OT planas y alto costo de paro.
- **Hacktivismo oportunista sobre HMIs/VNC (`AA25-343A`, dic 2025):** Escaneo de interfaces VNC/HMI expuestas con contraseñas débiles para alterar setpoints y apagar alarmas sin malware a medida.
- **Exposición por protocolo:**
  - **EtherNet/IP (CIP, `TCP/44818`):** Manipulación no autenticada de tags (`WriteTag`) y reinicios (`Reset`/`Stop`) en líneas automotrices y de manufactura → cubierto por **`R-ENIP-001`**.
  - **OPC UA (`TCP/4840`):** Despliegues con `SecurityMode=None` o políticas obsoletas (`Basic128Rsa15`, `Basic256`) → cubierto por **`R-OPC-001`..`005`**.
  - **BACnet/IP (`UDP/47808`):** Puente IT/OT frecuente en HVAC/BMS sin autenticación (`Who-Is`, `WriteProperty`, `ReinitializeDevice`, `DeviceCommunicationControl`) → cubierto por **`R-BAC-001`**.
- **Fuente verificada:** CISA Joint Advisory `AA25-343A`: https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-343a

---

## Parte 2 · Fallas Operativas No Maliciosas y Trampas de Falsos Positivos en Planta

Un sensor OT que solo sabe gritar «¡ataque!» ante cualquier anomalía es desconectado por el equipo de planta en la primera semana. Estas son las 5 fuentes reales más críticas de incidentes operativos y falsos positivos documentadas por NIST, CISA, SANS, BSI y fabricantes:

### 2.1 Escáneres Activos de IT (Nessus / Nmap / Qualys) Tumbando PLCs en Vivo
- **Casos reales documentados:**
  - **NIST SP 800-82 Rev. 3:** (a) Un *ping sweep* de inventario congeló el controlador de una planta de fabricación de circuitos integrados destruyendo **\$50,000 USD en obleas de silicio**; (b) un *ping sweep* sobre una red SCADA activó inesperadamente un **brazo robótico de 3 metros en espera**, haciéndolo girar 180°; (c) en **Browns Ferry-3 (agosto 2006)**, tráfico Ethernet excesivo bloqueó PLCs redundantes de bombas de recirculación, obligando a un *scram* manual del reactor.
  - **CISA `ICSA-19-106-03` (*PLC Cycle Time Influences*):** Tráfico de red elevado consume ciclos de CPU compartidos en PLCs RTOS (Siemens, Schneider, ABB, WAGO, Phoenix Contact), alargando el tiempo de ciclo y disparando fallas de *watchdog*.
  - **CISA `ICSA-22-349-03` (Siemens S7-1200/1500, CVE-2021-40365):** Paquetes malformados en `TCP/102` (como sondas `nmap -sV`/banners HTTP/TLS) llevan al PLC a modo defecto requiriendo reinicio manual.
- **Síntomas en el cable:** Ráfagas de `SYN` / sondas de direcciones inválidas desde una sola IP de IT, ráfaga de excepciones Modbus (`0x01`, `0x02`, `0x04`, `0x06`), picos de latencia RTT en el bucle HMI→PLC y silencio súbito del PLC.
- **Cobertura en G4:** `R-MOD-006` (nuevo par), `R-MOD-005` (ráfaga de excepciones), `R-MOD-008` (tramas malformadas), `R-IEC-001` (cruce IT → OT), y correlación de latencia (`TransactionCorrelator`). Escenario emulado: `AccidentalItScan` (`INC-FAULT-ITSCAN`).
- **Fuentes verificadas:**
  - NIST SP 800-82 Rev. 3: https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-82r3.pdf
  - CISA `ICSA-19-106-03`: https://www.cisa.gov/news-events/ics-advisories/icsa-19-106-03
  - CISA `ICSA-22-349-03`: https://www.cisa.gov/news-events/ics-advisories/icsa-22-349-03

### 2.2 Agotamiento de Conexiones TCP en PLCs y Tormentas de Reintentos HMI/SCADA
- **Límites reales de hardware:**
  - **Siemens S7-1200:** ~16–18 recursos totales de conexión OUC/S7 compartidos (típicamente hasta **8 conexiones `MB_CLIENT` simultáneas**; Siemens SIOS `102020340` / `34010717`).
  - **Rockwell ControlLogix (`1756-EN2T`):** Límite estricto de 128 TCP / 256 CIP (`1769-L32E`: 64 TCP / 64 CIP). La publicación **`ENET-UM001`** advierte que operar al **≥ 80 % de conexiones** provoca timeouts y bloquea el acceso online de Studio 5000.
  - **PLCs Modbus/TCP y gateways seriales legados:** Típicamente **4 a 16 sockets TCP concurrentes**. Un cliente que abre un socket nuevo por cada lectura (sin conexión persistente) o sesiones «zombi» sin `TCP Keep-Alive` saturan la tabla en segundos.
- **Síntomas en el cable:** Creación rápida de múltiples flujos TCP distintos (puertos efímeros nuevos) contra el mismo PLC, tormentas `SYN`/`RST`, latencia disparada (`<5 ms` → `>500 ms`) y ráfagas de excepciones Modbus `0x06` (*Slave Device Busy*), `0x0A` (*Gateway Path Unavailable*) o `0x0B` (*Gateway Target Device Failed to Respond*).
- **Cómo distinguir falla operativa vs. DoS (`T0814`):** Un cliente HMI/SCADA autorizado reintentando lecturas válidas (`FC 0x03`) tras un reinicio/failover es una falla de confiabilidad; un host no autorizado enviando tramas vacías/malformadas o `SYN` sin completar handshake es un ataque DoS.
- **Cobertura en G4:**
  - **`R-MOD-011` (`connection_exhaustion`):** Rastrea flujos TCP distintos (`flow_id`) hacia un mismo PLC en una ventana deslizante (por defecto `≥ 8` flujos en `10 s`), detectando saturación de sockets **incluso cuando el volumen total de paquetes está por debajo del umbral de flood `R-MOD-007` (50 req / 5 s)**.
  - `R-MOD-007` (tormentas de volumen HMI `INC-FAULT-HMISTORM`), `R-MOD-005` (ráfagas de excepciones, tolerando excepciones aisladas `0x06` sin falsos positivos como valida `INC-NORM-BUSY`).
  - Escenario emulado: `PlcConnectionExhaustion` (`INC-FAULT-CONNEXHAUST`).
- **Fuente verificada:** Modbus Application Protocol Specification V1.1b3: https://modbus.org/docs/Modbus_Application_Protocol_V1_1b3.pdf

### 2.3 Laptops de Contratistas, Estaciones Dual-Homed y Activos «Shadow OT»
- **Realidad de planta:** Técnicos OEM conectan laptops directamente al switch de celda con IP estática, a menudo manteniendo Wi-Fi corporativo o módem 4G/5G activo (*dual-homing*), o realizan cambios de receta/setpoint durante mantenimientos.
- **Síntomas en el cable:** Nueva MAC con OUI de laptop/adaptador USB-Ethernet en la misma subred L2 del PLC (sin cruzar firewalls inter-zona), tráfico de descubrimiento IT (`LLMNR`, `mDNS`, `NBNS`) o lecturas/escrituras Modbus/S7/CIP desde una IP no registrada.
- **Cobertura en G4:**
  - `PassiveInventory::reconcile()` contra `config/registry_lab.yaml` reporta inmediatamente el activo en `unauthorized_assets` junto con su fabricante por OUI MAC.
  - `R-MOD-006` alerta la comunicación del par no baselinado hacia el PLC; las ventanas de cambio aprobadas (`ChangeWindowCalendar` en `config/change_windows.yaml`) suprimen con **registro auditable (`SuppressionRecord`)** las escrituras legítimas de ingeniería durante mantenimiento (`INC-MAINT-01/02`), evitando fatiga de alertas.
  - Escenario emulado: `ContractorShadowLaptop` (`INC-FAULT-CONTRACTOR`).
- **Fuentes verificadas:**
  - SANS *The Five ICS Cybersecurity Critical Controls*: https://www.sans.org/white-papers/five-ics-cybersecurity-critical-controls/
  - CISA *Foundations for OT Cybersecurity: Asset Inventory Guidance*: https://www.cisa.gov/resources-tools/resources/foundations-ot-cybersecurity-asset-inventory-guidance-owners-and-operators
  - CISA *Primary Mitigations to Reduce Cyber Threats to OT*: https://www.cisa.gov/news-events/news/primary-mitigations-to-reduce-cyber-threats-to-operational-technology

### 2.4 Trampas Reales de Despliegue OPC UA
- **Prevalencia medida (Bitsight TRACE 2025 & BSI):** En un censo de **14,220 servidores OPC UA expuestos**, el **51.74 %** permitía acceso anónimo, el **80.26 %** soportaba `SecurityMode=None` (28.81 % *únicamente* `None`) y casi **90 %** aún anunciaba políticas obsoletas como `Basic128Rsa15` (RSA-1024/SHA-1, deprecada desde OPC UA 1.04).
- **Trampas operativas:**
  - Certificados autofirmados expirados o pilas CMOS agotadas (reloj del PLC en 1970/2000) generan tormentas de `BadCertificateTimeInvalid` / `BadSecurityChecksFailed`.
  - Rotaciones legítimas de certificado disparan falsos positivos de MitM si el sensor no contempla ventanas de mantenimiento.
  - Bajo `SignAndEncrypt`, los payloads (`Read`/`Write`) son opacos para cualquier sensor pasivo.
- **Cobertura en G4:** `OpcUaAnalyzer` (`R-OPC-001`..`005`) inspecciona el handshake en claro (`HEL`/`ACK`/`OPN`), identifica políticas `None`/obsoletas y huella SHA-256 de certificado sin romper sesiones `Basic256Sha256` válidas (`0` FP en 24h y 72h). Ver análisis completo en [`docs/reports/opcua-visibility-vs-encryption.md`](reports/opcua-visibility-vs-encryption.md).
- **Fuentes verificadas:**
  - OPC Foundation Security: https://opcfoundation.org/security/ | https://reference.opcfoundation.org/Core/Part2/
  - BSI *OPC UA Security Analysis (2021)*: https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/ICS/OPC-UA-Security-Analysis-2021.pdf
  - Bitsight *OPC UA Server Internet Exposures (2025)*: https://www.bitsight.com/blog/opc-ua-server-internet-exposures-2025-year-in-review
  - Claroty Team82 *OPC UA Deep Dive*: https://www.claroty.com/team82/opc-ua-deep-dive-a-complete-guide-to-the-opc-ua-attack-surface

### 2.5 Errores de Infraestructura en Monitoreo Pasivo (SPAN vs. TAP, NAT, VLAN, RTU-over-TCP y Deriva de Reloj)
- **Descartes en SPAN durante ráfagas:** Los switches dan prioridad mínima al tráfico SPAN y descartan tramas bajo carga (y eliminan tramas con CRC malo). **G4 mitiga esto** exponiendo siempre contadores de descarte kernel/interfaz/app (`CaptureDropStats`), reportando huecos TCP (`tcp_stream_gap` vía `R-MOD-008`, emulado en `INC-FAULT-SPANGAP`) y recomendando TAPs físicos en despliegue productivo ([`deploy/scripts/setup-capture-nic.sh`](../deploy/scripts/setup-capture-nic.sh)).
- **Etiquetas VLAN 802.1Q / QinQ:** `crates/flow` desenvuelve automáticamente cabeceras Ethernet 802.1Q/802.1ad (hasta 2 capas) antes de parsear IPv4/IPv6.
- **Deriva de reloj NTP/PTP:** `crates/ops/src/time_sync.rs` consulta `chronyc tracking` real e incluye `ntp_offset_ms` y `ntp_authenticated` en cada `SensorHeartbeat` hacia `ot-fleet-server` (IEC 62443-3-3 SR 6.2).
- **Limitaciones conocidas para planificar en despliegues de campo:**
  - **Enrutamiento asimétrico** en anillos RSTP/MRP/PRP requiere agregar ambas ramas en un *Network Packet Broker* (NPB) antes del sensor.
  - **NAT industrial (skids OEM):** Colocar el TAP detrás del NAT o correlacionar por `unit_id` Modbus.
  - **Modbus RTU-over-TCP (ej. Moxa NPort sin cabecera MBAP):** El tráfico raw con CRC-16 sin MBAP aparecerá como `R-MOD-008` (`invalid_protocol_id`) si llega por el puerto 502 hasta habilitar un perfil/parser dedicado para gateways seriales.
- **Fuentes verificadas:**
  - Zeek `capture-loss.zeek` & `weird.zeek`: https://docs.zeek.org/en/current/scripts/policy/misc/capture-loss.zeek.html | https://docs.zeek.org/en/current/scripts/base/frameworks/notice/weird.zeek.html
  - CISA ICSNPP: https://github.com/cisagov/icsnpp
  - ICS-CERT Defense-in-Depth Recommended Practice: https://us-cert.cisa.gov/sites/default/files/recommended_practices/NCCIC_ICS-CERT_Defense_in_Depth_2016_S508C.pdf

---

## Parte 3 · Matriz de Trazabilidad Real-World → G4 y Brechas Honestas

| Evento Real / Falla | Indicador en el cable | Regla / Módulo G4 | Escenario en `ot-plant-sim` | Punto ciego pasivo / Control compensatorio |
|---|---|---|---|---|
| **FrostyGoop (2024)** / **Oldsmar (2021)** | Escritura Modbus a registros fuera de línea base (incluso desde host autorizado) | **`R-MOD-010`**, `R-MOD-001`, `R-MOD-004` | `INC-ATK-FROSTYGOOP` (`FrostyGoopRegisterTamper`) | Compromiso TLS/TeamViewer previo → monitorear salto DMZ + MFA |
| **PIPEDREAM (2022)** | Barrido multiprotocolo Modbus FC 43 + OPC UA `None` + S7comm | `R-MOD-006`, `R-OPC-001`, `R-S7-001`, `R-IEC-001` | `INC-ATK-PIPEDREAM` (`PipedreamMultiProtoSweep`) | BYOVD local / OPC UA cifrado → EDR en estación + logs del servidor OPC UA |
| **Stuxnet / S7 Sabotage** | S7comm `RequestDownload` (`0x1A`) + `PlcStop` (`0x29`) | `R-S7-001`, `R-IEC-001` | `INC-ATK-S7STOP` | USB air-gap / S7comm-plus cifrado → control físico de llaves selectoras (`RUN`) |
| **Rockwell / HVAC Sabotage** | CIP `WriteTag`/`Reset` (`44818`) · BACnet `WriteProperty`/`Reinit` (`47808`) | `R-ENIP-001`, `R-BAC-001`, `R-IEC-001` | `INC-ATK-ENIP`, `INC-ATK-BACNET` | Acceso físico local → segmentación L1/BMS + llaves físicas |
| **Escáner IT en OT** (NIST 800-82 / `ICSA-19-106-03`) | Nuevo par desde IT + ráfaga de excepciones + latencia PLC | `R-MOD-006`, `R-MOD-005`, `TransactionCorrelator` | `INC-FAULT-ITSCAN`, `INC-FAULT-LATENCY` | El sensor pasivo no puede bloquear el escaneo → ACL en firewall IT/OT |
| **Agotamiento TCP PLC** (S7-1200 / `ENET-UM001`) | `≥ 8` flujos TCP distintos al mismo PLC en `10 s` | **`R-MOD-011`** (`connection_exhaustion`) | `INC-FAULT-CONNEXHAUST` (`PlcConnectionExhaustion`) | Sesiones zombi antes de transmitir datos → configurar TCP Keep-Alives y límite de clientes |
| **Laptop de contratista / Shadow OT** | Nueva IP/MAC en L2 leyendo PLC-1 | `R-MOD-006` + `PassiveInventory::reconcile()` | `INC-FAULT-CONTRACTOR` (`ContractorShadowLaptop`) | Interfaz celular/Wi-Fi secundaria no visible en L2 → política de *jump host* + 802.1X/NAC |
| **Descartes SPAN / Ruido TCP** | Segmentos faltantes / OOO / retransmisiones | `R-MOD-008` (`tcp_stream_gap`) + `CaptureDropStats` | `INC-FAULT-SPANGAP` + 3–5 % ruido TCP | Tráfico perdido antes del NIC → sustituir SPAN por TAP pasivo de hardware |
| **Mantenimiento aprobado / Excepción aislada** | Escritura ingeniería en ventana + `0x06` aislado | `ChangeWindowCalendar` (`SuppressionRecord`), umbral `R-MOD-005` | `INC-MAINT-01/02`, `INC-NORM-BUSY` | Ventanas demasiado amplias reducen sensibilidad → combinar con `R-MOD-010` |
