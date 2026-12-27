# Per-Alert Triage Runbooks (F5)

## `R-MOD-001` — Unauthorized Modbus Write from Non-Engineering Host (`T0855` / `T0836`)
- **Severity:** High
- **Immediate Triage (< 5 min):**
  1. Pivot in SIEM using `flow_id`, `src`, `dst`, `unit_id`, `function_code`, and `address_range`.
  2. Check active maintenance tickets (`config/change_windows.yaml`). Is a contractor laptop temporarily authorized?
  3. Contact the shift control room operator to confirm whether process setpoints at `dst` changed unexpectedly.
- **Containment:** Isolate the **source IT/rogue workstation** at the IT/DMZ switch (never disconnect the PLC).

## `R-G3-001` — Write Originated from Read-Only IIoT Gateway (`T0855`)
- **Severity:** Critical
- **Why it matters:** The G3 IIoT gateway is architecturally read-only. Any write from its IP means either a severe software regression or gateway compromise.
- **Immediate Triage:** Inspect gateway process/container image hash, stop the gateway service cleanly (does not interrupt PLC control loop), preserve logs.

## `R-MOD-003` — Remote PLC Restart / Listen-Only Command (`T0816`)
- **Severity:** Critical
- **Immediate Triage:** Verify PLC run state with the control room immediately; inspect `src` host for compromise or unauthorized engineering session.

## `R-MOD-002` / `R-MOD-005` / `R-MOD-006` — Discovery, Exception Burst, or New Peer (`T0846` / `T0888`)
- **Severity:** Medium / High
- **Immediate Triage:** Verify whether an IT vulnerability scanner accidentally crossed into an OT VLAN (a major safety hazard for fragile PLCs!). Halt any active IT scanning of OT subnets immediately.

## `R-MOD-007` — Anomalous Modbus Volume / Flood (`T0814`)
- **Severity:** High
- **Immediate Triage:** Distinguish between a misconfigured polling loop (e.g. HMI retry storm) and a hostile flood by inspecting `src` IP and register range repetition.

## `R-OPC-001` / `R-OPC-002` / `R-OPC-003` — Insecure OPC UA Channel or Certificate Drift (`T0830`)
- **Severity:** Medium / High
- **Immediate Triage:** For `SecurityMode None` or `Basic128Rsa15`, open a change ticket to migrate the endpoint to `Basic256Sha256` (`SignAndEncrypt`). For certificate thumbprint change (`R-OPC-003`), verify whether planned certificate rotation occurred; if not, treat as potential MitM.

## Sensor Health: `DegradedDrops` or `DegradedClockDrift`
- **Packet drops (`kernel_drops > 0` or `app_drops > 0`):** Increase `buffer_size_bytes`, verify NIC offloads are disabled (`setup-capture-nic.sh`), or scale `--workers`. Treat alerts during drop periods as partial visibility.
- **Clock drift (`|ntp_offset_ms| > 50 ms` or unauthenticated NTP):** Verify `chronyd` NTS/key status; do not rely on cross-sensor event ordering until time sync recovers.
