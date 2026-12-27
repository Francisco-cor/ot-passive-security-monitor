# Isolated Lab Attack Scenarios (F4)

All scenarios run **exclusively** against isolated local simulators (OpenPLC / OPC UA simulator / synthetic pcaps) alongside legitimate background polling traffic (G3 gateway model). No reusable offensive tooling is included in this repository.

| Scenario | Protocol | Technique (MITRE ATT&CK for ICS) | Expected Detection Rule |
|---|---|---|---|
| `S1_discovery_fc43` | Modbus/TCP | T0846 / T0888 — FC 43 (`0x2B` MEI Read Device ID) | `R-MOD-002` |
| `S2_unauthorized_setpoint_write` | Modbus/TCP | T0855 / T0836 — FC 6 / FC 16 from non-engineering IP | `R-MOD-001`, `R-MOD-006` |
| `S3_remote_restart_fc08` | Modbus/TCP | T0816 — FC 8 sub-function `0x0001` Restart Comms | `R-MOD-003` |
| `S4_opcua_insecure_none_write` | OPC UA | T0830 / T0855 — `SecurityPolicy#None` + cleartext `WriteRequest` | `R-OPC-001`, `R-OPC-004`, `R-OPC-005` |
| `S5_modbus_flood_dos` | Modbus/TCP | T0814 — 60 Modbus requests in 2 seconds toward PLC | `R-MOD-007` |

Run the CI evaluation gate:
```bash
cargo test -p ot-proto-opcua --test eval_suite
```
