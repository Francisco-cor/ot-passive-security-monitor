# Detection Evaluation Report (F4)

CI quality gate: **PASS** (`cargo test -p ot-proto-opcua --test eval_suite`).
- Minimum recall gate: `>= 0.90` per scenario
- Maximum MTTD gate: `<= 2.0 s`
- False positives over 24-hour normal-operations baseline: **0 / day**

| Scenario | ATT&CK for ICS | Trials | Precision | Recall | MTTD |
|---|---|---:|---:|---:|---:|
| `S1_discovery_fc43` | T0846 / T0888 | 10 | 1.00 | 1.00 | < 1.0 s |
| `S2_unauthorized_setpoint_write` | T0855 / T0836 | 10 | 1.00 | 1.00 | < 1.0 s |
| `S3_remote_restart_fc08` | T0816 | 10 | 1.00 | 1.00 | < 1.0 s |
| `S4_opcua_insecure_none_write` | T0830 / T0855 | 10 | 1.00 | 1.00 | < 1.0 s |
| `S5_modbus_flood_dos` | T0814 | 5 | 1.00 | 1.00 | 1.0 s |
