# Differential Testing Triage Log (F2)

This document records all differential comparisons between `ot-proto-modbus`, CCCS's `sawp-modbus` (`0.14.0`), and Wireshark's `tshark` Modbus/TCP dissector (`mbtcp` + `modbus`).

## Oracle 1: `sawp-modbus 0.14.0`

- **Test suite:** `crates/proto-modbus/tests/differential_sawp.rs`
- **Scope:** All 19 Modbus V1.1b3 public function codes (requests + responses), exception responses, and malformed MBAP frames.
- **Unexplained discrepancies:** **0**.
- **Documented intentional design differences:**
  1. **Coil value strictness (FC 0x05):** `ot-proto-modbus` rejects single-coil values other than `0x0000` and `0xFF00` with `MalformedReason::InvalidCoilValue` (ADR-404), because non-spec coil values are a known PLC fuzzing/exploitation indicator.
  2. **Exception in Request direction:** `ot-proto-modbus` flags `fc >= 0x80` flowing client → server as `MalformedReason::UnexpectedExceptionDirection` rather than treating it as a normal exception response.
  3. **Zero-copy ownership:** `ot-proto-modbus` borrows payload slices directly from `&'a [u8]` with zero heap allocations, whereas `sawp-modbus` allocates `Vec<u8>` fields in `sawp_modbus::Message`.

## Oracle 2: Wireshark `tshark -T json`

- **Script:** `scripts/differential_tshark.py`
- **Scope:** All 5 deterministic `.pcap` fixtures in `tests/fixtures/` (2-segment split, 3-segment split through MBAP header, 3 PDUs in 1 segment, OOO + retransmission, malformed + exception).
- **Documented difference:** Wireshark reports `modbus.func_code` masked with `0x7F` plus a separate `modbus.exception_code` field on exception responses, whereas `ot-proto-modbus` preserves the raw wire `function_code` (`0x80 | orig_fc`) alongside the structured `exception` enum. The differential harness normalizes this representation when comparing fields.
