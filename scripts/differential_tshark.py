#!/usr/bin/env python3
"""Differential oracle test: compare `ot-monitor` JSON output against Wireshark `tshark -T json`.

Requires `tshark` in PATH. Compares transaction_id, unit_id, and function_code for every
valid Modbus/TCP frame across all reference fixtures in `tests/fixtures/`.
"""

import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = sorted((ROOT / "tests" / "fixtures").glob("modbus_*.pcap"))


def run_ot_monitor(pcap: Path) -> list[dict]:
    cmd = ["cargo", "run", "--quiet", "-p", "ot-monitor", "--", "--pcap", str(pcap)]
    out = subprocess.check_output(cmd, cwd=ROOT, text=True)
    events = [json.loads(line) for line in out.splitlines() if line.strip()]
    return [e for e in events if e.get("malformed") is None]


def run_tshark(pcap: Path) -> list[dict]:
    cmd = [
        "tshark",
        "-r",
        str(pcap),
        "-o",
        "tcp.desegment_tcp_streams:TRUE",
        "-Y",
        "mbtcp",
        "-T",
        "json",
    ]
    raw = subprocess.check_output(cmd, text=True)
    packets = json.loads(raw) if raw.strip() else []
    frames = []
    for pkt in packets:
        layers = pkt.get("_source", {}).get("layers", {})
        mbtcp = layers.get("mbtcp")
        modbus = layers.get("modbus")
        if not mbtcp or not modbus:
            continue
        mbtcp_list = mbtcp if isinstance(mbtcp, list) else [mbtcp]
        modbus_list = modbus if isinstance(modbus, list) else [modbus]
        for mb, pdu in zip(mbtcp_list, modbus_list):
            if int(mb.get("mbtcp.prot_id", "0")) != 0:
                continue
            frames.append(
                {
                    "transaction_id": int(mb["mbtcp.trans_id"]),
                    "unit_id": int(mb["mbtcp.unit_id"]),
                    "function_code": int(pdu["modbus.func_code"]),
                }
            )
    return frames


def main() -> int:
    if not shutil.which("tshark"):
        print("tshark not found in PATH; install Wireshark/tshark to run tshark differential checks.", file=sys.stderr)
        return 0

    mismatches = 0
    for pcap in FIXTURES:
        ours = [
            {
                "transaction_id": e["transaction_id"],
                "unit_id": e["unit_id"],
                "function_code": e["function_code"] & 0x7F if e.get("exception") else e["function_code"],
            }
            for e in run_ot_monitor(pcap)
        ]
        theirs = run_tshark(pcap)
        if ours != theirs:
            print(f"DIFF in {pcap.name}:\n  ours  ={ours}\n  tshark={theirs}", file=sys.stderr)
            mismatches += 1
        else:
            print(f"OK {pcap.name}: {len(ours)} frames matched tshark exactly")

    return 1 if mismatches else 0


if __name__ == "__main__":
    sys.exit(main())
