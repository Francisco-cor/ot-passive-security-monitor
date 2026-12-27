#!/usr/bin/env python3
"""Generate deterministic synthetic Modbus/TCP .pcap fixtures for F1 integration tests."""

import os
import socket
import struct
from pathlib import Path

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "tests" / "fixtures"

FLAG_FIN = 0x01
FLAG_SYN = 0x02
FLAG_RST = 0x04
FLAG_PSH = 0x08
FLAG_ACK = 0x10


def ip_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def make_eth_ipv4_tcp(
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
    seq: int,
    ack: int,
    flags: int,
    payload: bytes = b"",
) -> bytes:
    eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    tcp_hdr = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        seq & 0xFFFFFFFF,
        ack & 0xFFFFFFFF,
        5 << 4,
        flags,
        65535,
        0,
        0,
    )
    ip_total = 20 + len(tcp_hdr) + len(payload)
    ip_hdr_zero = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        ip_total,
        1,
        0x4000,
        64,
        6,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    csum = ip_checksum(ip_hdr_zero)
    ip_hdr = ip_hdr_zero[:10] + struct.pack("!H", csum) + ip_hdr_zero[12:]
    return eth + ip_hdr + tcp_hdr + payload


def write_pcap(path: Path, packets: list[tuple[int, int, bytes]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # Little-endian microsecond pcap header, linktype=1 (DLT_EN10MB)
    hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    with open(path, "wb") as f:
        f.write(hdr)
        for ts_sec, ts_usec, pkt in packets:
            f.write(struct.pack("<IIII", ts_sec, ts_usec, len(pkt), len(pkt)))
            f.write(pkt)


def mbap(tx: int, unit: int, pdu: bytes, proto_id: int = 0) -> bytes:
    return struct.pack("!HHHB", tx, proto_id, 1 + len(pdu), unit) + pdu


def main() -> None:
    c_ip, c_port = "10.10.1.5", 50123
    s_ip, s_port = "10.10.1.20", 502
    base_ts = 1_700_000_000

    # 1. Single PDU split across 2 TCP segments + response
    req_fc03 = mbap(1, 1, struct.pack("!BHH", 0x03, 100, 5))
    resp_fc03 = mbap(1, 1, b"\x03\x0a" + b"\x00\x01\x00\x02\x00\x03\x00\x04\x00\x05")
    write_pcap(
        FIXTURES_DIR / "modbus_split_2_segments.pcap",
        [
            (base_ts, 1000, make_eth_ipv4_tcp(c_ip, c_port, s_ip, s_port, 1000, 0, FLAG_SYN)),
            (base_ts, 2000, make_eth_ipv4_tcp(s_ip, s_port, c_ip, c_port, 2000, 1001, FLAG_SYN | FLAG_ACK)),
            (base_ts, 3000, make_eth_ipv4_tcp(c_ip, c_port, s_ip, s_port, 1001, 2001, FLAG_PSH | FLAG_ACK, req_fc03[:5])),
            (base_ts, 4000, make_eth_ipv4_tcp(c_ip, c_port, s_ip, s_port, 1006, 2001, FLAG_PSH | FLAG_ACK, req_fc03[5:])),
            (base_ts, 5000, make_eth_ipv4_tcp(s_ip, s_port, c_ip, c_port, 2001, 1001 + len(req_fc03), FLAG_PSH | FLAG_ACK, resp_fc03)),
            (base_ts, 6000, make_eth_ipv4_tcp(c_ip, c_port, s_ip, s_port, 1001 + len(req_fc03), 2001 + len(resp_fc03), FLAG_FIN | FLAG_ACK)),
            (base_ts, 7000, make_eth_ipv4_tcp(s_ip, s_port, c_ip, c_port, 2001 + len(resp_fc03), 1002 + len(req_fc03), FLAG_FIN | FLAG_ACK)),
        ],
    )

    # 2. Single FC 0x10 Write Multiple Registers PDU split across 3 segments (splitting MBAP header!)
    req_fc10 = mbap(2, 2, struct.pack("!BHHBHH", 0x10, 400, 2, 4, 0x000A, 0x0014))
    write_pcap(
        FIXTURES_DIR / "modbus_split_3_segments.pcap",
        [
            (base_ts, 1000, make_eth_ipv4_tcp(c_ip, c_port + 1, s_ip, s_port, 5000, 0, FLAG_SYN)),
            (base_ts, 2000, make_eth_ipv4_tcp(c_ip, c_port + 1, s_ip, s_port, 5001, 1, FLAG_PSH | FLAG_ACK, req_fc10[:3])),
            (base_ts, 3000, make_eth_ipv4_tcp(c_ip, c_port + 1, s_ip, s_port, 5004, 1, FLAG_PSH | FLAG_ACK, req_fc10[3:10])),
            (base_ts, 4000, make_eth_ipv4_tcp(c_ip, c_port + 1, s_ip, s_port, 5011, 1, FLAG_PSH | FLAG_ACK, req_fc10[10:])),
        ],
    )

    # 3. Three distinct Modbus PDUs concatenated in a single TCP segment
    multi = (
        mbap(10, 1, struct.pack("!BHH", 0x01, 0, 16))
        + mbap(11, 1, struct.pack("!BHH", 0x06, 50, 1234))
        + mbap(12, 1, struct.pack("!BBBB", 0x2B, 0x0E, 0x01, 0x00))
    )
    write_pcap(
        FIXTURES_DIR / "modbus_multi_pdu_single_segment.pcap",
        [
            (base_ts, 1000, make_eth_ipv4_tcp(c_ip, c_port + 2, s_ip, s_port, 8000, 0, FLAG_SYN)),
            (base_ts, 2000, make_eth_ipv4_tcp(c_ip, c_port + 2, s_ip, s_port, 8001, 1, FLAG_PSH | FLAG_ACK, multi)),
        ],
    )

    # 4. Out-of-order segments + exact & partial retransmissions
    p1 = mbap(20, 1, struct.pack("!BHH", 0x03, 0, 4))
    p2 = mbap(21, 1, struct.pack("!BHH", 0x06, 10, 999))
    stream = p1 + p2
    # Split into 3 chunks: [0..8], [8..16], [16..24]
    write_pcap(
        FIXTURES_DIR / "modbus_ooo_and_retransmission.pcap",
        [
            (base_ts, 1000, make_eth_ipv4_tcp(c_ip, c_port + 3, s_ip, s_port, 9000, 0, FLAG_SYN)),
            # Arrive chunk 3 first (out of order)
            (base_ts, 2000, make_eth_ipv4_tcp(c_ip, c_port + 3, s_ip, s_port, 9017, 1, FLAG_PSH | FLAG_ACK, stream[16:])),
            # Arrive chunk 1
            (base_ts, 3000, make_eth_ipv4_tcp(c_ip, c_port + 3, s_ip, s_port, 9001, 1, FLAG_PSH | FLAG_ACK, stream[:8])),
            # Retransmit chunk 1
            (base_ts, 4000, make_eth_ipv4_tcp(c_ip, c_port + 3, s_ip, s_port, 9001, 1, FLAG_PSH | FLAG_ACK, stream[:8])),
            # Arrive chunk 2 with 2-byte leading overlap (partial retransmission)
            (base_ts, 5000, make_eth_ipv4_tcp(c_ip, c_port + 3, s_ip, s_port, 9007, 1, FLAG_PSH | FLAG_ACK, stream[6:16])),
        ],
    )

    # 5. Malformed frames + exception response + resync to valid frame
    bad_proto = mbap(30, 1, struct.pack("!BHH", 0x03, 0, 1), proto_id=0x0007)
    valid_req = mbap(31, 1, struct.pack("!BHH", 0x03, 999, 1))
    bad_coil = mbap(32, 1, struct.pack("!BHH", 0x05, 1, 0x1234))
    exc_resp = mbap(31, 1, struct.pack("!BB", 0x83, 0x02))
    client_stream = bad_proto + valid_req + bad_coil
    write_pcap(
        FIXTURES_DIR / "modbus_malformed_and_exceptions.pcap",
        [
            (base_ts, 1000, make_eth_ipv4_tcp(c_ip, c_port + 4, s_ip, s_port, 12000, 0, FLAG_SYN)),
            (base_ts, 2000, make_eth_ipv4_tcp(s_ip, s_port, c_ip, c_port + 4, 22000, 12001, FLAG_SYN | FLAG_ACK)),
            (base_ts, 3000, make_eth_ipv4_tcp(c_ip, c_port + 4, s_ip, s_port, 12001, 22001, FLAG_PSH | FLAG_ACK, client_stream)),
            (base_ts, 4000, make_eth_ipv4_tcp(s_ip, s_port, c_ip, c_port + 4, 22001, 12001 + len(client_stream), FLAG_PSH | FLAG_ACK, exc_resp)),
        ],
    )
    print(f"Generated 5 fixtures in {FIXTURES_DIR}")


if __name__ == "__main__":
    main()
