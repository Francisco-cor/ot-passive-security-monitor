#!/usr/bin/env python3
"""Generate a realistic multi-protocol OT pilot lab .pcap fixture with ICS MAC OUIs.

Contains:
- Modbus/TCP (TCP 502): normal G3 poll + unauthorized office write (FC 0x06)
- OPC UA (TCP 4840): rogue client opening SecurityPolicy#None + cleartext WriteRequest
- Siemens S7comm (TCP 102): PLC Stop (0x29) + RequestDownload (0x1A)
- Rockwell EtherNet/IP CIP (TCP 44818): WriteTag (0x4D) + Reset (0x05)
- BACnet/IP (UDP 47808): ReinitializeDevice (20)
"""

import socket
import struct
from pathlib import Path

OUT_PCAP = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "pilot_multi_protocol.pcap"

FLAG_SYN = 0x02
FLAG_PSH = 0x08
FLAG_ACK = 0x10

MAC_RPI_GW = bytes.fromhex("B827EB010203")      # Raspberry Pi Trading (G3 gateway)
MAC_SIEMENS = bytes.fromhex("000E8C112233")     # Siemens AG (S7 PLC / OpenPLC)
MAC_ROCKWELL = bytes.fromhex("0000BC445566")    # Rockwell Automation (ControlLogix)
MAC_SCHNEIDER = bytes.fromhex("000054778899")   # Schneider Electric (OPC UA / HVAC)
MAC_OFFICE = bytes.fromhex("AABBCC001122")      # Office IT workstation


def ip_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def eth_ipv4_tcp(src_mac, dst_mac, src_ip, src_port, dst_ip, dst_port, seq, ack, flags, payload=b""):
    eth = dst_mac + src_mac + b"\x08\x00"
    tcp = struct.pack("!HHIIBBHHH", src_port, dst_port, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 5 << 4, flags, 65535, 0, 0)
    ip_len = 20 + len(tcp) + len(payload)
    ip0 = struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_len, 1, 0x4000, 64, 6, 0, socket.inet_aton(src_ip), socket.inet_aton(dst_ip))
    ip = ip0[:10] + struct.pack("!H", ip_checksum(ip0)) + ip0[12:]
    return eth + ip + tcp + payload


def eth_ipv4_udp(src_mac, dst_mac, src_ip, src_port, dst_ip, dst_port, payload):
    eth = dst_mac + src_mac + b"\x08\x00"
    udp = struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0)
    ip_len = 20 + len(udp) + len(payload)
    ip0 = struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_len, 1, 0x4000, 64, 17, 0, socket.inet_aton(src_ip), socket.inet_aton(dst_ip))
    ip = ip0[:10] + struct.pack("!H", ip_checksum(ip0)) + ip0[12:]
    return eth + ip + udp + payload


def mbap(tx, unit, pdu):
    return struct.pack("!HHHB", tx, 0, 1 + len(pdu), unit) + pdu


def ua_str(s: str) -> bytes:
    b = s.encode()
    return struct.pack("<i", len(b)) + b


def uacp(msg_type: bytes, body: bytes) -> bytes:
    return msg_type + b"F" + struct.pack("<I", 8 + len(body)) + body


def s7_job(pdu_ref: int, params: bytes, data: bytes = b"") -> bytes:
    s7 = struct.pack("!BBHHHH", 0x32, 0x01, 0, pdu_ref, len(params), len(data)) + params + data
    cotp = b"\x02\xF0\x80"
    return struct.pack("!BBH", 0x03, 0x00, 4 + len(cotp) + len(s7)) + cotp + s7


def enip_send_rr(session: int, cip: bytes) -> bytes:
    cpf = struct.pack("<IHHHHHH", 0, 0, 2, 0x0000, 0, 0x00B2, len(cip)) + cip
    return struct.pack("<HHII8sI", 0x006F, len(cpf), session, 0, b"\x00" * 8, 0) + cpf


def bacnet_confirmed(invoke_id: int, service: int, payload: bytes) -> bytes:
    apdu = bytes([0x00, 0x05, invoke_id, service]) + payload
    npdu = b"\x01\x04"
    return struct.pack("!BBH", 0x81, 0x0A, 4 + len(npdu) + len(apdu)) + npdu + apdu


def main():
    ts = 1_700_100_000
    pkts = []

    # 1. Normal Modbus/TCP G3 gateway read (10.10.1.5 -> 10.10.1.20:502) + response
    mb_req = mbap(1, 1, struct.pack("!BHH", 0x03, 0, 5))
    mb_resp = mbap(1, 1, b"\x03\x0a" + b"\x00\x01" * 5)
    pkts.append((ts, 1000, eth_ipv4_tcp(MAC_RPI_GW, MAC_SIEMENS, "10.10.1.5", 50001, "10.10.1.20", 502, 100, 0, FLAG_SYN)))
    pkts.append((ts, 2000, eth_ipv4_tcp(MAC_SIEMENS, MAC_RPI_GW, "10.10.1.20", 502, "10.10.1.5", 50001, 200, 101, FLAG_SYN | FLAG_ACK)))
    pkts.append((ts, 3000, eth_ipv4_tcp(MAC_RPI_GW, MAC_SIEMENS, "10.10.1.5", 50001, "10.10.1.20", 502, 101, 201, FLAG_PSH | FLAG_ACK, mb_req)))
    pkts.append((ts, 5000, eth_ipv4_tcp(MAC_SIEMENS, MAC_RPI_GW, "10.10.1.20", 502, "10.10.1.5", 50001, 201, 101 + len(mb_req), FLAG_PSH | FLAG_ACK, mb_resp)))

    # 2. Unauthorized Office IT Modbus write (10.10.99.50 -> 10.10.1.20:502)
    mb_wr = mbap(2, 1, struct.pack("!BHH", 0x06, 100, 999))
    pkts.append((ts + 1, 1000, eth_ipv4_tcp(MAC_OFFICE, MAC_SIEMENS, "10.10.99.50", 51000, "10.10.1.20", 502, 500, 0, FLAG_SYN)))
    pkts.append((ts + 1, 2000, eth_ipv4_tcp(MAC_OFFICE, MAC_SIEMENS, "10.10.99.50", 51000, "10.10.1.20", 502, 501, 1, FLAG_PSH | FLAG_ACK, mb_wr)))

    # 3. Rogue OPC UA SecurityPolicy#None + WriteRequest (10.10.99.50 -> 10.10.1.30:4840)
    hel = uacp(b"HEL", struct.pack("<IIIII", 0, 65536, 65536, 0, 0) + ua_str("opc.tcp://10.10.1.30:4840"))
    opn = uacp(b"OPN", struct.pack("<I", 42) + ua_str("http://opcfoundation.org/UA/SecurityPolicy#None") + struct.pack("<iiII", -1, -1, 1, 1))
    msg = uacp(b"MSG", struct.pack("<IIIIBBH", 42, 1, 2, 10, 0x01, 0x00, 673) + b"\x01\x02")
    opc_stream = hel + opn + msg
    pkts.append((ts + 2, 1000, eth_ipv4_tcp(MAC_OFFICE, MAC_SCHNEIDER, "10.10.99.50", 52000, "10.10.1.30", 4840, 1000, 0, FLAG_SYN)))
    pkts.append((ts + 2, 2000, eth_ipv4_tcp(MAC_OFFICE, MAC_SCHNEIDER, "10.10.99.50", 52000, "10.10.1.30", 4840, 1001, 1, FLAG_PSH | FLAG_ACK, opc_stream)))

    # 4. Siemens S7comm PLC Stop (0x29) + Program Download (0x1A) (10.10.99.50 -> 10.10.1.21:102)
    s7_stop = s7_job(1, b"\x29\x00\x00\x00\x00")
    s7_dl = s7_job(2, b"\x1A\x00")
    pkts.append((ts + 3, 1000, eth_ipv4_tcp(MAC_OFFICE, MAC_SIEMENS, "10.10.99.50", 53000, "10.10.1.21", 102, 2000, 0, FLAG_SYN)))
    pkts.append((ts + 3, 2000, eth_ipv4_tcp(MAC_OFFICE, MAC_SIEMENS, "10.10.99.50", 53000, "10.10.1.21", 102, 2001, 1, FLAG_PSH | FLAG_ACK, s7_stop)))
    pkts.append((ts + 4, 1000, eth_ipv4_tcp(MAC_OFFICE, MAC_SIEMENS, "10.10.99.50", 53001, "10.10.1.21", 102, 3000, 0, FLAG_SYN)))
    pkts.append((ts + 4, 2000, eth_ipv4_tcp(MAC_OFFICE, MAC_SIEMENS, "10.10.99.50", 53001, "10.10.1.21", 102, 3001, 1, FLAG_PSH | FLAG_ACK, s7_dl)))

    # 5. Rockwell EtherNet/IP CIP WriteTag (0x4D) + Reset (0x05) (10.10.99.50 -> 10.10.1.22:44818)
    enip_wr = enip_send_rr(0xCAFEBABE, b"\x4D\x02\x91\x02SP")
    enip_rst = enip_send_rr(0xCAFEBABE, b"\x05\x02\x20\x01\x24\x01")
    pkts.append((ts + 5, 1000, eth_ipv4_tcp(MAC_OFFICE, MAC_ROCKWELL, "10.10.99.50", 54000, "10.10.1.22", 44818, 4000, 0, FLAG_SYN)))
    pkts.append((ts + 5, 2000, eth_ipv4_tcp(MAC_OFFICE, MAC_ROCKWELL, "10.10.99.50", 54000, "10.10.1.22", 44818, 4001, 1, FLAG_PSH | FLAG_ACK, enip_wr)))
    pkts.append((ts + 6, 1000, eth_ipv4_tcp(MAC_OFFICE, MAC_ROCKWELL, "10.10.99.50", 54001, "10.10.1.22", 44818, 5000, 0, FLAG_SYN)))
    pkts.append((ts + 6, 2000, eth_ipv4_tcp(MAC_OFFICE, MAC_ROCKWELL, "10.10.99.50", 54001, "10.10.1.22", 44818, 5001, 1, FLAG_PSH | FLAG_ACK, enip_rst)))

    # 6. BACnet/IP ReinitializeDevice (20) (10.10.99.50 -> 10.10.1.23:47808 UDP)
    bac = bacnet_confirmed(1, 20, b"\x09\x00")
    pkts.append((ts + 7, 1000, eth_ipv4_udp(MAC_OFFICE, MAC_SCHNEIDER, "10.10.99.50", 47808, "10.10.1.23", 47808, bac)))

    OUT_PCAP.parent.mkdir(parents=True, exist_ok=True)
    with open(OUT_PCAP, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for s, us, data in pkts:
            f.write(struct.pack("<IIII", s, us, len(data), len(data)))
            f.write(data)
    print(f"Wrote {len(pkts)} packets to {OUT_PCAP}")


if __name__ == "__main__":
    main()
