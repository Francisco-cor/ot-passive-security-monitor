use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use thiserror::Error;

/// Standard libpcap link-layer header types.
pub const DLT_NULL: i32 = 0;
pub const DLT_EN10MB: i32 = 1;
pub const DLT_RAW: i32 = 101;
pub const DLT_LINUX_SLL: i32 = 113;
pub const DLT_LINUX_SLL2: i32 = 276;

/// Parsed TCP header flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TcpFlags {
    pub fin: bool,
    pub syn: bool,
    pub rst: bool,
    pub psh: bool,
    pub ack: bool,
}

impl TcpFlags {
    pub const fn from_byte(b: u8) -> Self {
        Self {
            fin: b & 0x01 != 0,
            syn: b & 0x02 != 0,
            rst: b & 0x04 != 0,
            psh: b & 0x08 != 0,
            ack: b & 0x10 != 0,
        }
    }
}

/// Zero-copy parsed L3/L4 TCP segment (with optional L2 Ethernet MAC addresses).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpSegment<'a> {
    pub src_mac: Option<[u8; 6]>,
    pub dst_mac: Option<[u8; 6]>,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: TcpFlags,
    pub payload: &'a [u8],
}

/// Zero-copy parsed L3/L4 UDP datagram (used for BACnet/IP and future UDP OT protocols).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpDatagram<'a> {
    pub src_mac: Option<[u8; 6]>,
    pub dst_mac: Option<[u8; 6]>,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: &'a [u8],
}

/// Zero-copy parsed non-IP Layer-2 OT frame (e.g., PROFINET DCP EtherType `0x8892`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct L2OtFrame<'a> {
    pub src_mac: Option<[u8; 6]>,
    pub dst_mac: Option<[u8; 6]>,
    pub ethertype: u16,
    pub payload: &'a [u8],
}

/// Format a 6-byte MAC address as uppercase `AA:BB:CC:DD:EE:FF`.
pub fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// Lightweight content-based industrial protocol hint (DPI) to avoid relying solely on ports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DetectedProtocol {
    ModbusTcp,
    ModbusRtuTcp,
    OpcUa,
    S7Comm,
    EtherNetIp,
    BacnetIp,
    Dnp3,
    ProfinetDcp,
    RemoteAccess,
}

/// Inspect initial TCP payload bytes to identify common OT/ICS protocols regardless of port.
pub fn detect_tcp_protocol_hint(
    payload: &[u8],
    src_port: u16,
    dst_port: u16,
) -> Option<DetectedProtocol> {
    // 1. Content-based signatures first (works on non-standard ports)
    if payload.len() >= 8 {
        match &payload[0..3] {
            b"HEL" | b"ACK" | b"ERR" | b"RHE" | b"OPN" | b"MSG" | b"CLO"
                if matches!(payload[3], b'F' | b'C' | b'A') =>
            {
                return Some(DetectedProtocol::OpcUa);
            }
            _ => {}
        }
    }
    // DNP3 Data Link start bytes 0x05 0x64
    if payload.len() >= 10 && payload[0] == 0x05 && payload[1] == 0x64 && payload[2] >= 5 {
        return Some(DetectedProtocol::Dnp3);
    }
    // VNC RFB handshake ("RFB ddd.ddd\n") anchored at offset 0 — Oldsmar / CISA AA25-343A remote HMI abuse
    if payload.len() >= 12
        && &payload[0..4] == b"RFB "
        && payload[7] == b'.'
        && payload[11] == b'\n'
    {
        return Some(DetectedProtocol::RemoteAccess);
    }
    // TPKT (RFC 1006): version=0x03, reserved=0x00, length>=7, followed by COTP/S7
    if payload.len() >= 7 && payload[0] == 0x03 && payload[1] == 0x00 {
        let tpkt_len = u16::from_be_bytes([payload[2], payload[3]]) as usize;
        if tpkt_len >= 7 && (src_port == 102 || dst_port == 102 || payload.get(7) == Some(&0x32)) {
            return Some(DetectedProtocol::S7Comm);
        }
    }
    // EtherNet/IP Encapsulation Header (24 bytes): command in known set
    if payload.len() >= 24 {
        let cmd = u16::from_le_bytes([payload[0], payload[1]]);
        let len = u16::from_le_bytes([payload[2], payload[3]]) as usize;
        let is_enip_cmd = matches!(
            cmd,
            0x0004 | 0x0063 | 0x0064 | 0x0065 | 0x0066 | 0x006F | 0x0070
        );
        if is_enip_cmd
            && 24 + len <= payload.len()
            && (src_port == 44818 || dst_port == 44818 || cmd == 0x0065)
        {
            return Some(DetectedProtocol::EtherNetIp);
        }
    }
    // Modbus/TCP MBAP header: proto_id == 0x0000, length in 2..=254
    if payload.len() >= 8 {
        let proto_id = u16::from_be_bytes([payload[2], payload[3]]);
        let length = u16::from_be_bytes([payload[4], payload[5]]);
        if proto_id == 0x0000 && (2..=254).contains(&length) && (src_port == 502 || dst_port == 502)
        {
            return Some(DetectedProtocol::ModbusTcp);
        }
    }

    // 2. Well-known port fallback (e.g. for SYN packets before payload arrives)
    if src_port == 502 || dst_port == 502 {
        Some(DetectedProtocol::ModbusTcp)
    } else if src_port == 4840 || dst_port == 4840 {
        Some(DetectedProtocol::OpcUa)
    } else if src_port == 102 || dst_port == 102 {
        Some(DetectedProtocol::S7Comm)
    } else if src_port == 44818 || dst_port == 44818 {
        Some(DetectedProtocol::EtherNetIp)
    } else if src_port == 20000 || dst_port == 20000 {
        Some(DetectedProtocol::Dnp3)
    } else if matches!(dst_port, 3389 | 5900..=5909 | 5938)
        || matches!(src_port, 3389 | 5900..=5909 | 5938)
    {
        Some(DetectedProtocol::RemoteAccess)
    } else {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PacketError {
    #[error("unsupported linktype {0}")]
    UnsupportedLinkType(i32),
    #[error("truncated {layer} header")]
    Truncated { layer: &'static str },
    #[error("invalid IPv4 header length {0}")]
    InvalidIpv4HeaderLen(usize),
    #[error("invalid TCP data offset {0}")]
    InvalidTcpDataOffset(usize),
}

/// Parse a raw link-layer frame into a zero-copy `TcpSegment` (including L2 Ethernet MACs when present).
/// Returns `Ok(None)` for non-IP or non-TCP frames (e.g., ARP, UDP, ICMP, IPv4 fragments).
pub fn parse_tcp_packet(linktype: i32, data: &[u8]) -> Result<Option<TcpSegment<'_>>, PacketError> {
    let (src_mac, dst_mac, ethertype, l3) = parse_link_layer(linktype, data)?;
    match ethertype {
        0x0800 => parse_ipv4_tcp(src_mac, dst_mac, l3),
        0x86DD => parse_ipv6_tcp(src_mac, dst_mac, l3),
        _ => Ok(None),
    }
}

/// Parse a raw link-layer frame into a zero-copy `UdpDatagram` (e.g., for BACnet/IP UDP 47808).
pub fn parse_udp_packet(
    linktype: i32,
    data: &[u8],
) -> Result<Option<UdpDatagram<'_>>, PacketError> {
    let (src_mac, dst_mac, ethertype, l3) = parse_link_layer(linktype, data)?;
    match ethertype {
        0x0800 => parse_ipv4_udp(src_mac, dst_mac, l3),
        0x86DD => parse_ipv6_udp(src_mac, dst_mac, l3),
        _ => Ok(None),
    }
}

/// Parse a raw link-layer frame into a zero-copy non-IP Layer-2 OT frame
/// (such as PROFINET DCP EtherType `0x8892`), transparently unwrapping 802.1Q/802.1ad VLAN tags.
pub fn parse_l2_ot_frame(linktype: i32, data: &[u8]) -> Result<Option<L2OtFrame<'_>>, PacketError> {
    let (src_mac, dst_mac, ethertype, payload) = parse_link_layer(linktype, data)?;
    if ethertype == 0x8892 {
        Ok(Some(L2OtFrame {
            src_mac,
            dst_mac,
            ethertype,
            payload,
        }))
    } else {
        Ok(None)
    }
}

type LinkParseResult<'a> = (Option<[u8; 6]>, Option<[u8; 6]>, u16, &'a [u8]);

fn parse_link_layer(linktype: i32, data: &[u8]) -> Result<LinkParseResult<'_>, PacketError> {
    match linktype {
        DLT_EN10MB => parse_ethernet(data),
        DLT_LINUX_SLL => {
            let (et, l3) = parse_linux_sll(data)?;
            Ok((None, None, et, l3))
        }
        DLT_LINUX_SLL2 => {
            let (et, l3) = parse_linux_sll2(data)?;
            Ok((None, None, et, l3))
        }
        DLT_RAW => {
            let version = data
                .first()
                .ok_or(PacketError::Truncated { layer: "raw_ip" })?
                >> 4;
            match version {
                4 => Ok((None, None, 0x0800, data)),
                6 => Ok((None, None, 0x86DD, data)),
                _ => Ok((None, None, 0, &[])),
            }
        }
        DLT_NULL => {
            if data.len() < 4 {
                return Err(PacketError::Truncated {
                    layer: "null_loopback",
                });
            }
            let family = u32::from_ne_bytes([data[0], data[1], data[2], data[3]]);
            match family {
                2 => Ok((None, None, 0x0800, &data[4..])),
                24 | 28 | 30 => Ok((None, None, 0x86DD, &data[4..])),
                _ => Ok((None, None, 0, &[])),
            }
        }
        other => Err(PacketError::UnsupportedLinkType(other)),
    }
}

fn parse_ethernet(data: &[u8]) -> Result<LinkParseResult<'_>, PacketError> {
    if data.len() < 14 {
        return Err(PacketError::Truncated { layer: "ethernet" });
    }
    let dst_mac = [data[0], data[1], data[2], data[3], data[4], data[5]];
    let src_mac = [data[6], data[7], data[8], data[9], data[10], data[11]];
    let mut ethertype = u16::from_be_bytes([data[12], data[13]]);
    let mut offset = 14usize;
    for _ in 0..2 {
        if ethertype == 0x8100 || ethertype == 0x88A8 {
            if data.len() < offset + 4 {
                return Err(PacketError::Truncated { layer: "vlan" });
            }
            ethertype = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
            offset += 4;
        } else {
            break;
        }
    }
    Ok((Some(src_mac), Some(dst_mac), ethertype, &data[offset..]))
}

fn parse_linux_sll(data: &[u8]) -> Result<(u16, &[u8]), PacketError> {
    if data.len() < 16 {
        return Err(PacketError::Truncated { layer: "linux_sll" });
    }
    let ethertype = u16::from_be_bytes([data[14], data[15]]);
    Ok((ethertype, &data[16..]))
}

fn parse_linux_sll2(data: &[u8]) -> Result<(u16, &[u8]), PacketError> {
    if data.len() < 20 {
        return Err(PacketError::Truncated {
            layer: "linux_sll2",
        });
    }
    let ethertype = u16::from_be_bytes([data[0], data[1]]);
    Ok((ethertype, &data[20..]))
}

type L4Payload<'a> = (IpAddr, IpAddr, u8, &'a [u8]);

fn parse_ipv4_l4(ip: &[u8]) -> Result<Option<L4Payload<'_>>, PacketError> {
    if ip.len() < 20 {
        return Err(PacketError::Truncated { layer: "ipv4" });
    }
    if (ip[0] >> 4) != 4 {
        return Ok(None);
    }
    let ihl = usize::from(ip[0] & 0x0F) * 4;
    if ihl < 20 || ip.len() < ihl {
        return Err(PacketError::InvalidIpv4HeaderLen(ihl));
    }
    let total_len = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
    if total_len < ihl {
        return Err(PacketError::Truncated {
            layer: "ipv4_total_len",
        });
    }
    let frag_field = u16::from_be_bytes([ip[6], ip[7]]);
    if (frag_field & 0x3FFF) != 0 {
        return Ok(None);
    }
    let ip_end = total_len.min(ip.len());
    let src_ip = IpAddr::V4(Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]));
    let dst_ip = IpAddr::V4(Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]));
    Ok(Some((src_ip, dst_ip, ip[9], &ip[ihl..ip_end])))
}

fn parse_ipv6_l4(ip: &[u8]) -> Result<Option<L4Payload<'_>>, PacketError> {
    if ip.len() < 40 {
        return Err(PacketError::Truncated { layer: "ipv6" });
    }
    if (ip[0] >> 4) != 6 {
        return Ok(None);
    }
    let payload_len = usize::from(u16::from_be_bytes([ip[4], ip[5]]));
    let next_hdr = ip[6];
    let mut src_bytes = [0u8; 16];
    let mut dst_bytes = [0u8; 16];
    src_bytes.copy_from_slice(&ip[8..24]);
    dst_bytes.copy_from_slice(&ip[24..40]);
    let src_ip = IpAddr::V6(Ipv6Addr::from(src_bytes));
    let dst_ip = IpAddr::V6(Ipv6Addr::from(dst_bytes));
    let end = (40 + payload_len).min(ip.len());
    Ok(Some((src_ip, dst_ip, next_hdr, &ip[40..end])))
}

fn parse_ipv4_tcp(
    src_mac: Option<[u8; 6]>,
    dst_mac: Option<[u8; 6]>,
    ip: &[u8],
) -> Result<Option<TcpSegment<'_>>, PacketError> {
    let Some((src_ip, dst_ip, proto, l4)) = parse_ipv4_l4(ip)? else {
        return Ok(None);
    };
    if proto != 6 {
        return Ok(None);
    }
    parse_tcp_header(src_mac, dst_mac, src_ip, dst_ip, l4).map(Some)
}

fn parse_ipv6_tcp(
    src_mac: Option<[u8; 6]>,
    dst_mac: Option<[u8; 6]>,
    ip: &[u8],
) -> Result<Option<TcpSegment<'_>>, PacketError> {
    let Some((src_ip, dst_ip, proto, l4)) = parse_ipv6_l4(ip)? else {
        return Ok(None);
    };
    if proto != 6 {
        return Ok(None);
    }
    parse_tcp_header(src_mac, dst_mac, src_ip, dst_ip, l4).map(Some)
}

fn parse_ipv4_udp(
    src_mac: Option<[u8; 6]>,
    dst_mac: Option<[u8; 6]>,
    ip: &[u8],
) -> Result<Option<UdpDatagram<'_>>, PacketError> {
    let Some((src_ip, dst_ip, proto, l4)) = parse_ipv4_l4(ip)? else {
        return Ok(None);
    };
    if proto != 17 {
        return Ok(None);
    }
    parse_udp_header(src_mac, dst_mac, src_ip, dst_ip, l4).map(Some)
}

fn parse_ipv6_udp(
    src_mac: Option<[u8; 6]>,
    dst_mac: Option<[u8; 6]>,
    ip: &[u8],
) -> Result<Option<UdpDatagram<'_>>, PacketError> {
    let Some((src_ip, dst_ip, proto, l4)) = parse_ipv6_l4(ip)? else {
        return Ok(None);
    };
    if proto != 17 {
        return Ok(None);
    }
    parse_udp_header(src_mac, dst_mac, src_ip, dst_ip, l4).map(Some)
}

fn parse_udp_header(
    src_mac: Option<[u8; 6]>,
    dst_mac: Option<[u8; 6]>,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    udp: &[u8],
) -> Result<UdpDatagram<'_>, PacketError> {
    if udp.len() < 8 {
        return Err(PacketError::Truncated { layer: "udp" });
    }
    let src_port = u16::from_be_bytes([udp[0], udp[1]]);
    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
    let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if udp_len < 8 {
        return Err(PacketError::Truncated { layer: "udp_len" });
    }
    let end = udp_len.min(udp.len());
    Ok(UdpDatagram {
        src_mac,
        dst_mac,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        payload: &udp[8..end],
    })
}

fn parse_tcp_header(
    src_mac: Option<[u8; 6]>,
    dst_mac: Option<[u8; 6]>,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    tcp: &[u8],
) -> Result<TcpSegment<'_>, PacketError> {
    if tcp.len() < 20 {
        return Err(PacketError::Truncated { layer: "tcp" });
    }
    let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
    let ack = u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]);
    let data_offset = usize::from(tcp[12] >> 4) * 4;
    if data_offset < 20 || tcp.len() < data_offset {
        return Err(PacketError::InvalidTcpDataOffset(data_offset));
    }
    let flags = TcpFlags::from_byte(tcp[13]);
    let payload = &tcp[data_offset..];
    Ok(TcpSegment {
        src_mac,
        dst_mac,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        seq,
        ack,
        flags,
        payload,
    })
}
