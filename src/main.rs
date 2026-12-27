use std::env;
use std::net::Ipv4Addr;
use std::process;

use pcap::Capture;

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 2 {
        eprintln!("Uso: {} <archivo.pcap>", args[0]);
        process::exit(2);
    }

    let path = &args[1];
    let mut cap = match Capture::from_file(path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Error abriendo pcap '{path}': {e}");
            process::exit(1);
        }
    };

    if let Err(e) = cap.filter("tcp port 502", true) {
        eprintln!("Error aplicando filtro BPF: {e}");
        process::exit(1);
    }

    while let Ok(pkt) = cap.next_packet() {
        if let Some(info) = parse_single_pdu_packet(pkt.data) {
            println!(
                "{}:{} -> {}:{} | unit_id={} | fc=0x{:02X} ({})",
                info.src_ip, info.src_port, info.dst_ip, info.dst_port, info.unit_id, info.fc, info.fc
            );
        }
    }
}

struct ModbusSummary {
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    unit_id: u8,
    fc: u8,
}

/// F0 naive parser: assumes Ethernet + IPv4 + TCP + 1 Modbus/TCP PDU per packet.
fn parse_single_pdu_packet(data: &[u8]) -> Option<ModbusSummary> {
    if data.len() < 14 {
        return None;
    }
    let ethertype = u16::from_be_bytes([data[12], data[13]]);
    if ethertype != 0x0800 {
        return None;
    }

    let ip = &data[14..];
    if ip.len() < 20 || (ip[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((ip[0] & 0x0f) as usize) * 4;
    if ihl < 20 || ip.len() < ihl || ip[9] != 6 {
        return None;
    }
    let total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    let ip_end = total_len.min(ip.len());
    if ip_end < ihl {
        return None;
    }

    let src_ip = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
    let dst_ip = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);

    let tcp = &ip[ihl..ip_end];
    if tcp.len() < 20 {
        return None;
    }
    let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    let data_offset = ((tcp[12] >> 4) as usize) * 4;
    if data_offset < 20 || tcp.len() < data_offset {
        return None;
    }

    let payload = &tcp[data_offset..];
    // MBAP (7 bytes) + function code (1 byte)
    if payload.len() < 8 {
        return None;
    }
    let unit_id = payload[6];
    let fc = payload[7];

    Some(ModbusSummary {
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        unit_id,
        fc,
    })
}
