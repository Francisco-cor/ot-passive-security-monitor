#![forbid(unsafe_code)]

//! Safe, bounded 5-tuple TCP flow table and stream reassembly (ADR-402, ADR-403).

pub mod packet;
pub mod reassembly;
pub mod table;

pub use packet::{
    DetectedProtocol, L2OtFrame, PacketError, TcpFlags, TcpSegment, UdpDatagram,
    detect_tcp_protocol_hint, format_mac, parse_l2_ot_frame, parse_tcp_packet, parse_udp_packet,
};
pub use reassembly::{GapReason, StreamEvent, TcpStreamReassembler};
pub use table::{
    FlowConfig, FlowDirection, FlowEvent, FlowKey, FlowStats, FlowTable, StreamEndpoints,
};
