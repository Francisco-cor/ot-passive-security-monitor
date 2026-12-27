#![forbid(unsafe_code)]

//! Safe, bounded 5-tuple TCP flow table and stream reassembly (ADR-402, ADR-403).

pub mod packet;
pub mod reassembly;
pub mod table;

pub use packet::{PacketError, TcpFlags, TcpSegment, parse_tcp_packet};
pub use reassembly::{GapReason, StreamEvent, TcpStreamReassembler};
pub use table::{
    FlowConfig, FlowDirection, FlowEvent, FlowKey, FlowStats, FlowTable, StreamEndpoints,
};
