#![forbid(unsafe_code)]

//! Zero-copy safe Rust decoders for additional industrial protocols common in
//! manufacturing, automotive, and HVAC plants:
//! - Siemens S7comm (TCP 102: TPKT + COTP + S7 PDU)
//! - Rockwell / Allen-Bradley EtherNet/IP & CIP (TCP 44818)
//! - BACnet/IP (UDP 47808: BVLC + NPDU + APDU)

pub mod bacnet;
pub mod enip;
pub mod s7comm;

pub use bacnet::{BacnetApduType, BacnetError, BacnetFrame, BacnetService, parse_bacnet_ip};
pub use enip::{CipService, EnipCommand, EnipError, EnipFrame, parse_enip};
pub use s7comm::{S7Error, S7Frame, S7Function, S7Rosctr, parse_s7_tpkt};
