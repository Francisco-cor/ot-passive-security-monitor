#![forbid(unsafe_code)]

//! Zero-copy safe Rust decoders for additional industrial protocols across
//! manufacturing/automotive, water/utilities, and data-center/BMS verticals:
//! - Siemens S7comm (TCP 102: TPKT + COTP + S7 PDU)
//! - Rockwell / Allen-Bradley EtherNet/IP & CIP (TCP 44818)
//! - BACnet/IP deep (UDP 47808: BVLC BBMD + NPDU + APDU + WriteProperty Priority)
//! - DNP3 over TCP (TCP 20000: IEEE 1815 Data Link + CRC-16/DNP + Transport + App)
//! - PROFINET DCP (Ethernet L2 EtherType 0x8892: IEC 61158-6-10)
//! - Modbus RTU-over-TCP (Serial tunneling with CRC-16/MODBUS)

pub mod bacnet;
pub mod dnp3;
pub mod enip;
pub mod modbus_rtu_tcp;
pub mod profinet_dcp;
pub mod s7comm;

pub use bacnet::{
    BacnetApduType, BacnetBvlcFunction, BacnetError, BacnetFrame, BacnetService,
    encode_bacnet_confirmed, encode_bacnet_register_foreign_device, encode_bacnet_write_bdt,
    encode_bacnet_write_property, parse_bacnet_ip,
};
pub use dnp3::{
    Dnp3AppFunction, Dnp3Error, Dnp3Frame, crc16_dnp, encode_dnp3_request, encode_dnp3_response,
    parse_dnp3,
};
pub use enip::{CipService, EnipCommand, EnipError, EnipFrame, parse_enip};
pub use modbus_rtu_tcp::{
    ModbusRtuError, ModbusRtuFrame, crc16_modbus, encode_modbus_rtu, parse_modbus_rtu_over_tcp,
};
pub use profinet_dcp::{
    PROFINET_DCP_HELLO_MAC, PROFINET_DCP_IDENTIFY_MAC, PROFINET_ETHERTYPE, ProfinetDcpAction,
    ProfinetDcpError, ProfinetDcpFrame, ProfinetDcpService, ProfinetDcpServiceType,
    encode_profinet_dcp, parse_profinet_dcp,
};
pub use s7comm::{S7Error, S7Frame, S7Function, S7Rosctr, parse_s7_tpkt};
