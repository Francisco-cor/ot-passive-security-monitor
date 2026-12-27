#![forbid(unsafe_code)]

//! Industrial Plant Digital Twin (`ot-plant-sim`).
//!
//! Emulates a realistic multi-zone manufacturing plant (Purdue L1/L3/L4) with:
//! - Deterministic physical process simulation (press line, PID cure oven, conveyor, HVAC chiller)
//! - Accelerated 24h/72h `.pcap` + `truth.jsonl` synthesis with realistic TCP noise
//! - Live async TCP/UDP OT protocol servers (Modbus, OPC UA, S7comm, EtherNet/IP, BACnet/IP)
//! - Live HTTP control & fault/attack scenario injector

pub mod live_servers;
pub mod pcap_synth;
pub mod physics;
pub mod scenarios;

pub use physics::{PhysicalAlarm, PlantState, Shift, XorShift64};
pub use scenarios::{EventCategory, IncidentKind, PlantTimeline, ScheduledIncident, TruthRecord};
