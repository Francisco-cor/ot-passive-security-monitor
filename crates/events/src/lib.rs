#![forbid(unsafe_code)]

//! Normalized OT security event types and JSON serialization.
//!
//! Matches the F1 normalized schema:
//! `{ts, sensor, zone, flow_id, src, dst, proto, unit_id, function_code, op, address_range, exception?, malformed?}`

use std::fmt;
use std::net::SocketAddr;

use ot_proto_modbus::{AddressRange, Direction, ExceptionCode, FrameEvent, Operation};
use serde::{Deserialize, Serialize};

/// UTC timestamp stored as Unix epoch seconds + nanoseconds, serialized as RFC 3339 UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp {
    pub secs: i64,
    pub nanos: u32,
}

impl Timestamp {
    pub const fn new(secs: i64, nanos: u32) -> Self {
        Self { secs, nanos }
    }

    pub const fn from_secs_micros(secs: i64, micros: u32) -> Self {
        Self {
            secs,
            nanos: micros.saturating_mul(1_000),
        }
    }

    pub fn to_rfc3339(self) -> String {
        let total_secs = self.secs;
        let days = total_secs.div_euclid(86_400);
        let secs_of_day = total_secs.rem_euclid(86_400) as u32;
        let hour = secs_of_day / 3_600;
        let minute = (secs_of_day % 3_600) / 60;
        let second = secs_of_day % 60;
        let (year, month, day) = civil_from_days(days);
        let micros = self.nanos / 1_000;
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{micros:06}Z")
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_rfc3339())
    }
}

impl Serialize for Timestamp {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_rfc3339())
    }
}

/// Howard Hinnant's civil-from-days algorithm (days since 1970-01-01 -> (year, month, day)).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

/// Supported industrial protocol identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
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

/// Structured malformed metadata attached to an event (ADR-404).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MalformedInfo {
    pub reason: String,
    pub detail: String,
}

/// Normalized OT security event emitted by the passive sensor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SecurityEvent {
    pub ts: Timestamp,
    pub sensor: String,
    pub zone: String,
    pub flow_id: String,
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub proto: Protocol,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direction: Option<Direction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transaction_id: Option<u16>,
    pub unit_id: Option<u8>,
    pub function_code: Option<u8>,
    pub op: Operation,
    pub address_range: Option<AddressRange>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub_function: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exception: Option<ExceptionCode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub malformed: Option<MalformedInfo>,
}

/// Context attached to events produced on a specific directional stream.
#[derive(Debug, Clone)]
pub struct EventContext<'a> {
    pub ts: Timestamp,
    pub sensor: &'a str,
    pub zone: &'a str,
    pub flow_id: &'a str,
    pub src: SocketAddr,
    pub dst: SocketAddr,
}

impl SecurityEvent {
    /// Convert a decoded Modbus stream `FrameEvent` into a normalized `SecurityEvent`.
    pub fn from_modbus_frame(ctx: &EventContext<'_>, frame: FrameEvent) -> Self {
        match frame {
            FrameEvent::Valid {
                mbap,
                direction,
                function_code,
                operation,
                address_range,
                sub_function,
                exception,
            } => Self {
                ts: ctx.ts,
                sensor: ctx.sensor.to_owned(),
                zone: ctx.zone.to_owned(),
                flow_id: ctx.flow_id.to_owned(),
                src: ctx.src,
                dst: ctx.dst,
                proto: Protocol::ModbusTcp,
                direction: Some(direction),
                transaction_id: Some(mbap.transaction_id),
                unit_id: Some(mbap.unit_id),
                function_code: Some(function_code),
                op: operation,
                address_range,
                sub_function,
                exception,
                malformed: None,
            },
            FrameEvent::Malformed {
                mbap,
                direction,
                function_code,
                reason,
            } => {
                let detail = reason.to_string();
                let kind_name = serde_json::to_value(&reason)
                    .ok()
                    .and_then(|v| v.get("kind").and_then(|k| k.as_str()).map(str::to_owned))
                    .unwrap_or_else(|| "malformed".to_owned());
                Self {
                    ts: ctx.ts,
                    sensor: ctx.sensor.to_owned(),
                    zone: ctx.zone.to_owned(),
                    flow_id: ctx.flow_id.to_owned(),
                    src: ctx.src,
                    dst: ctx.dst,
                    proto: Protocol::ModbusTcp,
                    direction: Some(direction),
                    transaction_id: mbap.map(|h| h.transaction_id),
                    unit_id: mbap.map(|h| h.unit_id),
                    function_code,
                    op: Operation::Other,
                    address_range: None,
                    sub_function: None,
                    exception: None,
                    malformed: Some(MalformedInfo {
                        reason: kind_name,
                        detail,
                    }),
                }
            }
        }
    }

    /// Construct a normalized `malformed` event for TCP stream anomalies
    /// (e.g. missing packet gap or bounded-buffer overflow).
    pub fn from_stream_anomaly(
        ctx: &EventContext<'_>,
        direction: Direction,
        reason: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            ts: ctx.ts,
            sensor: ctx.sensor.to_owned(),
            zone: ctx.zone.to_owned(),
            flow_id: ctx.flow_id.to_owned(),
            src: ctx.src,
            dst: ctx.dst,
            proto: Protocol::ModbusTcp,
            direction: Some(direction),
            transaction_id: None,
            unit_id: None,
            function_code: None,
            op: Operation::Other,
            address_range: None,
            sub_function: None,
            exception: None,
            malformed: Some(MalformedInfo {
                reason: reason.into(),
                detail: detail.into(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_formats_epoch_and_known_date() {
        assert_eq!(
            Timestamp::new(0, 0).to_rfc3339(),
            "1970-01-01T00:00:00.000000Z"
        );
        // 2023-11-14T22:13:20.123456Z == 1700000000
        assert_eq!(
            Timestamp::from_secs_micros(1_700_000_000, 123_456).to_rfc3339(),
            "2023-11-14T22:13:20.123456Z"
        );
    }
}
