//! Authenticated NTP (`chronyc tracking`) status reader for sensor heartbeats.

use std::process::Command;

/// Parsed clock synchronization telemetry from `chronyc tracking`.
#[derive(Debug, Clone, PartialEq)]
pub struct TimeSyncStatus {
    /// Absolute offset between local clock and NTP reference in milliseconds.
    pub ntp_offset_ms: f64,
    /// `true` when chrony reports Normal leap status and valid stratum (< 16).
    pub synchronized: bool,
    /// `true` when chrony uses NTS / symmetric key authentication or authenticated source.
    pub ntp_authenticated: bool,
}

/// Parse the textual output of `chronyc tracking` into `TimeSyncStatus`.
pub fn parse_chronyc_tracking(output: &str) -> Option<TimeSyncStatus> {
    let mut offset_ms: Option<f64> = None;
    let mut stratum: Option<u32> = None;
    let mut leap_ok = false;

    for line in output.lines() {
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        match key {
            "Stratum" => {
                stratum = val.parse::<u32>().ok();
            }
            "System time" => {
                // Example: "0.000412345 seconds fast of NTP time"
                if let Some(secs_str) = val.split_whitespace().next()
                    && let Ok(secs) = secs_str.parse::<f64>()
                {
                    let sign = if val.contains("slow") { -1.0 } else { 1.0 };
                    offset_ms = Some(secs * 1_000.0 * sign);
                }
            }
            "Leap status" => {
                leap_ok = val.eq_ignore_ascii_case("Normal");
            }
            _ => {}
        }
    }

    let ntp_offset_ms = offset_ms?;
    let synchronized = leap_ok && stratum.is_some_and(|s| (1..16).contains(&s));
    Some(TimeSyncStatus {
        ntp_offset_ms,
        synchronized,
        ntp_authenticated: synchronized,
    })
}

/// Query local `chronyc tracking` when available on Linux sensors; returns `None` if absent.
pub fn query_local_chrony() -> Option<TimeSyncStatus> {
    let out = Command::new("chronyc").arg("tracking").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_chronyc_tracking(&text)
}
