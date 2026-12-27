//! Passive PLC/RTU Liveness Watchdog (`R-HLTH-001`).
//!
//! Tracks periodic response timestamps from active PLCs/RTUs. If an actively
//! communicating controller suddenly goes silent beyond `silence_timeout_secs`
//! (e.g., watchdog fault after an accidental IT scan, `PLC Stop`, or `ColdRestart`),
//! emits an `OperationalHealth` alert without transmitting a single packet.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};

use ot_events::Timestamp;

use crate::ocsf::{AlertPlane, AttackMapping, OcsfAlert, Severity};

#[derive(Debug, Clone)]
struct PeerState {
    last_seen_secs: i64,
    last_port: u16,
    response_count: u64,
    alerted: bool,
}

/// Strictly passive controller liveness watchdog.
#[derive(Debug)]
pub struct LivenessWatchdog {
    silence_timeout_secs: i64,
    min_responses_to_arm: u64,
    monitored_peers: BTreeSet<IpAddr>,
    peers: BTreeMap<IpAddr, PeerState>,
}

impl LivenessWatchdog {
    /// Create a new passive liveness watchdog.
    ///
    /// If `monitored_peers` is empty, any controller IP that emits at least `min_responses_to_arm`
    /// responses is automatically tracked.
    pub fn new(
        silence_timeout_secs: i64,
        min_responses_to_arm: u64,
        monitored_peers: BTreeSet<IpAddr>,
    ) -> Self {
        Self {
            silence_timeout_secs: silence_timeout_secs.max(10),
            min_responses_to_arm: min_responses_to_arm.max(1),
            monitored_peers,
            peers: BTreeMap::new(),
        }
    }

    /// Observe a valid response emitted by a PLC/RTU (`peer_ip`, `peer_port`) at `ts_secs`.
    pub fn observe_response(&mut self, peer_ip: IpAddr, peer_port: u16, ts_secs: i64) {
        if !self.monitored_peers.is_empty() && !self.monitored_peers.contains(&peer_ip) {
            return;
        }
        let st = self.peers.entry(peer_ip).or_insert(PeerState {
            last_seen_secs: ts_secs,
            last_port: peer_port,
            response_count: 0,
            alerted: false,
        });
        if ts_secs >= st.last_seen_secs {
            st.last_seen_secs = ts_secs;
            st.last_port = peer_port;
        }
        st.response_count = st.response_count.saturating_add(1);
        // Re-arm once the PLC resumes answering
        st.alerted = false;
    }

    /// Check whether any armed PLC/RTU has gone silent as of `now_secs`.
    pub fn check_silence(&mut self, now_secs: i64, sensor: &str, zone: &str) -> Vec<OcsfAlert> {
        let mut alerts = Vec::new();
        for (&ip, st) in &mut self.peers {
            if st.response_count < self.min_responses_to_arm || st.alerted {
                continue;
            }
            let elapsed = now_secs - st.last_seen_secs;
            if elapsed >= self.silence_timeout_secs {
                st.alerted = true;
                let ts = Timestamp::new(now_secs, 0);
                alerts.push(OcsfAlert {
                    class_uid: 2004,
                    category_uid: 2,
                    class_name: "Detection Finding".to_owned(),
                    time: ts.to_rfc3339(),
                    time_epoch_secs: now_secs,
                    severity: Severity::High,
                    severity_id: Severity::High.ocsf_id(),
                    alert_plane: AlertPlane::OperationalHealth,
                    rule_id: "R-HLTH-001".to_owned(),
                    title: "PLC/RTU liveness silence detected (passive watchdog)".to_owned(),
                    message: format!(
                        "Controller {ip}:{} stopped responding for {elapsed}s (timeout={}s after {} prior responses; possible scan crash, watchdog trip, or PLC stop)",
                        st.last_port, self.silence_timeout_secs, st.response_count
                    ),
                    attacks: vec![AttackMapping {
                        technique_id: "T0813".to_owned(),
                        technique_name: "Denial of Control".to_owned(),
                        tactic: "Impact".to_owned(),
                    }],
                    sensor: sensor.to_owned(),
                    zone: zone.to_owned(),
                    flow_id: format!("watchdog_{ip}"),
                    src: SocketAddr::new(ip, st.last_port),
                    dst: SocketAddr::new(ip, st.last_port),
                    proto: "liveness_watchdog".to_owned(),
                    unit_id: None,
                    function_code: None,
                    address_range: None,
                    sub_function: None,
                });
            }
        }
        alerts
    }

    /// Number of controllers currently tracked.
    pub fn tracked_count(&self) -> usize {
        self.peers.len()
    }
}
