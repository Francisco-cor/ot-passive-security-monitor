//! Real-time async OT protocol servers (Modbus/TCP, OPC UA, S7comm, EtherNet/IP, BACnet/IP)
//! and HTTP Scenario Injector API (`axum`) backed by shared live `PlantState`.

use std::sync::{Arc, RwLock};
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use ot_proto_modbus::{Direction, PduBody, parse_frame};
use ot_proto_opcua::{OpcUaPayload, encode_ack, encode_opn, parse_chunk};
use ot_proto_ot_extra::{
    BacnetService, CipService, S7Function, parse_bacnet_ip, parse_enip, parse_s7_tpkt,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

use crate::physics::{PlantState, XorShift64};
use crate::scenarios::{IncidentKind, TruthRecord};

/// Shared live digital twin runtime state.
pub struct LivePlant {
    pub state: RwLock<PlantState>,
    pub rng: RwLock<XorShift64>,
    pub injected_log: RwLock<Vec<TruthRecord>>,
}

impl LivePlant {
    pub fn new(start_secs: i64, seed: u64) -> Arc<Self> {
        Arc::new(Self {
            state: RwLock::new(PlantState::new(start_secs)),
            rng: RwLock::new(XorShift64::new(seed)),
            injected_log: RwLock::new(Vec::new()),
        })
    }

    /// Apply a live fault or cyberattack directly to the physical plant state and record ground truth.
    pub fn inject(
        &self,
        id: String,
        description: String,
        kind: IncidentKind,
    ) -> (PlantState, TruthRecord) {
        let mut st = self.state.write().unwrap();
        let mut rng = self.rng.write().unwrap();
        let ts = st.sim_time_secs;

        match &kind {
            IncidentKind::ApprovedMaintenanceWrite { register, value }
            | IncidentKind::UnauthorizedModbusWrite { register, value }
            | IncidentKind::WriteOutsideChangeWindow { register, value }
            | IncidentKind::G3GatewayCompromiseWrite { register, value } => {
                st.apply_plc1_register_write(*register, *value);
                st.step(10, &mut rng);
            }
            IncidentKind::PlcLatencySpike { latency_ms, .. } => {
                st.plc1_latency_ms = *latency_ms;
            }
            IncidentKind::ModbusRemoteRestartFc08 => {
                st.plc1_running = false;
                st.refresh_alarms();
            }
            IncidentKind::OpcUaInsecureNoneWrite => {
                st.opcua_security_none_active = true;
            }
            IncidentKind::OpcUaDeprecatedAndCertSwap => {
                st.opcua_cert_version += 1;
            }
            IncidentKind::S7ProgramDownloadAndStop => {
                st.plc2_program_version += 1;
                st.plc2_running = false;
                st.refresh_alarms();
            }
            IncidentKind::EnipWriteTagAndReset => {
                st.plc3_running = false;
                st.refresh_alarms();
            }
            IncidentKind::BacnetTamperAndReinit => {
                st.chiller_setpoint_c = 19.0;
                st.bms_comms_enabled = false;
                st.step(10, &mut rng);
            }
            IncidentKind::FrostyGoopRegisterTamper { start_register, .. } => {
                st.apply_plc1_register_write(*start_register, 2650);
                st.step(30, &mut rng);
            }
            IncidentKind::PipedreamMultiProtoSweep => {
                st.opcua_security_none_active = true;
                st.plc2_program_version += 1;
            }
            IncidentKind::ProfinetDcpResetAttack => {
                st.plc2_running = false;
                st.refresh_alarms();
            }
            IncidentKind::BacnetLifeSafetyOverride => {
                st.chiller_setpoint_c = 22.0;
                st.step(20, &mut rng);
            }
            IncidentKind::TransientPlcBusyException
            | IncidentKind::HmiRetryStorm { .. }
            | IncidentKind::PlcConnectionExhaustion { .. }
            | IncidentKind::ContractorShadowLaptop
            | IncidentKind::ProfinetDcpBenignBoot
            | IncidentKind::OpcUaExpiringCert
            | IncidentKind::ModbusRtuNormalPoll
            | IncidentKind::Dnp3NormalReadPoll
            | IncidentKind::Dnp3DirectOperateAndRestart
            | IncidentKind::RemoteAccessVncBreach
            | IncidentKind::PlcLivenessSilence { .. }
            | IncidentKind::BacnetNormalControlAndRelinquish
            | IncidentKind::BacnetBbmdHijack
            | IncidentKind::BacnetWhoIsDiscovery
            | IncidentKind::AccidentalItScan { .. }
            | IncidentKind::SpanPacketLossGap
            | IncidentKind::ModbusDiscoveryFc43
            | IncidentKind::ModbusFloodDos { .. }
            | IncidentKind::MalformedModbusTraffic => {}
        }

        let rec = TruthRecord {
            id,
            ts_secs: ts,
            category: kind.category(),
            description,
            expected_rule_id: kind.expected_rule_id().map(str::to_owned),
            attack_technique: kind.attack_technique().map(str::to_owned),
            physical_alarms_after: st.active_alarms.clone(),
        };
        let snap = st.clone();
        drop(st);
        drop(rng);

        self.injected_log.write().unwrap().push(rec.clone());
        (snap, rec)
    }

    /// Reset physical plant to clean healthy defaults.
    pub fn reset(&self) -> PlantState {
        let mut st = self.state.write().unwrap();
        let now = st.sim_time_secs;
        *st = PlantState::new(now);
        st.clone()
    }
}

#[derive(Debug, Deserialize)]
pub struct InjectRequest {
    #[serde(default = "default_inj_id")]
    pub id: String,
    #[serde(default = "default_inj_desc")]
    pub description: String,
    pub kind: IncidentKind,
}

fn default_inj_id() -> String {
    "LIVE-INJ".to_owned()
}
fn default_inj_desc() -> String {
    "Live injected scenario".to_owned()
}

#[derive(Debug, Serialize)]
pub struct InjectResponse {
    pub truth: TruthRecord,
    pub state: PlantState,
}

/// Build the HTTP control & live scenario injector router (`GET /sim/state`, `POST /sim/inject`, `POST /sim/reset`).
pub fn build_sim_router(plant: Arc<LivePlant>) -> Router {
    Router::new()
        .route("/sim/state", get(get_state))
        .route("/sim/history", get(get_history))
        .route("/sim/inject", post(post_inject))
        .route("/sim/reset", post(post_reset))
        .with_state(plant)
}

async fn get_state(State(plant): State<Arc<LivePlant>>) -> Json<PlantState> {
    Json(plant.state.read().unwrap().clone())
}

async fn get_history(State(plant): State<Arc<LivePlant>>) -> Json<Vec<TruthRecord>> {
    Json(plant.injected_log.read().unwrap().clone())
}

async fn post_inject(
    State(plant): State<Arc<LivePlant>>,
    Json(req): Json<InjectRequest>,
) -> (StatusCode, Json<InjectResponse>) {
    let (state, truth) = plant.inject(req.id, req.description, req.kind);
    (StatusCode::ACCEPTED, Json(InjectResponse { truth, state }))
}

async fn post_reset(State(plant): State<Arc<LivePlant>>) -> Json<PlantState> {
    Json(plant.reset())
}

/// Handle a single raw Modbus/TCP request frame against live `PlantState` and return the wire response.
pub fn handle_modbus_request(plant: &LivePlant, req_bytes: &[u8]) -> Option<Vec<u8>> {
    let frame = parse_frame(req_bytes, Direction::Request).ok()?;
    let tx = frame.mbap.transaction_id;
    let uid = frame.mbap.unit_id;

    let pdu: Vec<u8> = match frame.pdu.body {
        PduBody::ReadHoldingRegistersRequest {
            start_addr,
            quantity,
        } => {
            let st = plant.state.read().unwrap();
            let regs = st.plc1_holding_registers();
            if usize::from(start_addr) + usize::from(quantity) > regs.len() {
                vec![0x83, 0x02] // Illegal Data Address
            } else {
                let mut v = Vec::with_capacity(2 + usize::from(quantity) * 2);
                v.push(0x03);
                v.push((quantity * 2) as u8);
                for &r in &regs[usize::from(start_addr)..usize::from(start_addr + quantity)] {
                    v.extend_from_slice(&r.to_be_bytes());
                }
                v
            }
        }
        PduBody::WriteSingleRegister {
            register_addr,
            register_value,
        } => {
            plant
                .state
                .write()
                .unwrap()
                .apply_plc1_register_write(register_addr, register_value);
            vec![
                0x06,
                (register_addr >> 8) as u8,
                (register_addr & 0xFF) as u8,
                (register_value >> 8) as u8,
                (register_value & 0xFF) as u8,
            ]
        }
        PduBody::Diagnostics { sub_function, data } => {
            if sub_function == 0x0001 {
                let mut st = plant.state.write().unwrap();
                st.plc1_running = false;
                st.refresh_alarms();
            }
            let mut v = vec![0x08, (sub_function >> 8) as u8, (sub_function & 0xFF) as u8];
            v.extend_from_slice(data);
            v
        }
        PduBody::MeiReadDeviceIdRequest { .. } => {
            // Return basic vendor identification ("G4-OpenPLC")
            let mut v = vec![0x2B, 0x0E, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 10];
            v.extend_from_slice(b"G4-OpenPLC");
            v
        }
        _ => vec![frame.pdu.function_code | 0x80, 0x01],
    };

    let mut out = Vec::with_capacity(7 + pdu.len());
    out.extend_from_slice(&tx.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&((1 + pdu.len()) as u16).to_be_bytes());
    out.push(uid);
    out.extend_from_slice(&pdu);
    Some(out)
}

/// Spawn a live async Modbus/TCP server responding from shared `LivePlant` state.
pub async fn spawn_modbus_server(bind: &str, plant: Arc<LivePlant>) -> std::io::Result<()> {
    let listener = TcpListener::bind(bind).await?;
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let plant = Arc::clone(&plant);
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let latency = plant.state.read().unwrap().plc1_latency_ms;
                    if latency > 0 {
                        tokio::time::sleep(Duration::from_millis(u64::from(latency))).await;
                    }
                    if let Some(resp) = handle_modbus_request(&plant, &buf[..n])
                        && sock.write_all(&resp).await.is_err()
                    {
                        break;
                    }
                }
            });
        }
    });
    Ok(())
}

/// Spawn a live async OPC UA UACP server (`HEL`->`ACK`, `OPN`->`OPN`).
pub async fn spawn_opcua_server(bind: &str, plant: Arc<LivePlant>) -> std::io::Result<()> {
    let listener = TcpListener::bind(bind).await?;
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let plant = Arc::clone(&plant);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if let Ok(chunk) = parse_chunk(&buf[..n], false) {
                        match chunk.payload {
                            OpcUaPayload::Hello { .. } => {
                                let _ = sock.write_all(&encode_ack()).await;
                            }
                            OpcUaPayload::OpenSecureChannel {
                                secure_channel_id,
                                security_policy_uri,
                                security_policy,
                                ..
                            } => {
                                if security_policy.is_unencrypted() {
                                    plant.state.write().unwrap().opcua_security_none_active = true;
                                }
                                let resp =
                                    encode_opn(secure_channel_id, security_policy_uri, None, None);
                                let _ = sock.write_all(&resp).await;
                            }
                            _ => {}
                        }
                    }
                }
            });
        }
    });
    Ok(())
}

/// Spawn a live async Siemens S7comm responder mutating `PlantState::plc2_*`.
pub async fn spawn_s7_server(bind: &str, plant: Arc<LivePlant>) -> std::io::Result<()> {
    let listener = TcpListener::bind(bind).await?;
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let plant = Arc::clone(&plant);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if let Ok(s7) = parse_s7_tpkt(&buf[..n])
                        && let Some(func) = s7.function
                    {
                        let mut st = plant.state.write().unwrap();
                        match func {
                            S7Function::PlcStop => {
                                st.plc2_running = false;
                                st.refresh_alarms();
                            }
                            S7Function::RequestDownload => {
                                st.plc2_program_version += 1;
                            }
                            _ => {}
                        }
                    }
                }
            });
        }
    });
    Ok(())
}

/// Spawn a live async Rockwell EtherNet/IP CIP responder mutating `PlantState::plc3_*`.
pub async fn spawn_enip_server(bind: &str, plant: Arc<LivePlant>) -> std::io::Result<()> {
    let listener = TcpListener::bind(bind).await?;
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let plant = Arc::clone(&plant);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if let Ok(enip) = parse_enip(&buf[..n])
                        && let Some(svc) = enip.cip_service
                    {
                        let mut st = plant.state.write().unwrap();
                        if matches!(svc, CipService::Reset | CipService::Stop) {
                            st.plc3_running = false;
                            st.refresh_alarms();
                        }
                    }
                }
            });
        }
    });
    Ok(())
}

/// Spawn a live async BACnet/IP UDP responder mutating `PlantState::bms_*`.
pub async fn spawn_bacnet_server(bind: &str, plant: Arc<LivePlant>) -> std::io::Result<()> {
    let sock = UdpSocket::bind(bind).await?;
    tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        while let Ok((n, _peer)) = sock.recv_from(&mut buf).await {
            if let Ok(bac) = parse_bacnet_ip(&buf[..n])
                && let Some(svc) = bac.service
            {
                let mut st = plant.state.write().unwrap();
                match svc {
                    BacnetService::ReinitializeDevice
                    | BacnetService::DeviceCommunicationControl => {
                        st.bms_comms_enabled = false;
                        st.refresh_alarms();
                    }
                    BacnetService::WriteProperty => {
                        st.chiller_setpoint_c = 19.0;
                        st.refresh_alarms();
                    }
                    _ => {}
                }
            }
        }
    });
    Ok(())
}
