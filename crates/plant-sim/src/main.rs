#![forbid(unsafe_code)]

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Parser, ValueEnum};
use ot_plant_sim::PlantTimeline;
use ot_plant_sim::live_servers::{
    LivePlant, build_sim_router, spawn_bacnet_server, spawn_enip_server, spawn_modbus_server,
    spawn_opcua_server, spawn_s7_server,
};
use ot_plant_sim::pcap_synth::synthesize_plant_pcap;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum SimMode {
    /// Fast deterministic accelerated simulation generating `.pcap` + `truth.jsonl`.
    Pcap,
    /// Real-time live TCP/UDP OT protocol servers + physical tick loop + HTTP injector.
    Live,
}

#[derive(Debug, Parser)]
#[command(
    name = "ot-plant-sim",
    version,
    about = "Emulated Industrial Plant Digital Twin for G4"
)]
struct Args {
    #[arg(long, value_enum, default_value_t = SimMode::Pcap)]
    mode: SimMode,

    /// Declarative YAML timeline for `--mode pcap`.
    #[arg(long, default_value = "config/plant_timeline_24h.yaml")]
    timeline: PathBuf,

    /// Output `.pcap` path for `--mode pcap`.
    #[arg(long, default_value = "/tmp/plant_24h.pcap")]
    out_pcap: PathBuf,

    /// Output `truth.jsonl` path for `--mode pcap`.
    #[arg(long, default_value = "/tmp/plant_24h.truth.jsonl")]
    out_truth: PathBuf,

    /// Deterministic PRNG seed.
    #[arg(long, default_value_t = 42)]
    seed: u64,

    /// HTTP bind address for live state & scenario injector (`--mode live`).
    #[arg(long, default_value = "127.0.0.1:8090")]
    http_bind: SocketAddr,

    /// Live Modbus/TCP bind address (`--mode live`).
    #[arg(long, default_value = "127.0.0.1:5020")]
    modbus_bind: String,

    /// Live OPC UA bind address (`--mode live`).
    #[arg(long, default_value = "127.0.0.1:4840")]
    opcua_bind: String,

    /// Live Siemens S7comm bind address (`--mode live`).
    #[arg(long, default_value = "127.0.0.1:10200")]
    s7_bind: String,

    /// Live Rockwell EtherNet/IP bind address (`--mode live`).
    #[arg(long, default_value = "127.0.0.1:44818")]
    enip_bind: String,

    /// Live BACnet/IP UDP bind address (`--mode live`).
    #[arg(long, default_value = "127.0.0.1:47808")]
    bacnet_bind: String,
}

#[tokio::main]
async fn main() {
    let args = Args::parse();

    match args.mode {
        SimMode::Pcap => {
            let yaml = fs::read_to_string(&args.timeline).unwrap_or_else(|e| {
                eprintln!("failed to read timeline '{}': {e}", args.timeline.display());
                process::exit(1);
            });
            let timeline = PlantTimeline::from_yaml(&yaml).unwrap_or_else(|e| {
                eprintln!("invalid timeline YAML: {e}");
                process::exit(1);
            });
            match synthesize_plant_pcap(&timeline, args.seed, &args.out_pcap, &args.out_truth) {
                Ok(summary) => {
                    eprintln!(
                        "synthesized '{}' -> pcap={} packets={} polls={} tcp_noise={} incidents={} active_physical_alarms={:?}",
                        timeline.name,
                        args.out_pcap.display(),
                        summary.packets_written,
                        summary.normal_polls,
                        summary.tcp_noise_events,
                        summary.truth_records.len(),
                        summary.final_state.active_alarms,
                    );
                }
                Err(e) => {
                    eprintln!("synthesis failed: {e}");
                    process::exit(1);
                }
            }
        }
        SimMode::Live => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(1_700_000_000);
            let plant = LivePlant::new(now, args.seed);

            spawn_modbus_server(&args.modbus_bind, Arc::clone(&plant))
                .await
                .expect("bind modbus");
            spawn_opcua_server(&args.opcua_bind, Arc::clone(&plant))
                .await
                .expect("bind opcua");
            spawn_s7_server(&args.s7_bind, Arc::clone(&plant))
                .await
                .expect("bind s7");
            spawn_enip_server(&args.enip_bind, Arc::clone(&plant))
                .await
                .expect("bind enip");
            spawn_bacnet_server(&args.bacnet_bind, Arc::clone(&plant))
                .await
                .expect("bind bacnet");

            // 1 Hz physical plant simulation tick loop
            let tick_plant = Arc::clone(&plant);
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(1));
                loop {
                    interval.tick().await;
                    let mut st = tick_plant.state.write().unwrap();
                    let mut rng = tick_plant.rng.write().unwrap();
                    st.step(1, &mut rng);
                }
            });

            eprintln!(
                "ot-plant-sim LIVE ready: http={} modbus={} opcua={} s7={} enip={} bacnet={}",
                args.http_bind,
                args.modbus_bind,
                args.opcua_bind,
                args.s7_bind,
                args.enip_bind,
                args.bacnet_bind,
            );
            let listener = tokio::net::TcpListener::bind(args.http_bind)
                .await
                .expect("bind http injector");
            axum::serve(listener, build_sim_router(plant))
                .await
                .expect("http server error");
        }
    }
}
