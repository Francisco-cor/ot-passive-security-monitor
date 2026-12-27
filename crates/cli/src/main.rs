#![forbid(unsafe_code)]

use std::io::{self, BufWriter, Write};
use std::path::PathBuf;
use std::process;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use clap::Parser;
use ot_capture::LiveCaptureConfig;
use ot_flow::FlowConfig;
use ot_monitor::{PipelineConfig, process_live, process_pcap};

/// Passive OT security monitor CLI (strictly read-only; never transmits).
#[derive(Debug, Parser)]
#[command(name = "ot-monitor", version, about)]
struct Args {
    /// Path to input .pcap or .pcapng file (mutually exclusive with --interface).
    #[arg(long, short = 'r', conflicts_with = "interface")]
    pcap: Option<PathBuf>,

    /// Passive live capture network interface (must be IP-less TAP/SPAN NIC).
    #[arg(long, short = 'i', conflicts_with = "pcap")]
    interface: Option<String>,

    /// Logical sensor identifier included in emitted events.
    #[arg(long, default_value = "sensor-lab-01")]
    sensor: String,

    /// Industrial zone identifier included in emitted events.
    #[arg(long, default_value = "cell-a")]
    zone: String,

    /// TCP port to decode as Modbus/TCP.
    #[arg(long, default_value_t = 502)]
    port: u16,

    /// Optional BPF filter override (pass empty string to disable BPF filtering).
    #[arg(long)]
    bpf: Option<String>,

    /// Number of flow-sharded worker threads (preserves strict per-flow ordering).
    #[arg(long, default_value_t = 1)]
    workers: usize,

    /// Bounded channel capacity per worker shard.
    #[arg(long, default_value_t = 1024)]
    channel_capacity: usize,

    /// Maximum out-of-order reassembly bytes per TCP flow.
    #[arg(long, default_value_t = 65_536)]
    max_flow_bytes: usize,

    /// Maximum out-of-order reassembly bytes across all active TCP flows.
    #[arg(long, default_value_t = 16_777_216)]
    max_global_bytes: usize,

    /// Maximum concurrent TCP flows tracked.
    #[arg(long, default_value_t = 10_000)]
    max_flows: usize,

    /// Pretty-print JSON events instead of NDJSON.
    #[arg(long)]
    pretty: bool,
}

fn main() {
    let args = Args::parse();
    if args.pcap.is_none() && args.interface.is_none() {
        eprintln!("error: specify either --pcap <file> or --interface <nic>");
        process::exit(2);
    }

    let bpf_filter = match args.bpf {
        Some(f) if f.trim().is_empty() => None,
        Some(f) => Some(f),
        None => Some(format!("tcp port {}", args.port)),
    };

    let config = PipelineConfig {
        sensor: args.sensor,
        zone: args.zone,
        modbus_port: args.port,
        bpf_filter: bpf_filter.clone(),
        flow_config: FlowConfig {
            max_bytes_per_flow: args.max_flow_bytes,
            max_global_bytes: args.max_global_bytes,
            max_flows: args.max_flows,
            idle_timeout_secs: 300,
            server_port_hint: args.port,
        },
        max_decoder_buffer_bytes: args.max_flow_bytes,
        workers: args.workers.max(1),
        channel_capacity: args.channel_capacity.max(16),
    };

    let stdout = io::stdout();
    let mut writer = BufWriter::new(stdout.lock());
    let mut write_err: Option<io::Error> = None;

    let mut on_event = |event| {
        if write_err.is_some() {
            return;
        }
        let serialized = if args.pretty {
            serde_json::to_string_pretty(&event)
        } else {
            serde_json::to_string(&event)
        };
        match serialized {
            Ok(line) => {
                if let Err(e) = writeln!(writer, "{line}") {
                    write_err = Some(e);
                }
            }
            Err(e) => eprintln!("serialization error: {e}"),
        }
    };

    let result = if let Some(pcap_path) = args.pcap {
        process_pcap(&pcap_path, &config, &mut on_event)
    } else {
        let iface = args.interface.unwrap();
        let mut live_cfg = LiveCaptureConfig::new(iface);
        live_cfg.bpf_filter = bpf_filter;
        let stop = Arc::new(AtomicBool::new(false));
        process_live(&live_cfg, &config, stop, &mut on_event)
    };

    if let Err(e) = writer.flush() {
        eprintln!("stdout flush error: {e}");
        process::exit(1);
    }
    if let Some(e) = write_err {
        eprintln!("stdout write error: {e}");
        process::exit(1);
    }

    match result {
        Ok(summary) => {
            eprintln!(
                "processed packets={} tcp_matched={} events={} malformed={} flows_created={} peak_ooo_bytes={} retrans_bytes={} gaps={} kernel_drops={} if_drops={} app_drops={}",
                summary.packets_read,
                summary.tcp_segments_matched,
                summary.events_emitted,
                summary.malformed_events,
                summary.flow_stats.flows_created,
                summary.flow_stats.peak_buffered_bytes,
                summary.flow_stats.total_retransmitted_bytes,
                summary.flow_stats.total_gaps,
                summary.drop_stats.kernel_dropped,
                summary.drop_stats.interface_dropped,
                summary.drop_stats.app_dropped,
            );
        }
        Err(e) => {
            eprintln!("error: {e}");
            process::exit(1);
        }
    }
}
