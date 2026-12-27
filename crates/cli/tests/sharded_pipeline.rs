use std::path::PathBuf;

use ot_monitor::{PipelineConfig, process_pcap};

fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("tests")
        .join("fixtures")
        .join(name)
}

#[test]
fn sharded_parallel_pipeline_matches_single_threaded_output() {
    let fixtures = [
        "modbus_split_2_segments.pcap",
        "modbus_split_3_segments.pcap",
        "modbus_multi_pdu_single_segment.pcap",
        "modbus_ooo_and_retransmission.pcap",
        "modbus_malformed_and_exceptions.pcap",
    ];

    for fixture in fixtures {
        let single_cfg = PipelineConfig {
            workers: 1,
            ..PipelineConfig::default()
        };
        let multi_cfg = PipelineConfig {
            workers: 4,
            channel_capacity: 64,
            ..PipelineConfig::default()
        };

        let mut single_events = Vec::new();
        let s1 = process_pcap(fixture_path(fixture), &single_cfg, |e| {
            single_events.push(e)
        })
        .unwrap();

        let mut multi_events = Vec::new();
        let s4 = process_pcap(fixture_path(fixture), &multi_cfg, |e| multi_events.push(e)).unwrap();

        assert_eq!(
            s1.events_emitted, s4.events_emitted,
            "count mismatch on {fixture}"
        );
        assert_eq!(
            s1.malformed_events, s4.malformed_events,
            "malformed mismatch on {fixture}"
        );
        assert_eq!(s4.app_dropped_packets, 0, "unexpected drops on {fixture}");
        assert_eq!(
            single_events, multi_events,
            "event order/content mismatch on {fixture}"
        );
    }
}
