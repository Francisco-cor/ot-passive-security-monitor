use ot_ops::{DiskSpool, RotatedJsonlSink, parse_chronyc_tracking};

#[test]
fn rotated_jsonl_sink_rotates_cleanly() {
    let dir = std::env::temp_dir().join("g4_test_rot_sink");
    let _ = std::fs::remove_dir_all(&dir);
    let base = dir.join("alerts.jsonl");

    let mut sink = RotatedJsonlSink::open(&base, 1024, 3).unwrap();
    for i in 0..40 {
        sink.write_raw_line(&format!(
            "{{\"idx\":{i},\"msg\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}"
        ))
        .unwrap();
    }
    assert_eq!(sink.lines_written, 40);
    assert!(base.exists());
    assert!(dir.join("alerts.jsonl.1").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn disk_spool_buffers_and_drains_on_recovery() {
    let dir = std::env::temp_dir().join("g4_test_spool");
    let _ = std::fs::remove_dir_all(&dir);
    let spool_file = dir.join("siem.spool");

    let spool = DiskSpool::new(&spool_file, 64 * 1024).unwrap();
    assert!(spool.push("alert-1").unwrap());
    assert!(spool.push("alert-2").unwrap());
    assert!(spool.push("alert-3").unwrap());
    assert_eq!(spool.pending_count(), 3);

    // Simulate partial recovery: first succeeds, second fails -> alert-2 & alert-3 stay spooled
    let mut delivered = Vec::new();
    let cnt = spool
        .drain_with(|line| {
            if line == "alert-1" {
                delivered.push(line.to_owned());
                Ok(())
            } else {
                Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "down",
                ))
            }
        })
        .unwrap();
    assert_eq!(cnt, 1);
    assert_eq!(spool.pending_count(), 2);

    // Full recovery drains remaining 2
    let cnt2 = spool
        .drain_with(|line| {
            delivered.push(line.to_owned());
            Ok(())
        })
        .unwrap();
    assert_eq!(cnt2, 2);
    assert_eq!(spool.pending_count(), 0);
    assert_eq!(delivered, vec!["alert-1", "alert-2", "alert-3"]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn parses_chronyc_tracking_output() {
    let sample = "\
Reference ID    : A29FC801 (time.cloudflare.com)
Stratum         : 3
Ref time (UTC)  : Sun Dec 27 12:00:00 2026
System time     : 0.001250000 seconds slow of NTP time
Last offset     : -0.000100000 seconds
RMS offset      : 0.000500000 seconds
Leap status     : Normal
";
    let status = parse_chronyc_tracking(sample).unwrap();
    assert!(status.synchronized);
    assert!(status.ntp_authenticated);
    assert!((status.ntp_offset_ms - (-1.25)).abs() < 0.001);
}
