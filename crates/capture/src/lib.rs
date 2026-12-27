//! Passive packet capture boundary (ADR-402).
//!
//! This is the ONLY crate in the workspace permitted to depend on FFI/unsafe
//! capture backends (`libpcap`, and on Linux `AF_PACKET`). By design, this crate
//! exposes strictly read-only passive APIs and NEVER transmits packets.

use std::path::Path;

use pcap::{Active, Capture, Device, Offline};
use thiserror::Error;

/// Errors returned while opening or reading a passive capture source.
#[derive(Debug, Error)]
pub enum CaptureError {
    #[error("failed to open pcap file '{path}': {source}")]
    OpenFile {
        path: String,
        #[source]
        source: pcap::Error,
    },
    #[error("failed to open live passive interface '{interface}': {source}")]
    OpenLive {
        interface: String,
        #[source]
        source: pcap::Error,
    },
    #[error("failed to apply BPF filter '{filter}': {source}")]
    BpfFilter {
        filter: String,
        #[source]
        source: pcap::Error,
    },
    #[error("packet read error: {0}")]
    ReadPacket(#[from] pcap::Error),
}

/// Borrowed raw packet yielded from a passive capture source.
#[derive(Debug, Clone, Copy)]
pub struct RawPacket<'a> {
    pub ts_secs: i64,
    pub ts_micros: u32,
    pub linktype: i32,
    pub orig_len: u32,
    pub data: &'a [u8],
}

/// Owned raw packet for dispatching across bounded worker channels.
#[derive(Debug, Clone)]
pub struct OwnedPacket {
    pub ts_secs: i64,
    pub ts_micros: u32,
    pub linktype: i32,
    pub orig_len: u32,
    pub data: Vec<u8>,
}

impl From<RawPacket<'_>> for OwnedPacket {
    fn from(pkt: RawPacket<'_>) -> Self {
        Self {
            ts_secs: pkt.ts_secs,
            ts_micros: pkt.ts_micros,
            linktype: pkt.linktype,
            orig_len: pkt.orig_len,
            data: pkt.data.to_vec(),
        }
    }
}

/// Always-visible packet drop telemetry (F2): a passive sensor that silently
/// loses packets gives false confidence.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CaptureDropStats {
    /// Total packets received by the capture filter.
    pub received: u64,
    /// Packets dropped by the OS kernel / libpcap ring buffer.
    pub kernel_dropped: u64,
    /// Packets dropped by the NIC / network interface driver.
    pub interface_dropped: u64,
    /// Packets dropped by the user-space application backpressure layer.
    pub app_dropped: u64,
}

impl CaptureDropStats {
    pub const fn total_dropped(&self) -> u64 {
        self.kernel_dropped
            .saturating_add(self.interface_dropped)
            .saturating_add(self.app_dropped)
    }
}

/// Configuration for strictly passive live capture on an IP-less capture NIC.
#[derive(Debug, Clone)]
pub struct LiveCaptureConfig {
    pub interface: String,
    pub snaplen: i32,
    pub buffer_size_bytes: i32,
    pub read_timeout_ms: i32,
    pub promiscuous: bool,
    pub bpf_filter: Option<String>,
}

impl LiveCaptureConfig {
    pub fn new(interface: impl Into<String>) -> Self {
        Self {
            interface: interface.into(),
            snaplen: 65_535,
            buffer_size_bytes: 16 * 1024 * 1024,
            read_timeout_ms: 100,
            promiscuous: true,
            bpf_filter: Some("tcp port 502 or tcp port 4840".to_owned()),
        }
    }
}

/// Read-only live passive capture backed by `libpcap` (promiscuous mode, no transmit API).
pub struct LivePcapReader {
    cap: Capture<Active>,
    linktype: i32,
    packets_read: u64,
}

impl LivePcapReader {
    /// Open a network interface in strictly passive capture mode.
    pub fn open(config: &LiveCaptureConfig) -> Result<Self, CaptureError> {
        let device = Device::from(config.interface.as_str());
        let mut cap = Capture::from_device(device)
            .map_err(|source| CaptureError::OpenLive {
                interface: config.interface.clone(),
                source,
            })?
            .promisc(config.promiscuous)
            .snaplen(config.snaplen)
            .buffer_size(config.buffer_size_bytes)
            .timeout(config.read_timeout_ms)
            .open()
            .map_err(|source| CaptureError::OpenLive {
                interface: config.interface.clone(),
                source,
            })?;

        if let Some(filter) = config.bpf_filter.as_deref()
            && !filter.trim().is_empty()
        {
            cap.filter(filter, true)
                .map_err(|source| CaptureError::BpfFilter {
                    filter: filter.to_owned(),
                    source,
                })?;
        }

        let linktype = cap.get_datalink().0;
        Ok(Self {
            cap,
            linktype,
            packets_read: 0,
        })
    }

    pub fn linktype(&self) -> i32 {
        self.linktype
    }

    pub fn packets_read(&self) -> u64 {
        self.packets_read
    }

    /// Poll the next live packet. Returns `Ok(None)` on read timeout (allowing periodic heartbeats).
    pub fn next_packet(&mut self) -> Result<Option<RawPacket<'_>>, CaptureError> {
        match self.cap.next_packet() {
            Ok(pkt) => {
                self.packets_read += 1;
                #[allow(clippy::unnecessary_cast)]
                let tv_sec = pkt.header.ts.tv_sec as i64;
                let tv_usec = u32::try_from(pkt.header.ts.tv_usec).unwrap_or(0);
                Ok(Some(RawPacket {
                    ts_secs: tv_sec,
                    ts_micros: tv_usec,
                    linktype: self.linktype,
                    orig_len: pkt.header.len,
                    data: pkt.data,
                }))
            }
            Err(pcap::Error::TimeoutExpired) => Ok(None),
            Err(e) => Err(CaptureError::ReadPacket(e)),
        }
    }

    /// Query always-visible kernel and interface packet drop counters from libpcap.
    pub fn drop_stats(&mut self, app_dropped: u64) -> Result<CaptureDropStats, CaptureError> {
        let st = self.cap.stats()?;
        Ok(CaptureDropStats {
            received: u64::from(st.received),
            kernel_dropped: u64::from(st.dropped),
            interface_dropped: u64::from(st.if_dropped),
            app_dropped,
        })
    }
}

/// Read-only offline `.pcap` / `.pcapng` reader backed by `libpcap`.
pub struct OfflinePcapReader {
    cap: Capture<Offline>,
    linktype: i32,
    packets_read: u64,
}

impl OfflinePcapReader {
    /// Open an offline capture file with an optional BPF filter (e.g. `"tcp port 502"`).
    pub fn open(path: impl AsRef<Path>, bpf_filter: Option<&str>) -> Result<Self, CaptureError> {
        let path_ref = path.as_ref();
        let mut cap = Capture::from_file(path_ref).map_err(|source| CaptureError::OpenFile {
            path: path_ref.display().to_string(),
            source,
        })?;
        if let Some(filter) = bpf_filter
            && !filter.trim().is_empty()
        {
            cap.filter(filter, true)
                .map_err(|source| CaptureError::BpfFilter {
                    filter: filter.to_owned(),
                    source,
                })?;
        }
        let linktype = cap.get_datalink().0;
        Ok(Self {
            cap,
            linktype,
            packets_read: 0,
        })
    }

    pub fn linktype(&self) -> i32 {
        self.linktype
    }

    pub fn packets_read(&self) -> u64 {
        self.packets_read
    }

    /// Read the next packet from the capture file, returning `Ok(None)` at EOF.
    pub fn next_packet(&mut self) -> Result<Option<RawPacket<'_>>, CaptureError> {
        match self.cap.next_packet() {
            Ok(pkt) => {
                self.packets_read += 1;
                #[allow(clippy::unnecessary_cast)]
                let tv_sec = pkt.header.ts.tv_sec as i64;
                let tv_usec = u32::try_from(pkt.header.ts.tv_usec).unwrap_or(0);
                Ok(Some(RawPacket {
                    ts_secs: tv_sec,
                    ts_micros: tv_usec,
                    linktype: self.linktype,
                    orig_len: pkt.header.len,
                    data: pkt.data,
                }))
            }
            Err(pcap::Error::NoMorePackets) => Ok(None),
            Err(e) => Err(CaptureError::ReadPacket(e)),
        }
    }
}
