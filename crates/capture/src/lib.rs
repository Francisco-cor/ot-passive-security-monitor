//! Passive packet capture boundary (ADR-402).
//!
//! This is the ONLY crate in the workspace permitted to depend on FFI/unsafe
//! capture backends (`libpcap`, and later `AF_PACKET`). By design, this crate
//! exposes strictly read-only passive APIs and NEVER transmits packets.

use std::path::Path;

use pcap::{Capture, Offline};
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
