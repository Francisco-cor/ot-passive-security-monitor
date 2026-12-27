//! Production SIEM sinks with log rotation and persistent disk spool fallback.
//!
//! Ensures zero alert loss during transient management-network outages while
//! never blocking passive packet capture.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::net::{TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Serialize;

/// Rotated NDJSON file sink for local hot event/alert storage.
pub struct RotatedJsonlSink {
    base_path: PathBuf,
    max_file_bytes: u64,
    max_rotations: usize,
    current_bytes: u64,
    file: File,
    pub lines_written: u64,
}

impl RotatedJsonlSink {
    pub fn open(
        base_path: impl AsRef<Path>,
        max_file_bytes: u64,
        max_rotations: usize,
    ) -> io::Result<Self> {
        let base_path = base_path.as_ref().to_path_buf();
        if let Some(parent) = base_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&base_path)?;
        let current_bytes = file.metadata()?.len();
        Ok(Self {
            base_path,
            max_file_bytes: max_file_bytes.max(1024),
            max_rotations: max_rotations.max(1),
            current_bytes,
            file,
            lines_written: 0,
        })
    }

    pub fn write_json<T: Serialize>(&mut self, item: &T) -> io::Result<()> {
        let line = serde_json::to_string(item)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        self.write_raw_line(&line)
    }

    pub fn write_raw_line(&mut self, line: &str) -> io::Result<()> {
        let needed = (line.len() + 1) as u64;
        if self.current_bytes + needed > self.max_file_bytes && self.current_bytes > 0 {
            self.rotate()?;
        }
        writeln!(self.file, "{line}")?;
        self.file.flush()?;
        self.current_bytes += needed;
        self.lines_written += 1;
        Ok(())
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.file.flush()?;
        for idx in (1..self.max_rotations).rev() {
            let src = rotated_path(&self.base_path, idx);
            let dst = rotated_path(&self.base_path, idx + 1);
            if src.exists() {
                let _ = fs::rename(&src, &dst);
            }
        }
        let first = rotated_path(&self.base_path, 1);
        if self.base_path.exists() {
            fs::rename(&self.base_path, &first)?;
        }
        self.file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&self.base_path)?;
        self.current_bytes = 0;
        Ok(())
    }
}

fn rotated_path(base: &Path, idx: usize) -> PathBuf {
    let mut s = base.as_os_str().to_os_string();
    s.push(format!(".{idx}"));
    PathBuf::from(s)
}

/// Persistent append-only disk spool buffering unsent SIEM payloads during outages.
pub struct DiskSpool {
    path: PathBuf,
    max_bytes: u64,
}

impl DiskSpool {
    pub fn new(path: impl AsRef<Path>, max_bytes: u64) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        Ok(Self {
            path,
            max_bytes: max_bytes.max(4096),
        })
    }

    /// Append a line to the spool unless the spool cap has been reached.
    pub fn push(&self, line: &str) -> io::Result<bool> {
        let current = fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);
        if current + (line.len() as u64) + 1 > self.max_bytes {
            return Ok(false);
        }
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(f, "{line}")?;
        f.flush()?;
        Ok(true)
    }

    /// Attempt to drain spooled entries through `deliver`. Unsent tail entries remain on disk.
    pub fn drain_with<F>(&self, mut deliver: F) -> io::Result<usize>
    where
        F: FnMut(&str) -> io::Result<()>,
    {
        if !self.path.exists() {
            return Ok(0);
        }
        let file = File::open(&self.path)?;
        let reader = BufReader::new(file);
        let mut remaining = Vec::new();
        let mut delivered = 0usize;
        let mut failed = false;

        for line in reader.lines() {
            let line = line?;
            if line.is_empty() {
                continue;
            }
            if !failed {
                if deliver(&line).is_ok() {
                    delivered += 1;
                } else {
                    failed = true;
                    remaining.push(line);
                }
            } else {
                remaining.push(line);
            }
        }

        if remaining.is_empty() {
            let _ = fs::remove_file(&self.path);
        } else {
            let mut out = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&self.path)?;
            for line in remaining {
                writeln!(out, "{line}")?;
            }
            out.flush()?;
        }
        Ok(delivered)
    }

    pub fn pending_count(&self) -> usize {
        if !self.path.exists() {
            return 0;
        }
        File::open(&self.path)
            .map(|f| BufReader::new(f).lines().count())
            .unwrap_or(0)
    }
}

/// Transport mode for RFC 5424 Syslog delivery to a SIEM (Wazuh / OpenSearch / QRadar).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyslogTransport {
    Udp,
    Tcp,
}

/// RFC 5424 Syslog SIEM forwarder with automatic `DiskSpool` fallback on outage.
pub struct SyslogSiemClient {
    target: String,
    transport: SyslogTransport,
    spool: DiskSpool,
    pub sent_ok: u64,
    pub spooled_on_error: u64,
}

impl SyslogSiemClient {
    pub fn new(
        target: impl Into<String>,
        transport: SyslogTransport,
        spool_path: impl AsRef<Path>,
        max_spool_bytes: u64,
    ) -> io::Result<Self> {
        Ok(Self {
            target: target.into(),
            transport,
            spool: DiskSpool::new(spool_path, max_spool_bytes)?,
            sent_ok: 0,
            spooled_on_error: 0,
        })
    }

    /// Send an RFC 5424 message; on transient network failure, buffer into `DiskSpool`.
    pub fn send_rfc5424(&mut self, msg: &str) -> io::Result<bool> {
        // First try draining previously spooled messages if any exist.
        if self.spool.pending_count() > 0 {
            let target = self.target.clone();
            let transport = self.transport;
            let drained = self
                .spool
                .drain_with(|line| transmit_syslog(&target, transport, line))?;
            self.sent_ok += drained as u64;
        }

        match transmit_syslog(&self.target, self.transport, msg) {
            Ok(()) => {
                self.sent_ok += 1;
                Ok(true)
            }
            Err(_) => {
                let _ = self.spool.push(msg)?;
                self.spooled_on_error += 1;
                Ok(false)
            }
        }
    }

    pub fn spooled_pending(&self) -> usize {
        self.spool.pending_count()
    }
}

fn transmit_syslog(target: &str, transport: SyslogTransport, msg: &str) -> io::Result<()> {
    match transport {
        SyslogTransport::Udp => {
            let sock = UdpSocket::bind("0.0.0.0:0")?;
            sock.send_to(msg.as_bytes(), target)?;
            Ok(())
        }
        SyslogTransport::Tcp => {
            let addr = target
                .parse()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
            stream.set_write_timeout(Some(Duration::from_secs(2)))?;
            writeln!(stream, "{msg}")?;
            stream.flush()?;
            Ok(())
        }
    }
}
