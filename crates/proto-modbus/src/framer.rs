use crate::codec::{parse_mbap, parse_mbap_raw, parse_pdu};
use crate::types::{
    AddressRange, Direction, ExceptionCode, MAX_MBAP_LENGTH_FIELD, MBAP_HEADER_LEN,
    MIN_MBAP_LENGTH_FIELD, MalformedReason, MbapHeader, Operation,
};

/// Decoded event emitted from a reassembled TCP byte stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameEvent {
    Valid {
        mbap: MbapHeader,
        direction: Direction,
        function_code: u8,
        operation: Operation,
        address_range: Option<AddressRange>,
        sub_function: Option<u16>,
        exception: Option<ExceptionCode>,
    },
    Malformed {
        mbap: Option<MbapHeader>,
        direction: Direction,
        function_code: Option<u8>,
        reason: MalformedReason,
    },
}

/// Stateful stream framer that extracts zero-copy Modbus/TCP frames from a
/// reassembled TCP byte stream using MBAP length framing (ADR-403) and reports
/// every framing or PDU anomaly as a structured `Malformed` event (ADR-404).
#[derive(Debug)]
pub struct ModbusStreamDecoder {
    direction: Direction,
    buf: Vec<u8>,
    max_buffer_bytes: usize,
}

impl ModbusStreamDecoder {
    pub fn new(direction: Direction, max_buffer_bytes: usize) -> Self {
        Self {
            direction,
            buf: Vec::new(),
            max_buffer_bytes: max_buffer_bytes.max(512),
        }
    }

    pub fn buffered_bytes(&self) -> usize {
        self.buf.len()
    }

    /// Notify the decoder that the underlying TCP stream had a gap (missing packets).
    /// Drops any incomplete buffered bytes so the next received bytes start fresh
    /// rather than concatenating across a lost TCP segment.
    pub fn on_stream_gap(&mut self) {
        self.buf.clear();
    }

    /// Push newly reassembled in-order TCP bytes and extract all complete frames
    /// (valid or malformed) into `out`.
    pub fn push(&mut self, bytes: &[u8], out: &mut Vec<FrameEvent>) {
        if bytes.is_empty() {
            return;
        }
        self.buf.extend_from_slice(bytes);
        self.drain_frames(out);

        // Hard safety cap so even a stream of partial garbage never grows unbounded.
        if self.buf.len() > self.max_buffer_bytes {
            let discarded = self.buf.len();
            self.buf.clear();
            out.push(FrameEvent::Malformed {
                mbap: None,
                direction: self.direction,
                function_code: None,
                reason: MalformedReason::StreamResync {
                    discarded_bytes: discarded,
                },
            });
        }
    }

    /// Flush any leftover incomplete bytes at EOF/FIN/RST as a malformed truncation event.
    pub fn finish(&mut self, out: &mut Vec<FrameEvent>) {
        if self.buf.is_empty() {
            return;
        }
        if self.buf.len() < MBAP_HEADER_LEN {
            let actual = self.buf.len();
            self.buf.clear();
            out.push(FrameEvent::Malformed {
                mbap: None,
                direction: self.direction,
                function_code: None,
                reason: MalformedReason::TruncatedMbap { actual },
            });
            return;
        }
        let mbap = parse_mbap_raw(&self.buf).ok();
        let declared = mbap.map(|h| h.frame_len()).unwrap_or(MBAP_HEADER_LEN);
        let actual = self.buf.len();
        let fc = self.buf.get(MBAP_HEADER_LEN).copied();
        self.buf.clear();
        out.push(FrameEvent::Malformed {
            mbap,
            direction: self.direction,
            function_code: fc,
            reason: MalformedReason::FrameLengthMismatch { declared, actual },
        });
    }

    fn drain_frames(&mut self, out: &mut Vec<FrameEvent>) {
        let mut cursor = 0usize;

        while self.buf.len().saturating_sub(cursor) >= MBAP_HEADER_LEN {
            let window = &self.buf[cursor..];
            match parse_mbap(window) {
                Ok(mbap) => {
                    let frame_len = mbap.frame_len();
                    if window.len() < frame_len {
                        // Incomplete PDU: wait for more TCP segments.
                        break;
                    }
                    let pdu_slice = &window[MBAP_HEADER_LEN..frame_len];
                    match parse_pdu(pdu_slice, self.direction) {
                        Ok(pdu) => {
                            out.push(FrameEvent::Valid {
                                mbap,
                                direction: self.direction,
                                function_code: pdu.function_code,
                                operation: pdu.operation(),
                                address_range: pdu.address_range(),
                                sub_function: pdu.sub_function(),
                                exception: pdu.exception_code(),
                            });
                        }
                        Err(reason) => {
                            out.push(FrameEvent::Malformed {
                                mbap: Some(mbap),
                                direction: self.direction,
                                function_code: pdu_slice.first().copied(),
                                reason,
                            });
                        }
                    }
                    cursor += frame_len;
                }
                Err(reason) => {
                    let raw_mbap = parse_mbap_raw(window).ok();
                    let fc = window.get(MBAP_HEADER_LEN).copied();
                    out.push(FrameEvent::Malformed {
                        mbap: raw_mbap,
                        direction: self.direction,
                        function_code: fc,
                        reason,
                    });

                    // Attempt resynchronization:
                    // If only protocol_id was wrong but length is plausible and present,
                    // advance by that declared frame length if it lands on a valid MBAP or end;
                    // otherwise scan forward for the next plausible MBAP header.
                    if let Some(raw) = raw_mbap
                        && (MIN_MBAP_LENGTH_FIELD..=MAX_MBAP_LENGTH_FIELD).contains(&raw.length)
                        && window.len() >= raw.frame_len()
                    {
                        cursor += raw.frame_len();
                    } else if let Some(next_rel) = find_next_plausible_mbap(&window[1..]) {
                        cursor += 1 + next_rel;
                    } else {
                        // Keep last 6 bytes in case a valid MBAP header starts across segment boundary.
                        let keep = window.len().min(MBAP_HEADER_LEN - 1);
                        cursor = self.buf.len() - keep;
                        break;
                    }
                }
            }
        }

        if cursor > 0 {
            self.buf.drain(..cursor);
        }
    }
}

fn find_next_plausible_mbap(slice: &[u8]) -> Option<usize> {
    if slice.len() < MBAP_HEADER_LEN {
        return None;
    }
    for i in 0..=slice.len() - MBAP_HEADER_LEN {
        let proto_id = u16::from_be_bytes([slice[i + 2], slice[i + 3]]);
        let length = u16::from_be_bytes([slice[i + 4], slice[i + 5]]);
        if proto_id == 0x0000 && (MIN_MBAP_LENGTH_FIELD..=MAX_MBAP_LENGTH_FIELD).contains(&length) {
            return Some(i);
        }
    }
    None
}
