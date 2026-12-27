use std::collections::BTreeMap;

use crate::packet::TcpFlags;

/// Anchor high-bits offset so negative relative deltas for old retransmissions
/// never underflow `u64` arithmetic.
const INITIAL_HIGH_OFFSET: u64 = 1u64 << 32;

/// Reason a TCP stream gap or buffer truncation occurred.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GapReason {
    /// Out-of-order buffer hit per-flow or global memory limit (ADR-403).
    BufferLimitExceeded,
    /// Stream received FIN/RST while out-of-order segments remained behind a gap.
    StreamClosedWithGap,
}

/// Output emitted by the unidirectional TCP stream reassembler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamEvent {
    /// Contiguous in-order TCP payload bytes.
    Data(Vec<u8>),
    /// Missing bytes were skipped due to packet loss or memory limit enforcement.
    Gap {
        missing_bytes: u64,
        reason: GapReason,
    },
    /// Stream observed FIN or RST and flushed remaining buffered data.
    Closed,
}

/// Bounded unidirectional TCP byte-stream reassembler.
///
/// Uses unwrapped 64-bit sequence numbers derived from TCP 32-bit wrapping
/// arithmetic so sequence wrap-around (`u32::MAX -> 0`) is handled seamlessly.
#[derive(Debug)]
pub struct TcpStreamReassembler {
    /// Next expected unwrapped sequence number (`next_abs as u32` == TCP `next_seq`).
    next_abs: Option<u64>,
    /// Out-of-order non-overlapping segments keyed by start unwrapped sequence number.
    ooo: BTreeMap<u64, Vec<u8>>,
    /// Exact sum of byte lengths stored in `ooo`.
    ooo_bytes: usize,
    /// Per-stream out-of-order memory cap.
    max_bytes: usize,
    /// Closed flag (after FIN/RST).
    closed: bool,
    /// Counters for telemetry.
    pub retransmitted_bytes: u64,
    pub ooo_segments: u64,
    pub gaps_emitted: u64,
}

impl TcpStreamReassembler {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            next_abs: None,
            ooo: BTreeMap::new(),
            ooo_bytes: 0,
            max_bytes,
            closed: false,
            retransmitted_bytes: 0,
            ooo_segments: 0,
            gaps_emitted: 0,
        }
    }

    pub fn buffered_bytes(&self) -> usize {
        self.ooo_bytes
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Push a TCP segment into this directional stream.
    ///
    /// `global_avail` is the remaining global byte budget available to this stream
    /// (excluding bytes already held by this stream). Returns the signed change in
    /// `self.buffered_bytes()` (`new - old`) so the caller's global byte counter
    /// stays strictly synchronized.
    pub fn push(
        &mut self,
        seq: u32,
        flags: TcpFlags,
        payload: &[u8],
        global_avail: usize,
        out: &mut Vec<StreamEvent>,
    ) -> isize {
        let prev_bytes = self.ooo_bytes;

        if flags.syn && self.next_abs.is_none() {
            self.next_abs = Some(INITIAL_HIGH_OFFSET + u64::from(seq.wrapping_add(1)));
        }

        if !payload.is_empty() {
            let next_abs = match self.next_abs {
                Some(n) => n,
                None => {
                    // Mid-stream pickup (common in passive TAP/SPAN monitoring).
                    let init = INITIAL_HIGH_OFFSET + u64::from(seq);
                    self.next_abs = Some(init);
                    init
                }
            };

            let seg_seq = if flags.syn { seq.wrapping_add(1) } else { seq };
            let rel = seg_seq.wrapping_sub(next_abs as u32) as i32;
            let seg_start = next_abs.wrapping_add_signed(i64::from(rel));
            let seg_end = seg_start + payload.len() as u64;

            if seg_end <= next_abs {
                // Full retransmission of already-delivered bytes.
                self.retransmitted_bytes += payload.len() as u64;
            } else if seg_start <= next_abs {
                // Contiguous (possibly with leading overlap from a partial retransmission).
                let trim = (next_abs - seg_start) as usize;
                if trim > 0 {
                    self.retransmitted_bytes += trim as u64;
                }
                let mut delivered = payload[trim..].to_vec();
                let mut new_next = next_abs + delivered.len() as u64;
                self.drain_contiguous(&mut new_next, &mut delivered);
                self.next_abs = Some(new_next);
                if !delivered.is_empty() {
                    out.push(StreamEvent::Data(delivered));
                }
            } else {
                // Strictly out-of-order (seg_start > next_abs).
                self.ooo_segments += 1;
                let effective_cap = self
                    .max_bytes
                    .min(self.ooo_bytes.saturating_add(global_avail));
                self.insert_ooo_bounded(seg_start, payload, effective_cap, out);
            }
        }

        if flags.fin || flags.rst {
            self.flush_on_close(out);
            if flags.fin
                && let Some(n) = self.next_abs
            {
                self.next_abs = Some(n + 1);
            }
            self.closed = true;
            out.push(StreamEvent::Closed);
        }

        self.ooo_bytes as isize - prev_bytes as isize
    }

    /// Force-flush any buffered out-of-order segments on close (FIN/RST),
    /// emitting explicit `Gap` events for every missing sequence range.
    pub fn flush_on_close(&mut self, out: &mut Vec<StreamEvent>) -> usize {
        let released = self.ooo_bytes;
        if self.ooo.is_empty() {
            return 0;
        }
        let mut next = self.next_abs.unwrap_or(INITIAL_HIGH_OFFSET);
        while let Some((&first_start, _)) = self.ooo.iter().next() {
            if first_start > next {
                let missing = first_start - next;
                self.gaps_emitted += 1;
                out.push(StreamEvent::Gap {
                    missing_bytes: missing,
                    reason: GapReason::StreamClosedWithGap,
                });
                next = first_start;
            }
            let mut delivered = Vec::new();
            self.drain_contiguous(&mut next, &mut delivered);
            if !delivered.is_empty() {
                out.push(StreamEvent::Data(delivered));
            }
        }
        self.next_abs = Some(next);
        released
    }

    /// Drain all buffered segments in `self.ooo` that start at or before `*next_abs`.
    fn drain_contiguous(&mut self, next_abs: &mut u64, delivered: &mut Vec<u8>) {
        while let Some((&seg_start, _)) = self.ooo.iter().next() {
            if seg_start > *next_abs {
                break;
            }
            let seg = self.ooo.remove(&seg_start).unwrap();
            self.ooo_bytes -= seg.len();
            let seg_end = seg_start + seg.len() as u64;
            if seg_end <= *next_abs {
                self.retransmitted_bytes += seg.len() as u64;
                continue;
            }
            let skip = (*next_abs - seg_start) as usize;
            if skip > 0 {
                self.retransmitted_bytes += skip as u64;
            }
            delivered.extend_from_slice(&seg[skip..]);
            *next_abs = seg_end;
        }
    }

    /// Insert an out-of-order segment while strictly enforcing `effective_cap`.
    fn insert_ooo_bounded(
        &mut self,
        seg_start: u64,
        payload: &[u8],
        effective_cap: usize,
        out: &mut Vec<StreamEvent>,
    ) {
        // Compute non-overlapping slices to insert so retransmitted OOO bytes are never duplicated.
        let mut fragments = self.compute_non_overlapping(seg_start, payload);
        if fragments.is_empty() {
            return;
        }
        let needed: usize = fragments.iter().map(|(_, s)| s.len()).sum();

        // If adding `needed` would exceed our cap, advance past the earliest gap
        // to reclaim memory (and emit explicit Gap events) until it fits or queue is empty.
        while self.ooo_bytes.saturating_add(needed) > effective_cap && !self.ooo.is_empty() {
            let Some((&first_start, _)) = self.ooo.iter().next() else {
                break;
            };
            let mut next = self.next_abs.unwrap_or(first_start);
            if first_start > next {
                let missing = first_start - next;
                self.gaps_emitted += 1;
                out.push(StreamEvent::Gap {
                    missing_bytes: missing,
                    reason: GapReason::BufferLimitExceeded,
                });
                next = first_start;
            }
            let mut delivered = Vec::new();
            self.drain_contiguous(&mut next, &mut delivered);
            self.next_abs = Some(next);
            if !delivered.is_empty() {
                out.push(StreamEvent::Data(delivered));
            }
        }

        // Re-check if `next_abs` advanced into our incoming segment!
        if let Some(next) = self.next_abs {
            let seg_end = seg_start + payload.len() as u64;
            if seg_start <= next {
                if seg_end > next {
                    let trim = (next - seg_start) as usize;
                    let mut delivered = payload[trim..].to_vec();
                    let mut new_next = next + delivered.len() as u64;
                    self.drain_contiguous(&mut new_next, &mut delivered);
                    self.next_abs = Some(new_next);
                    if !delivered.is_empty() {
                        out.push(StreamEvent::Data(delivered));
                    }
                }
                return;
            }
            // Recompute non-overlapping fragments after draining.
            fragments = self.compute_non_overlapping(seg_start, payload);
        }

        let needed_after: usize = fragments.iter().map(|(_, s)| s.len()).sum();
        if self.ooo_bytes.saturating_add(needed_after) > effective_cap {
            // Even with an empty queue, this segment exceeds the configured cap.
            // Emit explicit gap/overflow and do NOT exceed the memory cap.
            let missing = seg_start.saturating_sub(self.next_abs.unwrap_or(seg_start));
            self.gaps_emitted += 1;
            out.push(StreamEvent::Gap {
                missing_bytes: missing.max(needed_after as u64),
                reason: GapReason::BufferLimitExceeded,
            });
            return;
        }

        for (start, slice) in fragments {
            self.ooo_bytes += slice.len();
            self.ooo.insert(start, slice.to_vec());
        }
    }

    /// Clip `[seg_start, seg_start + payload.len())` against existing `self.ooo` intervals
    /// so we only store strictly new bytes.
    fn compute_non_overlapping<'a>(
        &mut self,
        seg_start: u64,
        payload: &'a [u8],
    ) -> Vec<(u64, &'a [u8])> {
        let mut cursor = seg_start;
        let seg_end = seg_start + payload.len() as u64;
        let mut result = Vec::new();

        // Check at most one predecessor whose start <= seg_start.
        if let Some((&prev_start, prev_data)) = self.ooo.range(..=seg_start).next_back() {
            let prev_end = prev_start + prev_data.len() as u64;
            if prev_end > cursor {
                let overlap = prev_end.min(seg_end) - cursor;
                self.retransmitted_bytes += overlap;
                cursor = prev_end;
            }
        }
        if cursor >= seg_end {
            return result;
        }

        for (&exist_start, exist_data) in self.ooo.range(seg_start..seg_end) {
            let exist_end = exist_start + exist_data.len() as u64;
            if exist_start > cursor {
                let lo = (cursor - seg_start) as usize;
                let hi = (exist_start.min(seg_end) - seg_start) as usize;
                result.push((cursor, &payload[lo..hi]));
            }
            if exist_end > cursor {
                let overlap_start = cursor.max(exist_start);
                let overlap_end = exist_end.min(seg_end);
                if overlap_end > overlap_start {
                    self.retransmitted_bytes += overlap_end - overlap_start;
                }
                cursor = exist_end;
            }
            if cursor >= seg_end {
                break;
            }
        }

        if cursor < seg_end {
            let lo = (cursor - seg_start) as usize;
            result.push((cursor, &payload[lo..]));
        }

        result
    }
}
