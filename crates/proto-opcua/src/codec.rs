use crate::types::{
    ChunkType, MAX_UACP_CHUNK_LEN, MessageType, OpcUaChunk, OpcUaMalformedReason, OpcUaPayload,
    OpcUaService, SecurityMode, SecurityPolicy, UACP_HEADER_LEN, UacpHeader,
};

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> Result<u8, OpcUaMalformedReason> {
        let b = *self
            .buf
            .get(self.pos)
            .ok_or(OpcUaMalformedReason::InvalidBinaryLength)?;
        self.pos += 1;
        Ok(b)
    }

    fn read_u16(&mut self) -> Result<u16, OpcUaMalformedReason> {
        let s = self
            .buf
            .get(self.pos..self.pos + 2)
            .ok_or(OpcUaMalformedReason::InvalidBinaryLength)?;
        self.pos += 2;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, OpcUaMalformedReason> {
        let s = self
            .buf
            .get(self.pos..self.pos + 4)
            .ok_or(OpcUaMalformedReason::InvalidBinaryLength)?;
        self.pos += 4;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_i32(&mut self) -> Result<i32, OpcUaMalformedReason> {
        let s = self
            .buf
            .get(self.pos..self.pos + 4)
            .ok_or(OpcUaMalformedReason::InvalidBinaryLength)?;
        self.pos += 4;
        Ok(i32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], OpcUaMalformedReason> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(OpcUaMalformedReason::InvalidBinaryLength)?;
        let s = self
            .buf
            .get(self.pos..end)
            .ok_or(OpcUaMalformedReason::InvalidBinaryLength)?;
        self.pos = end;
        Ok(s)
    }

    fn read_ua_bytestring(&mut self) -> Result<Option<&'a [u8]>, OpcUaMalformedReason> {
        let len = self.read_i32()?;
        if len < 0 {
            return Ok(None);
        }
        self.read_bytes(len as usize).map(Some)
    }

    fn read_ua_string(&mut self) -> Result<&'a str, OpcUaMalformedReason> {
        match self.read_ua_bytestring()? {
            None => Ok(""),
            Some(bytes) => {
                std::str::from_utf8(bytes).map_err(|_| OpcUaMalformedReason::InvalidUtf8)
            }
        }
    }

    /// Decode an OPC UA numeric ExpandedNodeId/NodeId (formats 0x00 two-byte, 0x01 four-byte, 0x02 numeric).
    fn read_numeric_node_id(&mut self) -> Result<Option<u32>, OpcUaMalformedReason> {
        if self.remaining() < 2 {
            return Ok(None);
        }
        let encoding = self.read_u8()?;
        match encoding & 0x0F {
            0x00 => Ok(Some(u32::from(self.read_u8()?))),
            0x01 => {
                let _ns = self.read_u8()?;
                Ok(Some(u32::from(self.read_u16()?)))
            }
            0x02 => {
                let _ns = self.read_u16()?;
                Ok(Some(self.read_u32()?))
            }
            _ => Ok(None),
        }
    }
}

/// Parse the 8-byte UACP header.
pub fn parse_uacp_header(input: &[u8]) -> Result<UacpHeader, OpcUaMalformedReason> {
    if input.len() < UACP_HEADER_LEN {
        return Err(OpcUaMalformedReason::TruncatedHeader {
            actual: input.len(),
        });
    }
    let raw_type = [input[0], input[1], input[2]];
    let msg_type = match &raw_type {
        b"HEL" => MessageType::Hel,
        b"ACK" => MessageType::Ack,
        b"ERR" => MessageType::Err,
        b"RHE" => MessageType::Rhe,
        b"OPN" => MessageType::Opn,
        b"MSG" => MessageType::Msg,
        b"CLO" => MessageType::Clo,
        _ => return Err(OpcUaMalformedReason::UnknownMessageType { raw: raw_type }),
    };
    let chunk_type = match input[3] {
        b'F' => ChunkType::Final,
        b'C' => ChunkType::Intermediate,
        b'A' => ChunkType::Abort,
        other => return Err(OpcUaMalformedReason::InvalidChunkType { byte: other }),
    };
    let message_size = u32::from_le_bytes([input[4], input[5], input[6], input[7]]);
    if (message_size as usize) < UACP_HEADER_LEN || (message_size as usize) > MAX_UACP_CHUNK_LEN {
        return Err(OpcUaMalformedReason::InvalidMessageSize { size: message_size });
    }
    Ok(UacpHeader {
        msg_type,
        chunk_type,
        message_size,
    })
}

/// Parse a complete OPC UA Binary Transport chunk zero-copy.
///
/// `channel_encrypted` indicates whether the associated SecureChannel negotiated
/// `SignAndEncrypt` (in which case `MSG` bodies are opaque ciphertext and only metadata is extracted).
pub fn parse_chunk<'a>(
    input: &'a [u8],
    channel_encrypted: bool,
) -> Result<OpcUaChunk<'a>, OpcUaMalformedReason> {
    let header = parse_uacp_header(input)?;
    let declared = header.message_size as usize;
    if input.len() < declared {
        return Err(OpcUaMalformedReason::TruncatedBody {
            declared,
            actual: input.len(),
        });
    }

    let mut cur = Cursor::new(&input[UACP_HEADER_LEN..declared]);
    let payload = match header.msg_type {
        MessageType::Hel => {
            let protocol_version = cur.read_u32()?;
            let receive_buffer_size = cur.read_u32()?;
            let send_buffer_size = cur.read_u32()?;
            let max_message_size = cur.read_u32()?;
            let max_chunk_count = cur.read_u32()?;
            let endpoint_url = cur.read_ua_string()?;
            OpcUaPayload::Hello {
                protocol_version,
                receive_buffer_size,
                send_buffer_size,
                max_message_size,
                max_chunk_count,
                endpoint_url,
            }
        }
        MessageType::Ack => {
            let protocol_version = cur.read_u32()?;
            let receive_buffer_size = cur.read_u32()?;
            let send_buffer_size = cur.read_u32()?;
            let max_message_size = cur.read_u32()?;
            let max_chunk_count = cur.read_u32()?;
            OpcUaPayload::Acknowledge {
                protocol_version,
                receive_buffer_size,
                send_buffer_size,
                max_message_size,
                max_chunk_count,
            }
        }
        MessageType::Err => {
            let error_code = cur.read_u32()?;
            let reason = cur.read_ua_string()?;
            OpcUaPayload::Error { error_code, reason }
        }
        MessageType::Rhe => {
            let server_uri = cur.read_ua_string()?;
            let endpoint_url = cur.read_ua_string()?;
            OpcUaPayload::ReverseHello {
                server_uri,
                endpoint_url,
            }
        }
        MessageType::Opn => {
            let secure_channel_id = cur.read_u32()?;
            let security_policy_uri = cur.read_ua_string()?;
            let security_policy = SecurityPolicy::from_uri(security_policy_uri);
            let sender_certificate = cur.read_ua_bytestring()?;
            let receiver_cert_thumbprint = cur.read_ua_bytestring()?;
            let cleartext_security_mode = if security_policy.is_unencrypted() {
                // Unencrypted OPN carries SequenceHeader (8 bytes) + OpenSecureChannelRequest NodeId + fields.
                // Check if trailing cleartext hints SecurityMode::None.
                Some(SecurityMode::None)
            } else {
                None
            };
            OpcUaPayload::OpenSecureChannel {
                secure_channel_id,
                security_policy_uri,
                security_policy,
                sender_certificate,
                receiver_cert_thumbprint,
                cleartext_security_mode,
            }
        }
        MessageType::Msg => {
            let secure_channel_id = cur.read_u32()?;
            let token_id = cur.read_u32()?;
            if channel_encrypted {
                OpcUaPayload::Message {
                    secure_channel_id,
                    token_id,
                    sequence_number: None,
                    request_id: None,
                    service: None,
                    body_len: cur.remaining(),
                    encrypted: true,
                }
            } else {
                let sequence_number = if cur.remaining() >= 4 {
                    Some(cur.read_u32()?)
                } else {
                    None
                };
                let request_id = if cur.remaining() >= 4 {
                    Some(cur.read_u32()?)
                } else {
                    None
                };
                let service = cur.read_numeric_node_id()?.map(OpcUaService::from_node_id);
                OpcUaPayload::Message {
                    secure_channel_id,
                    token_id,
                    sequence_number,
                    request_id,
                    service,
                    body_len: cur.remaining(),
                    encrypted: false,
                }
            }
        }
        MessageType::Clo => {
            let secure_channel_id = cur.read_u32()?;
            let token_id = cur.read_u32()?;
            OpcUaPayload::CloseSecureChannel {
                secure_channel_id,
                token_id,
            }
        }
    };

    Ok(OpcUaChunk { header, payload })
}

/// Stateful stream decoder for OPC UA UACP chunks over a reassembled TCP stream.
#[derive(Debug)]
pub struct OpcUaStreamDecoder {
    buf: Vec<u8>,
    max_buffer_bytes: usize,
    channel_encrypted: bool,
}

impl OpcUaStreamDecoder {
    pub fn new(max_buffer_bytes: usize) -> Self {
        Self {
            buf: Vec::new(),
            max_buffer_bytes: max_buffer_bytes.max(4096),
            channel_encrypted: false,
        }
    }

    pub fn set_channel_encrypted(&mut self, encrypted: bool) {
        self.channel_encrypted = encrypted;
    }

    pub fn is_channel_encrypted(&self) -> bool {
        self.channel_encrypted
    }

    pub fn push_and_drain<F>(&mut self, bytes: &[u8], mut on_chunk: F)
    where
        F: FnMut(Result<OpcUaChunk<'_>, OpcUaMalformedReason>),
    {
        self.buf.extend_from_slice(bytes);
        let mut cursor = 0usize;

        while self.buf.len().saturating_sub(cursor) >= UACP_HEADER_LEN {
            let window = &self.buf[cursor..];
            match parse_uacp_header(window) {
                Ok(hdr) => {
                    let size = hdr.message_size as usize;
                    if window.len() < size {
                        break;
                    }
                    let res = parse_chunk(&window[..size], self.channel_encrypted);
                    if let Ok(OpcUaChunk {
                        payload:
                            OpcUaPayload::OpenSecureChannel {
                                security_policy, ..
                            },
                        ..
                    }) = &res
                    {
                        self.channel_encrypted = !security_policy.is_unencrypted();
                    }
                    on_chunk(res);
                    cursor += size;
                }
                Err(e) => {
                    on_chunk(Err(e));
                    cursor = self.buf.len();
                    break;
                }
            }
        }

        if cursor > 0 {
            self.buf.drain(..cursor);
        }
        if self.buf.len() > self.max_buffer_bytes {
            self.buf.clear();
        }
    }
}

// --- Wire encoders for lab scenario generation and tests ---

fn write_ua_bytes(out: &mut Vec<u8>, data: Option<&[u8]>) {
    match data {
        None => out.extend_from_slice(&(-1i32).to_le_bytes()),
        Some(b) => {
            out.extend_from_slice(&(b.len() as i32).to_le_bytes());
            out.extend_from_slice(b);
        }
    }
}

fn finish_uacp(msg_type: &[u8; 3], chunk_type: u8, body: &[u8]) -> Vec<u8> {
    let total = (UACP_HEADER_LEN + body.len()) as u32;
    let mut out = Vec::with_capacity(total as usize);
    out.extend_from_slice(msg_type);
    out.push(chunk_type);
    out.extend_from_slice(&total.to_le_bytes());
    out.extend_from_slice(body);
    out
}

pub fn encode_hel(endpoint_url: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0u32.to_le_bytes());
    body.extend_from_slice(&65_536u32.to_le_bytes());
    body.extend_from_slice(&65_536u32.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    write_ua_bytes(&mut body, Some(endpoint_url.as_bytes()));
    finish_uacp(b"HEL", b'F', &body)
}

pub fn encode_ack() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0u32.to_le_bytes());
    body.extend_from_slice(&65_536u32.to_le_bytes());
    body.extend_from_slice(&65_536u32.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    finish_uacp(b"ACK", b'F', &body)
}

pub fn encode_opn(
    channel_id: u32,
    security_policy_uri: &str,
    sender_cert: Option<&[u8]>,
    receiver_thumbprint: Option<&[u8]>,
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&channel_id.to_le_bytes());
    write_ua_bytes(&mut body, Some(security_policy_uri.as_bytes()));
    write_ua_bytes(&mut body, sender_cert);
    write_ua_bytes(&mut body, receiver_thumbprint);
    // Sequence header + dummy OpenSecureChannelRequest payload
    body.extend_from_slice(&1u32.to_le_bytes());
    body.extend_from_slice(&1u32.to_le_bytes());
    finish_uacp(b"OPN", b'F', &body)
}

pub fn encode_msg_cleartext(
    channel_id: u32,
    token_id: u32,
    seq: u32,
    req_id: u32,
    service_node_id: u16,
    service_payload: &[u8],
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&channel_id.to_le_bytes());
    body.extend_from_slice(&token_id.to_le_bytes());
    body.extend_from_slice(&seq.to_le_bytes());
    body.extend_from_slice(&req_id.to_le_bytes());
    // Four-byte NodeId encoding (0x01, ns=0, id: u16 LE)
    body.push(0x01);
    body.push(0x00);
    body.extend_from_slice(&service_node_id.to_le_bytes());
    body.extend_from_slice(service_payload);
    finish_uacp(b"MSG", b'F', &body)
}

pub fn encode_clo(channel_id: u32, token_id: u32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&channel_id.to_le_bytes());
    body.extend_from_slice(&token_id.to_le_bytes());
    finish_uacp(b"CLO", b'F', &body)
}
