use crate::config::constants::TG_LIMITS;

#[inline]
pub fn is_valid_frame_type(t: u8) -> bool {
    matches!(t, 1 | 2 | 3 | 4 | 17)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame<'a> {
    pub kind: u8,
    pub sid: u32,
    pub payload: &'a [u8],
}

pub fn enc_frame(kind: u8, sid: u32, data: &[u8]) -> Result<Vec<u8>, &'static str> {
    if !is_valid_frame_type(kind) {
        return Err("Invalid frame type");
    }
    if sid > 0x00ff_ffff {
        return Err("Invalid stream ID");
    }
    if data.len() > TG_LIMITS.frame_max_payload {
        return Err("Frame payload too large");
    }
    let mut out = Vec::with_capacity(8 + data.len());
    out.push(kind);
    out.push(((sid >> 16) & 0xff) as u8);
    out.push(((sid >> 8) & 0xff) as u8);
    out.push((sid & 0xff) as u8);
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
    Ok(out)
}

pub fn read_frame(buf: &[u8], offset: usize) -> Result<Option<(Frame<'_>, usize)>, &'static str> {
    if buf.len().saturating_sub(offset) < 8 {
        return Ok(None);
    }
    let kind = buf[offset];
    if !is_valid_frame_type(kind) {
        return Err("Invalid frame type");
    }
    let sid = ((buf[offset + 1] as u32) << 16)
        | ((buf[offset + 2] as u32) << 8)
        | (buf[offset + 3] as u32);
    let n = u32::from_be_bytes([
        buf[offset + 4],
        buf[offset + 5],
        buf[offset + 6],
        buf[offset + 7],
    ]) as usize;
    if n > TG_LIMITS.frame_max_payload {
        return Err("Frame payload too large");
    }
    let total = 8 + n;
    if buf.len() - offset < total {
        return Ok(None);
    }
    Ok(Some((
        Frame {
            kind,
            sid,
            payload: &buf[offset + 8..offset + total],
        },
        total,
    )))
}

pub fn split_frames(buf: &[u8]) -> Result<Vec<Frame<'_>>, &'static str> {
    let mut out = Vec::new();
    let mut offset = 0;
    while offset < buf.len() {
        let Some((frame, consumed)) = read_frame(buf, offset)? else {
            return Err("Incomplete frame");
        };
        if out.len() >= TG_LIMITS.max_split_frames {
            return Err("Too many frames");
        }
        out.push(frame);
        offset += consumed;
    }
    Ok(out)
}

pub fn win_delta(data: &[u8]) -> Result<u32, &'static str> {
    if data.len() != 4 {
        return Err("Invalid window delta length");
    }
    let n = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    if n == 0 {
        return Err("Zero window delta");
    }
    Ok(n)
}

pub fn check_frame(frame: &Frame<'_>) -> Result<u32, &'static str> {
    match frame.kind {
        1 | 3 => {
            if !frame.payload.is_empty() {
                return Err("Unexpected payload on control frame");
            }
            Ok(0)
        }
        2 => {
            if frame.payload.is_empty() {
                return Err("Empty data frame");
            }
            Ok(0)
        }
        4 => win_delta(frame.payload),
        _ => Err("Unsupported frame type"),
    }
}

pub struct PktBuffer {
    mode: u8,
    tail: Vec<u8>,
}

impl PktBuffer {
    pub fn new(mode: u8) -> Self {
        Self {
            mode,
            tail: Vec::new(),
        }
    }

    pub fn push(&mut self, incoming: &[u8]) -> Result<Vec<Vec<u8>>, &'static str> {
        if !incoming.is_empty() {
            self.tail.extend_from_slice(incoming);
        }
        let mut pkts = Vec::new();
        let mut o = 0usize;
        loop {
            let avail = self.tail.len().saturating_sub(o);
            let (h_len, p_len): (usize, usize);
            if self.mode == 0xef {
                if avail < 1 {
                    break;
                }
                let first = self.tail[o] & 0x7f;
                let words = if first == 0x7f {
                    if avail < 4 {
                        break;
                    }
                    h_len = 4;
                    (self.tail[o + 1] as usize)
                        | ((self.tail[o + 2] as usize) << 8)
                        | ((self.tail[o + 3] as usize) << 16)
                } else {
                    h_len = 1;
                    first as usize
                };
                p_len = words * 4;
            } else {
                if avail < 4 {
                    break;
                }
                let raw_len = u32::from_le_bytes([
                    self.tail[o],
                    self.tail[o + 1],
                    self.tail[o + 2],
                    self.tail[o + 3],
                ]) & 0x7fff_ffff;
                h_len = 4;
                p_len = raw_len as usize;
            }

            if p_len == 0 || p_len > TG_LIMITS.max_packet_size {
                return Err("Invalid packet length");
            }
            let total = h_len + p_len;
            if avail < total {
                break;
            }
            pkts.push(self.tail[o..o + total].to_vec());
            o += total;
        }

        if o > 0 {
            if o == self.tail.len() {
                self.tail.clear();
            } else {
                self.tail.drain(..o);
            }
        }
        if self.tail.len() > TG_LIMITS.max_packet_size + 4 {
            return Err("Packet buffer overflow");
        }
        Ok(pkts)
    }

    pub fn clear(&mut self) {
        self.tail.clear();
    }
}
