import { NIL, TG_LIMITS } from '../config/constants.js';
import { cat, u8 } from '../core/utils.js';

export const isType = (t) => t === 1 || t === 2 || t === 3 || t === 4 || t === 17;

/** Encode frame: type(1B) | sid(3B) | len(4B) | payload */
export function encFrame(type, sid, data = NIL) {
  const body = u8(data);
  if (!isType(type)) throw RangeError();
  if (!Number.isInteger(sid) || sid < 0 || sid > 0xffffff) throw RangeError();
  if (body.byteLength > TG_LIMITS.FRAME_MAX_PAYLOAD) throw RangeError();
  const frame = new Uint8Array(8 + body.byteLength);
  frame[0] = type;
  frame[1] = sid >>> 16;
  frame[2] = sid >>> 8;
  frame[3] = sid;
  new DataView(frame.buffer).setUint32(4, body.byteLength, false);
  frame.set(body, 8);
  return frame;
}

export function readFrame(b, o) {
  if (b.byteLength - o < 8) return null;
  const type = b[o];
  if (!isType(type)) throw Error('Invalid frame type');
  const view = new DataView(b.buffer, b.byteOffset + o, b.byteLength - o);
  const sid = (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3];
  const n = view.getUint32(4, false);
  if (n > TG_LIMITS.FRAME_MAX_PAYLOAD) throw Error('Frame payload too large');
  const total = 8 + n;
  if (b.byteLength - o < total) return null;
  return {
    frame: { type, sid, payload: b.subarray(o + 8, o + total) },
    consumed: total,
  };
}

export function splitFrames(v) {
  const src = u8(v);
  const out = [];
  for (let o = 0; o < src.byteLength; ) {
    const part = readFrame(src, o);
    if (!part) throw Error('Incomplete frame');
    if (out.length >= TG_LIMITS.MAX_SPLIT_FRAMES) throw Error('Too many frames');
    out.push(part.frame);
    o += part.consumed;
  }
  return out;
}

/** type=4 payload is a 4-byte unsigned window delta */
export function winDelta(data) {
  const body = u8(data);
  if (body.byteLength !== 4) throw Error('Invalid window delta length');
  const n = new DataView(body.buffer, body.byteOffset, 4).getUint32(0, false);
  if (!n) throw Error('Zero window delta');
  return n;
}

/** Validate frame payload shape and return window delta if type=4. */
export function checkFrame(frame) {
  const { type, payload: data } = frame;
  if (type === 1 || type === 3) {
    if (data.byteLength) throw Error('Unexpected payload on control frame');
    return 0;
  }
  if (type === 2) {
    if (!data.byteLength) throw Error('Empty data frame');
    return 0;
  }
  if (type === 4) return winDelta(data);
  throw Error('Unsupported frame type');
}

/** Reassemble MTProto packets according to mode 0xef (1/4B word length) or 0xee/0xdd (4B length). */
export const makePkt = (mode) => {
  let tail = NIL;

  const push = (v) => {
    const b = u8(v);
    if (b.byteLength) tail = tail.byteLength ? cat(tail, b) : b;
    const pkts = [];
    let o = 0;
    for (;;) {
      const avail = tail.byteLength - o;
      let hLen;
      let pLen;
      if (mode === 0xef) {
        if (avail < 1) break;
        let words = tail[o] & 0x7f;
        if (words === 0x7f) {
          if (avail < 4) break;
          words = tail[o + 1] | (tail[o + 2] << 8) | (tail[o + 3] << 16);
          hLen = 4;
        } else {
          hLen = 1;
        }
        pLen = words * 4;
      } else {
        if (avail < 4) break;
        pLen = new DataView(tail.buffer, tail.byteOffset + o, 4).getUint32(0, true) & 0x7fffffff;
        hLen = 4;
      }
      if (!pLen || pLen > TG_LIMITS.MAX_PACKET_SIZE) throw Error('Invalid packet length');
      const total = hLen + pLen;
      if (avail < total) break;
      pkts.push(tail.subarray(o, o + total));
      o += total;
    }
    if (o) tail = o === tail.byteLength ? NIL : tail.slice(o);
    if (tail.byteLength > TG_LIMITS.MAX_PACKET_SIZE + 4) throw Error('Packet buffer overflow');
    return pkts;
  };

  const clear = () => {
    tail = NIL;
  };

  return { push, clear };
};
