import { CFG, NIL } from '../config/constants.js';
import { cat, u8 } from '../core/utils.js';
import { cipher, headWire } from './crypto.js';
import { makePkt } from './frame.js';
import { connectUp, makeHead, parseHead } from './wire.js';

/** Bidirectional encrypted stream between client lane and TG upstream WS. */
export const makeStream = ({ skey, emit, onClose }) => {
  let hdr = NIL;
  let cIn = null;
  let cOut = null;
  let kIn = null;
  let kOut = null;
  let peer = null;
  let pkt = null;
  let init = false;
  let closed = false;
  let chain = Promise.resolve();
  const ac = new AbortController();
  const uq = new Set();

  const close = () => {
    if (closed) return;
    closed = true;
    ac.abort();
    try {
      peer?.close();
    } catch {}
    for (const job of uq) job.bytes = null;
    uq.clear();
    hdr = NIL;
    pkt?.clear();
    cIn = cOut = kIn = kOut = peer = null;
    try {
      onClose();
    } catch {}
  };

  const pump = async () => {
    while (!closed) {
      const b = await peer.readPack();
      if (closed) return;
      if (!b) return close();
      const plain = await kIn.crypt(b);
      if (closed) return;
      const raw = await cOut.crypt(plain);
      if (closed) return;
      await emit(raw);
    }
  };

  const write = async (raw) => {
    if (closed || peer.closed) return false;
    const plain = await cIn.crypt(raw);
    if (closed || peer.closed) return false;
    const pkts = pkt.push(plain);
    for (let start = 0; start < pkts.length; ) {
      let end = start + 1;
      let n = pkts[start].byteLength;
      while (end < pkts.length && n + pkts[end].byteLength <= CFG.upPack) {
        n += pkts[end++].byteLength;
      }
      const first = pkts[start];
      const b = end === start + 1 ? first : new Uint8Array(first.buffer, first.byteOffset, n);
      if (closed || peer.closed) return false;
      const wire = await kOut.crypt(b);
      for (let o = 0; start < end; start++) {
        if (closed || peer.closed) return false;
        const partLen = pkts[start].byteLength;
        try {
          await peer.write(wire.subarray(o, o + partLen));
        } catch (err) {
          if (closed || peer.closed) return false;
          throw err;
        }
        o += partLen;
      }
    }
  };

  const start = async () => {
    const raw = hdr;
    const cr = await cipher(raw, skey, false);
    const plain = await cr.crypt(raw);
    if (closed) return;
    const info = parseHead(plain);
    const head = makeHead(info.mode, info.target, info.media);
    const [cw, out, kr] = await Promise.all([
      cipher(raw, skey, true),
      headWire(head),
      cipher(head, NIL, true),
    ]);
    if (closed) return;
    const kws = await connectUp({ target: info.target, media: info.media, signal: ac.signal });
    if (closed) {
      kws.close();
      return;
    }
    peer = kws;
    cIn = cr;
    cOut = cw;
    kOut = out.cipher;
    kIn = kr;
    pkt = makePkt(info.mode);
    await kws.write(out.wire);
    if (closed) return;
    hdr = NIL;
    init = true;
    pump().catch(() => close());
  };

  const feed = async (b) => {
    if (closed) throw Error('Stream closed');
    if (init && peer.closed) return false;
    if (!b.byteLength) return;
    if (!init) {
      const need = 64 - hdr.byteLength;
      if (b.byteLength < need) {
        hdr = cat(hdr, b);
        return;
      }
      hdr = cat(hdr, b.subarray(0, need));
      await start();
      const rest = b.subarray(need);
      if (rest.byteLength) return write(rest);
      return;
    }
    return write(b);
  };

  // Merge adjacent small upstream writes up to upPack before encrypting
  const push = (v) => {
    if (closed) return Promise.reject(Error('Stream closed'));
    const job = { bytes: u8(v) };
    uq.add(job);
    chain = chain.then(async () => {
      if (closed) throw Error('Stream closed');
      if (!job.bytes) return job.result;
      const jobs = [job];
      let n = job.bytes.byteLength;
      for (const next of uq) {
        if (next === job) continue;
        if (n >= CFG.upPack || n + next.bytes.byteLength > CFG.upPack) break;
        n += next.bytes.byteLength;
        jobs.push(next);
      }
      const b = jobs.length === 1 ? job.bytes : cat(...jobs.map((x) => x.bytes));
      for (const item of jobs) {
        uq.delete(item);
        item.bytes = null;
      }
      const out = await feed(b);
      for (const item of jobs) item.result = out;
      return out;
    });
    return chain;
  };

  return { push, close };
};
