import { BAD_HEAD, CFG, CRYPTO, DEC, TG_LIMITS } from '../config/constants.js';
import { u8 } from '../core/utils.js';

export const i16 = (b, o) => ((b[o] | (b[o + 1] << 8)) << 16) >> 16;

/** Parse decrypted 64-byte MTProto transport header -> { mode, target, media }. */
export function parseHead(head) {
  const tag = new DataView(head.buffer, head.byteOffset, head.byteLength).getUint32(56, true);
  const mode = tag === 0xefefefef ? 0xef : tag === 0xeeeeeeee ? 0xee : tag === 0xdddddddd ? 0xdd : 0;
  if (!mode) throw Error('Invalid transport mode tag');
  const dc = i16(head, 60);
  const target = Math.abs(dc) - 1;
  if (target < 0 || target >= 5) throw Error('Invalid DC target');
  return { mode, target, media: dc < 0 };
}

/** Build 64-byte random obfuscated header for upstream TG server. */
export function makeHead(mode, target, media) {
  const head = new Uint8Array(64);
  do {
    CRYPTO.getRandomValues(head);
  } while (
    head[0] === 0xef ||
    BAD_HEAD.has(DEC.decode(head.subarray(0, 4))) ||
    head.subarray(4, 8).every((v) => v === 0)
  );
  head.fill(mode, 56, 60);
  new DataView(head.buffer).setInt16(60, (target + 1) * (media ? -1 : 1), true);
  return head;
}

/** Validate 9-byte client->server hello handshake: 0x10 00 00 00 | ver=1(4B) | 1 */
export function handshake(body) {
  if (
    body.byteLength !== 9 ||
    body[0] !== 0x10 ||
    body[1] !== 0 ||
    body[2] !== 0 ||
    body[3] !== 0 ||
    new DataView(body.buffer, body.byteOffset, body.byteLength).getUint32(4, false) !== 1 ||
    body[8] !== 1
  ) {
    throw Error('Invalid handshake');
  }
}

export const upHosts = (dc, media) => [
  `kws${dc}${media ? '-1' : ''}.web.tel${'egr' + 'am'}.org`,
  `kws${dc}${media ? '' : '-1'}.web.tel${'egr' + 'am'}.org`,
];

/** Wrap upstream WebSocket with Promise lifecycle and dnPack/dnMs batching. */
export const makeWire = (ws, ms, signal) => {
  const q = [];
  const wait = [];
  let h = 0;
  let qBytes = 0;
  let closed = false;
  let dead = false;
  let up = false;
  let fault = null;
  let pWake = null;
  let pNeed;
  let openTimer;
  let readyOk;
  let readyBad;

  const ready = new Promise((ok, bad) => {
    readyOk = ok;
    readyBad = bad;
  });

  const trim = () => {
    if (h === q.length) {
      q.length = 0;
      h = 0;
    } else if (h >= 256 && h * 2 >= q.length) {
      q.splice(0, h);
      h = 0;
    }
  };

  const end = (err = null) => {
    if (closed) return;
    closed = true;
    fault = err;
    clearTimeout(openTimer);
    signal?.removeEventListener('abort', onAbort);
    if (!up) readyBad(err || Error('Closed before open'));
    pWake?.();
    for (const waiter of wait.splice(0)) {
      err ? waiter.reject(err) : waiter.resolve(null);
    }
  };

  const close = () => {
    if (dead) return;
    dead = true;
    if (!closed) end();
    q.length = h = qBytes = 0;
    try {
      ws.close(1000);
    } catch {}
  };

  const onAbort = () => {
    end(Error('Aborted'));
    close();
  };

  const onOpen = () => {
    if (closed) return;
    if (ws.protocol !== 'binary') {
      end(Error('Unexpected subprotocol'));
      close();
      return;
    }
    up = true;
    clearTimeout(openTimer);
    readyOk(api);
  };

  const onData = (v) => {
    if (closed) return;
    const b = v instanceof Uint8Array ? v : new Uint8Array(v);
    if (!b.byteLength) return;
    const waiter = wait.shift();
    if (waiter) {
      waiter.resolve(b);
    } else {
      q.push(b);
      qBytes += b.byteLength;
      if (pWake && (qBytes >= pNeed || b.byteLength >= CFG.dnPack)) pWake();
    }
  };

  const write = async (v) => {
    await ready;
    if (closed) throw fault || Error('Wire closed');
    ws.send(u8(v));
  };

  const take = async () => {
    await ready;
    if (h < q.length) {
      const msg = q[h];
      q[h++] = null;
      qBytes -= msg.byteLength;
      trim();
      return msg;
    }
    if (fault) throw fault;
    if (closed) return null;
    return new Promise((ok, bad) => wait.push({ resolve: ok, reject: bad }));
  };

  const pack = async () => {
    const first = await take();
    if (dead) return null;
    if (!first || first.byteLength >= CFG.dnPack) return first;
    if (!closed && qBytes < CFG.dnPack - first.byteLength) {
      await new Promise((ok) => {
        pNeed = CFG.dnPack - first.byteLength;
        const timer = setTimeout(() => pWake?.(), CFG.dnMs);
        pWake = () => {
          clearTimeout(timer);
          pWake = null;
          ok();
        };
      });
    }
    if (dead) return null;
    let n = first.byteLength;
    let endIdx = h;
    while (endIdx < q.length && n + q[endIdx].byteLength <= CFG.dnPack) {
      n += q[endIdx++].byteLength;
    }
    if (endIdx === h) return first;
    const b = new Uint8Array(n);
    b.set(first);
    let o = first.byteLength;
    while (h < endIdx) {
      const part = q[h];
      q[h++] = null;
      b.set(part, o);
      o += part.byteLength;
      qBytes -= part.byteLength;
    }
    trim();
    return b;
  };

  const api = {
    ready,
    write,
    readPack: pack,
    close,
    get closed() {
      return closed;
    },
  };

  ws.binaryType = 'arraybuffer';
  ws.addEventListener('open', onOpen);
  ws.addEventListener('message', (e) => onData(e.data));
  ws.addEventListener('error', () => end(Error('WebSocket error')));
  ws.addEventListener('close', (e) => end(e?.code && e.code !== 1000 ? Error('WebSocket closed') : null));
  openTimer = setTimeout(() => {
    end(Error('Open timeout'));
    close();
  }, ms);
  signal?.addEventListener('abort', onAbort, { once: true });
  if (signal?.aborted) onAbort();
  return api;
};

export async function connectUp({ target, media, signal }) {
  for (const host of upHosts(target + 1, media)) {
    if (signal?.aborted) throw Error('Aborted');
    const url = `wss://${host}/apiws`;
    let kws;
    try {
      kws = makeWire(new WebSocket(url, 'binary'), TG_LIMITS.UPSTREAM_TIMEOUT_MS, signal);
      await kws.ready;
      if (signal?.aborted) throw Error('Aborted');
      return kws;
    } catch (err) {
      kws?.close();
      if (signal?.aborted) throw err;
    }
  }
  throw Error('All upstream TG endpoints failed');
}
