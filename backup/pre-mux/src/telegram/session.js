import { NIL, TG_LIMITS } from '../config/constants.js';
import { wake } from '../core/utils.js';
import { checkFrame, encFrame, splitFrames } from './frame.js';
import { makeStream } from './stream.js';

/**
 * Manage a WebSocket session inside WorkerDO.
 * - sid === 0: multiplexed mode (handles all stream IDs 1..0xffffff over a single persistent WS)
 * - sid > 0: legacy single-lane mode (1 stream ID per WS)
 */
export const makeSess = ({ skey, sid = 0, onClose, lease }) => {
  const mux = sid === 0;
  let sock = null;
  let closed = false;
  let tx = Promise.resolve();
  let singleOpened = false;
  const streams = new Map();

  const stop = (streamId, st) => {
    if (st.closed) return;
    st.closed = true;
    st.pItems = 0;
    wake(st);
    st.up.close();
    streams.delete(streamId);
  };

  const close = (code = 1000, reason = '') => {
    if (closed) return;
    closed = true;
    for (const [streamId, st] of [...streams.entries()]) {
      stop(streamId, st);
    }
    streams.clear();
    try {
      sock?.close(code, reason);
    } catch {}
    onClose?.();
    onClose = null;
  };

  const send = (type, streamId, data = NIL) => {
    const out = encFrame(type, streamId, data);
    const st = type === 2 || type === 4 ? streams.get(streamId) : null;
    tx = tx.then(() => {
      if (closed) throw Error('Session closed');
      if ((type === 2 || type === 4) && (!st || st.closed)) return;
      sock.send(out);
    });
    return tx;
  };

  const end = (streamId, notify) => {
    if (closed) return;
    const st = streams.get(streamId);
    if (!st || st.closed) {
      if (!mux) throw Error('No active stream');
      return;
    }
    stop(streamId, st);
    if (mux) {
      if (notify) send(3, streamId).catch(() => close());
    } else {
      if (notify) send(3, streamId).then(() => close(), () => close());
      else close();
    }
  };

  const emitDn = async (streamId, st, b) => {
    for (let o = 0; o < b.byteLength; ) {
      while (!closed && !st.closed && st.out === 0) {
        await new Promise((ok) => {
          st.wake = ok;
        });
      }
      if (closed || st.closed) throw Error('Stream closed');
      const n = Math.min(TG_LIMITS.DN_CHUNK_SIZE, b.byteLength - o, st.out);
      st.out -= n;
      await send(2, streamId, b.subarray(o, o + n));
      o += n;
    }
  };

  const open = (streamId) => {
    if (closed) return;
    if (streams.has(streamId)) throw Error('Stream already open');
    if (streams.size >= TG_LIMITS.MAX_ACTIVE_LANES) {
      if (mux) {
        send(3, streamId).catch(() => close());
        return;
      }
      throw Error('Too many active streams');
    }
    if (!mux) singleOpened = true;

    const st = {
      in: TG_LIMITS.INITIAL_WINDOW,
      out: TG_LIMITS.INITIAL_WINDOW,
      wake: null,
      closed: false,
      up: null,
      pItems: 0,
    };
    st.up = makeStream({
      skey,
      emit: (b) => emitDn(streamId, st, b),
      onClose: () => {
        if (!closed && !st.closed) end(streamId, true);
      },
    });
    streams.set(streamId, st);
  };

  const freeUp = (st) => {
    if (st.closed) return;
    st.pItems--;
  };

  const write = (streamId, st, data) => {
    if (closed || st.closed) return;
    const n = data.byteLength;
    if (n > st.in) throw Error('Receive window exceeded');
    if (st.pItems >= TG_LIMITS.MAX_PENDING_ITEMS) throw Error('Too many pending writes');
    st.in -= n;
    st.pItems++;
    st.up
      .push(data)
      .then(
        (accepted) => {
          freeUp(st);
          if (closed || st.closed || accepted === false) return;
          st.in += n;
          const delta = new Uint8Array(4);
          new DataView(delta.buffer).setUint32(0, n);
          send(4, streamId, delta).catch(() => close());
        },
        () => {
          freeUp(st);
          if (!closed && !st.closed) st.up.close();
        }
      )
      .catch(() => close());
  };

  const grant = (st, n) => {
    if (closed || st.closed) return;
    st.out = Math.min(0xffffffff, st.out + n);
    wake(st);
  };

  const onData = (v) => {
    if (closed) return;
    if (lease?.deleted) return close(1000);
    if (typeof v === 'string') throw Error('Text frame not allowed');
    const b = v instanceof Uint8Array ? v : new Uint8Array(v);
    if (!b.byteLength || b.byteLength > TG_LIMITS.MSG_MAX_BYTES) {
      throw Error('Invalid message size');
    }
    for (const frame of splitFrames(b)) {
      if (closed) return;
      const delta = checkFrame(frame);
      const fsid = frame.sid;
      if (mux) {
        if (fsid < 1 || fsid > 0xffffff) throw Error('Invalid stream ID');
      } else if (fsid !== sid) {
        throw Error('Mismatched stream ID');
      }

      const st = streams.get(fsid);
      if (!mux && !singleOpened && frame.type !== 1) {
        throw Error('Stream not initialized');
      }

      if (frame.type === 1) {
        open(fsid);
      } else if (!st || st.closed) {
        continue;
      } else if (frame.type === 2) {
        write(fsid, st, frame.payload);
      } else if (frame.type === 4) {
        grant(st, delta);
      } else if (frame.type === 3) {
        end(fsid, false);
      } else {
        throw Error('Unknown frame type');
      }
    }
  };

  const attach = (ws) => {
    if (sock || closed) throw Error('Already attached or closed');
    sock = ws;
    ws.accept({ allowHalfOpen: true });
    ws.binaryType = 'arraybuffer';
    ws.addEventListener('message', (e) => {
      if (closed) return;
      try {
        onData(e.data);
      } catch {
        close(1008);
      }
    });
    ws.addEventListener('close', () => close());
    ws.addEventListener('error', () => close());
  };

  return { attach, close };
};
