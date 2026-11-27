import {
  CRYPTO,
  SPEEDTEST_DOMAINS,
  WS_READY_STATE_CLOSING,
  WS_READY_STATE_OPEN,
} from '../config/constants.js';

export function closeSocketQuietly(socket) {
  try {
    if (
      socket &&
      (socket.readyState === WS_READY_STATE_OPEN || socket.readyState === WS_READY_STATE_CLOSING)
    ) {
      socket.close();
    }
  } catch {}
}

export function formatIdentifier(arr, offset = 0) {
  const hexStr = [...arr.slice(offset, offset + 16)]
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  return `${hexStr.substring(0, 8)}-${hexStr.substring(8, 12)}-${hexStr.substring(12, 16)}-${hexStr.substring(16, 20)}-${hexStr.substring(20)}`;
}

export function base64ToArray(b64Str) {
  if (!b64Str) return { error: null };
  try {
    const binaryString = atob(b64Str.replace(/-/g, '+').replace(/_/g, '/'));
    const bytes = new Uint8Array(binaryString.length);
    for (let i = 0; i < binaryString.length; i++) {
      bytes[i] = binaryString.charCodeAt(i);
    }
    return { earlyData: bytes.buffer, error: null };
  } catch (error) {
    return { error };
  }
}

export function isSpeedTestSite(hostname) {
  if (!hostname) return false;
  if (SPEEDTEST_DOMAINS.includes(hostname)) {
    return true;
  }
  for (const domain of SPEEDTEST_DOMAINS) {
    if (hostname.endsWith('.' + domain) || hostname === domain) {
      return true;
    }
  }
  return false;
}

export const reply = (body = null, status = 404) => new Response(body, { status });

/** Convert ArrayBuffer / ArrayBufferView / Uint8Array to Uint8Array view without copying. */
export function u8(v) {
  if (v instanceof Uint8Array && v.constructor === Uint8Array) return v;
  if (v instanceof ArrayBuffer) return new Uint8Array(v);
  if (ArrayBuffer.isView(v)) return new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
  throw TypeError('Expected binary buffer');
}

export const dup = (v) => u8(v).slice();

export function cat(...args) {
  const parts = args.filter((v) => v?.byteLength).map(u8);
  const out = new Uint8Array(parts.reduce((t, p) => t + p.byteLength, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.byteLength;
  }
  return out;
}

export const hex = (v) =>
  Uint8Array.from({ length: v.length / 2 }, (_, i) => Number.parseInt(v.slice(i * 2, i * 2 + 2), 16));

export const b64 = (v) => {
  const b = v instanceof Uint8Array ? v : new Uint8Array(v);
  let bin = '';
  for (let i = 0; i < b.length; i++) {
    bin += String.fromCharCode(b[i]);
  }
  return btoa(bin).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
};

export const un64 = (v) => {
  const s = v.replaceAll('-', '+').replaceAll('_', '/');
  return Uint8Array.from(atob(s + '='.repeat((4 - (s.length % 4)) % 4)), (c) => c.charCodeAt(0));
};

export const rand = (n) => CRYPTO.getRandomValues(new Uint8Array(n));

/** Wake up a stream waiting for downstream window grant. */
export const wake = (st) => {
  const ok = st.wake;
  st.wake = null;
  ok?.();
};

export function encodeBase64Utf8(text) {
  return btoa(unescape(encodeURIComponent(text)));
}
