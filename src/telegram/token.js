import { CRYPTO, TG_LIMITS, TXT } from '../config/constants.js';
import { b64, rand, u8, un64 } from '../core/utils.js';

const macKeys = new Map();

export const hmacCache = (raw, id) => {
  let key = macKeys.get(id);
  if (!key) {
    key = CRYPTO.subtle.importKey('raw', u8(raw), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    macKeys.set(id, key);
  }
  return key;
};

export const hmacAll = async (key, v) =>
  new Uint8Array(await CRYPTO.subtle.sign('HMAC', await key, u8(v)));

export async function hmacTag(seed, kind, body) {
  const prefix = TXT.encode(`${kind}\n`);
  const msg = new Uint8Array(prefix.byteLength + body.byteLength);
  msg.set(prefix);
  msg.set(body, prefix.byteLength);
  return (await hmacAll(hmacCache(TXT.encode(seed), `token:${seed}`), msg)).slice(0, 16);
}

/** token = b64( exp(4B) | nonce(12B) | HMAC-SHA256(seed, "kind\n" + body)[0..16] ) */
export async function mintToken(seed, kind, expAt, nonce) {
  const body = new Uint8Array(4 + 12);
  const exp = Math.ceil(expAt / 1000);
  new DataView(body.buffer).setUint32(0, exp, false);
  body.set(nonce, 4);
  const token = new Uint8Array(32);
  token.set(body);
  token.set(await hmacTag(seed, kind, body), body.byteLength);
  return b64(token);
}

export const mkSeed = async (seed) =>
  mintToken(seed, 'bootstrap', Date.now() + TG_LIMITS.BOOTSTRAP_TTL_MS, rand(12));

export async function sigCheck(v, seed, kind) {
  if (typeof v !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(v)) return false;
  let token;
  try {
    token = un64(v);
  } catch {
    return false;
  }
  if (token.byteLength !== 32 || b64(token) !== v) return false;
  const body = token.slice(0, 4 + 12);
  const sig = token.slice(body.byteLength);
  const exp = new DataView(body.buffer, body.byteOffset, body.byteLength).getUint32(0, false);
  if (exp <= Math.floor(Date.now() / 1000)) return false;
  const want = await hmacTag(seed, kind, body);
  let diff = sig.byteLength ^ want.byteLength;
  for (let i = 0; i < want.length; i++) diff |= sig[i] ^ want[i];
  return diff === 0;
}

export const mintSess = async (seed) =>
  mintToken(seed, 'session', Date.now() + TG_LIMITS.SESSION_TTL_MS, rand(12));

export const checkSeed = async (v, seed) => v === seed || sigCheck(v, seed, 'bootstrap');

export const newLease = (token) => ({
  expires: new DataView(un64(token).buffer).getUint32(0) * 1000,
  active: new Set(),
  used: new Set(),
  deleted: false,
});

export const tokenFrom = (v) => /^Bearer ([^\s]+)$/.exec(v || '')?.[1] ?? null;

export const isOctet = (req) =>
  req.headers.get('Content-Type')?.trim().toLowerCase() === 'application/octet-stream';

export const offeredProtos = (req) =>
  (req.headers.get('Sec-WebSocket-Protocol') ?? '')
    .split(',')
    .map((v) => v.trim())
    .filter(Boolean);
