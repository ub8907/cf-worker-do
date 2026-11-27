import { CRYPTO, NIL, TXT } from '../config/constants.js';
import { sha256 } from '../core/crypto.js';
import { normHex } from '../core/parser.js';
import { cat, dup, hex, u8 } from '../core/utils.js';

/** SECRET -> AES-CTR key; preserve full 34 hex for dd-prefixed secret when keepTag=true. */
export function keyFrom(v, keepTag = false) {
  const str = String(v || '').trim().toLowerCase();
  if (!/^(?:[0-9a-f]{32}|(?:dd|ee|ef)[0-9a-f]{32})$/.test(str)) {
    throw Error('Invalid secret key format');
  }
  return hex(keepTag && str.length === 34 && str.startsWith('dd') ? str : str.slice(-32));
}

/** HMAC(seed-key, HMAC(master-key, SECRET)) */
export async function deriveSeed(rawKey) {
  const msg = TXT.encode(String(rawKey).trim().toLowerCase());
  const mk = async (label) =>
    CRYPTO.subtle.importKey('raw', TXT.encode(label), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const master = await CRYPTO.subtle.sign('HMAC', await mk(['tg-webpr', 'oxy-master-v1'].join('')), msg);
  const seed = await CRYPTO.subtle.sign('HMAC', await mk(['tg-webpr', 'oxy-boot-v1'].join('')), master);
  return [...new Uint8Array(seed)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

const cfgCache = new Map();

export async function mkCfg(env, fallbackMainID) {
  const skey = normHex(env?.SECRET || fallbackMainID);
  if (!skey) throw Error('Missing SECRET');
  const cached = cfgCache.get(skey);
  if (cached) return cached;
  const key = keyFrom(skey);
  const seed = await deriveSeed(skey);
  const cfg = { skey, key, seed };
  cfgCache.set(skey, cfg);
  return cfg;
}

/** Increment 16-byte AES-CTR counter by n blocks. */
export function ctrStep(ctr, n) {
  let carry = n;
  for (let i = ctr.length - 1; i >= 0 && carry; i--) {
    const next = ctr[i] + (carry & 0xff);
    ctr[i] = next & 0xff;
    carry = Math.floor(carry / 256) + Math.floor(next / 256);
  }
  if (carry) throw Error('Counter overflow');
}

/**
 * Streaming AES-CTR cipher.
 * Uses WebCrypto directly for block-aligned payloads and XORs unaligned remainders.
 */
export const makeCtr = (key, ctr) => {
  const iv = dup(ctr);
  let tail = NIL;
  const ready = CRYPTO.subtle.importKey('raw', u8(key), { name: 'AES-CTR' }, false, ['encrypt']);

  const crypt = async (v) => {
    const b = u8(v);
    if (!b.byteLength) return new Uint8Array(0);
    const cryptoKey = await ready;

    if (!tail.byteLength && !(b.byteLength % 16)) {
      const raw = new Uint8Array(
        await CRYPTO.subtle.encrypt({ name: 'AES-CTR', counter: iv.slice(), length: 128 }, cryptoKey, b)
      );
      ctrStep(iv, b.byteLength / 16);
      return raw;
    }

    if (b.byteLength <= tail.byteLength) {
      const out = new Uint8Array(b.byteLength);
      for (let i = 0; i < b.byteLength; i++) out[i] = b[i] ^ tail[i];
      tail = tail.slice(b.byteLength);
      return out;
    }

    const skip = tail.byteLength ? 16 - tail.byteLength : 0;
    const blockCtr = iv.slice();
    if (skip) {
      for (let i = blockCtr.length - 1; i >= 0; i--) if (blockCtr[i]--) break;
    }

    const end = skip + b.byteLength;
    const block = new Uint8Array(Math.ceil(end / 16) * 16);
    block.set(b, skip);
    const raw = new Uint8Array(
      await CRYPTO.subtle.encrypt({ name: 'AES-CTR', counter: blockCtr, length: 128 }, cryptoKey, block)
    );
    tail = raw.slice(end);
    ctrStep(iv, block.byteLength / 16 - (skip ? 1 : 0));
    return raw.subarray(skip, end);
  };

  return { crypt };
};

export async function cipher(head, skey, reverse) {
  const mat = dup(u8(head).subarray(8, 56));
  if (reverse) mat.reverse();
  const key = skey.byteLength ? await sha256(cat(mat.subarray(0, 32), skey)) : mat.subarray(0, 32);
  return makeCtr(key, mat.subarray(32, 48));
}

/** Pre-encrypt outbound obfuscated header and return wire bytes + cipher. */
export async function headWire(head) {
  const ctr = await cipher(head, NIL, false);
  const raw = await ctr.crypt(head);
  raw.set(u8(head).subarray(0, 56));
  return { wire: raw, cipher: ctr };
}
