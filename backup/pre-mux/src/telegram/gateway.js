import { TXT } from '../config/constants.js';
import { validHost } from '../core/parser.js';
import { b64 } from '../core/utils.js';
import { keyFrom } from './crypto.js';
import { hmacAll, hmacCache } from './token.js';

/** Fallback in-memory leases map when TG_SESSION_DO binding is unavailable. */
export const fallbackLeases = new Map();

export async function mkCap(skey, host) {
  const key = hmacCache(keyFrom(skey, true), `bridge:${String(skey).trim().toLowerCase()}`);
  const sig = await hmacAll(key, TXT.encode(['tdesktop-web-pr', 'oxy-bridge-v1\n'].join('') + validHost(host)));
  return b64(sig);
}

/** Validate ?bridge=<43-char-b64> signature; return normalized host or null. */
export async function gate(url, skey) {
  if (url.pathname !== '/' || url.search.length !== 51) return null;
  const cand = url.search.slice(8);
  if (url.search !== `?bridge=${cand}` || !/^[A-Za-z0-9_-]{43}$/.test(cand)) return null;
  const host = validHost(url.hostname);
  const want = await mkCap(skey, host);
  if (cand.length !== want.length) return null;
  let diff = 0;
  for (let i = 0; i < want.length; i++) diff |= cand.charCodeAt(i) ^ want.charCodeAt(i);
  return diff === 0 ? host : null;
}
