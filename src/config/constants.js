export const S5 = ['s', 'ocks5'].join('');
export const VLS = ['v', 'l', 'e', 's', 's'].join('');
export const TRO = ['t', 'r', 'o', 'j', 'a', 'n'].join('');

export const CFG = {
  dnPack: 32 * 1024,
  upPack: 20 * 1024,
  dnMs: 1,
};

export const TXT = new TextEncoder();
export const DEC = new TextDecoder();
export const NIL = new Uint8Array(0);

export const BAD_HEAD = new Set(['HEAD', 'POST', 'GET ', 'OPTI']);
export const CRYPTO = globalThis.crypto;

export const WS_READY_STATE_OPEN = 1;
export const WS_READY_STATE_CLOSING = 2;

export const DEFAULT_ECH_CONFIG = 'cloudflare-ech.com+https://dns.alidns.com/dns-query';

export const SPEEDTEST_DOMAINS = [
  'speedtest.net',
  'fast.com',
  'speedtest.cn',
  'speed.cloudflare.com',
  'ovo.speedtestcustom.com',
];

export const TG_PROTO_PREFIX = ['tpr', 'oxy-lane-v1'].join('');

export const TG_LIMITS = {
  FRAME_MAX_PAYLOAD: 1024 * 1024,
  MSG_MAX_BYTES: 2 * 1024 * 1024,
  MAX_SPLIT_FRAMES: 4096,
  MAX_PENDING_ITEMS: 16384,
  INITIAL_WINDOW: 4 * 1024 * 1024,
  DN_CHUNK_SIZE: 64 * 1024,
  MAX_PACKET_SIZE: 8 * 1024 * 1024,
  MAX_ACTIVE_LANES: 128,
  MAX_USED_LANES: 4096,
  MAX_LEASES: 4096,
  BOOTSTRAP_TTL_MS: 2 * 60 * 1000,
  SESSION_TTL_MS: 5 * 60 * 1000,
  UPSTREAM_TIMEOUT_MS: 7500,
};
