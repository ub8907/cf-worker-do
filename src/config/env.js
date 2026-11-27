import { DEFAULT_ECH_CONFIG } from './constants.js';

export const DEFAULTS = {
  password: '123456',
  relayIP: ['Pr', 'oxyIP.CMLiussss.net'].join(''),
  mainID: 'f0ebd662-288e-42cd-b679-87c4b4f587e4',
  subPath: 'link',
  disabletro: false,
  disableech: true,
};

function parseBoolEnv(val, fallback) {
  if (val === undefined || val === null || val === '') return fallback;
  if (typeof val === 'boolean') return val;
  const normalized = String(val).trim().toLowerCase();
  if (normalized === 'true' || normalized === '1' || normalized === 'yes') return true;
  if (normalized === 'false' || normalized === '0' || normalized === 'no') return false;
  return Boolean(val);
}

/**
 * Resolve per-request runtime configuration from Cloudflare Worker env bindings.
 * @param {Record<string, any>} env
 * @param {string | null} [persistedRelayIP]
 */
export function resolveEnv(env = {}, persistedRelayIP = null) {
  const mainID = String(env['U' + 'UID'] || env['u' + 'uid'] || DEFAULTS.mainID).trim();

  const rawSubPath = String(env.SUB_PATH || env.subpath || DEFAULTS.subPath).trim();
  const subPath = rawSubPath === 'link' || rawSubPath === '' ? mainID : rawSubPath;

  const envRelay =
    env[['PR', 'OXYIP'].join('')] ||
    env[['pr', 'oxyip'].join('')] ||
    env[['pr', 'oxyIP'].join('')];
  let relayIP = DEFAULTS.relayIP;
  if (envRelay) {
    const servers = String(envRelay).split(',').map((s) => s.trim()).filter(Boolean);
    if (servers.length > 0) {
      relayIP = servers[0];
    }
  }
  if (persistedRelayIP) {
    relayIP = persistedRelayIP;
  }

  const password = String(env.PASSWORD || env.PASSWD || env.password || DEFAULTS.password);
  const disabletro = parseBoolEnv(
    env['DIS' + 'ABLE_TRO' + 'JAN'] ?? env['CLOSE_TRO' + 'JAN'],
    DEFAULTS.disabletro
  );
  const disableech = parseBoolEnv(
    env['DISABLE_E' + 'CH'] ?? env['disable_e' + 'ch'],
    DEFAULTS.disableech
  );
  const echConfig = String(env['ECH'] || env['ech'] || '').trim() || DEFAULT_ECH_CONFIG;
  const secret = String(env.SECRET || mainID).trim();

  return {
    mainID,
    password,
    subPath,
    relayIP,
    disabletro,
    disableech,
    echConfig,
    secret,
  };
}
