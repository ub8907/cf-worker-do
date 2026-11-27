import { createBridgeResponse } from '../pages/bridge.js';
import { getHomePage } from '../pages/dashboard.js';
import { saveRelayIPToState } from '../services/relay.js';
import { mkCfg } from '../telegram/crypto.js';
import { gate } from '../telegram/gateway.js';
import { mkSeed } from '../telegram/token.js';

/** /?bridge=xxx: returns TG desktop/android bridge page when signature is valid, otherwise null. */
export async function gatePage(request, env, url, config) {
  if (request.method !== 'GET') return null;
  let cfg;
  try {
    cfg = await mkCfg(env, config.mainID);
  } catch {
    return null;
  }

  let host = null;
  try {
    host = await gate(url, cfg.skey);
  } catch {
    host = null;
  }
  if (!host) return null;

  const seed = await mkSeed(cfg.seed);
  return createBridgeResponse(host, seed);
}

export async function homeRoute(request, env, url, config) {
  const gateResp = await gatePage(request, env, url, config);
  if (gateResp) return gateResp;
  return getHomePage(request, env, config);
}

export async function relayRoute(state, pathname, onUpdated) {
  let pathRelayIP = null;
  try {
    pathRelayIP = decodeURIComponent(pathname.substring(9)).trim();
  } catch {
    // Ignore decode error
  }

  if (!pathRelayIP) {
    return null;
  }

  const updated = await saveRelayIPToState(state, pathRelayIP);
  onUpdated?.(updated);

  return new Response(`set relayIP to: ${updated}\n\n`, {
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
      'Cache-Control': 'no-store, no-cache, must-revalidate, max-age=0',
    },
  });
}
