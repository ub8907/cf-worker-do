import { reply } from '../core/utils.js';
import { mkCfg } from '../telegram/crypto.js';
import { fallbackLeases } from '../telegram/gateway.js';
import { handleLaneUpgrade, parseLaneOffer } from '../telegram/lane.js';
import { handleVlsRequest } from '../tunnel/vls.js';

/** /api/v1/ws: Telegram WebTunnel multiplexed WebSocket lane upgrade inside DO. */
export async function laneRoute(request, env, url, config, leases = fallbackLeases) {
  let cfg;
  try {
    cfg = await mkCfg(env, config.mainID);
  } catch {
    return reply(null, 500);
  }

  const headers = request.headers;
  if (
    request.method !== 'GET' ||
    headers.get('Upgrade')?.toLowerCase() !== 'websocket' ||
    (headers.has('Origin') && headers.get('Origin') !== url.origin)
  ) {
    return reply();
  }

  const offer = parseLaneOffer(request);
  if (!offer) {
    return reply();
  }

  return handleLaneUpgrade(cfg, offer.proto, offer.token, offer.laneId, leases);
}

/** VLS + TRO long-lived WebSocket tunnel upgrade route inside DO. */
export async function tunnelWsRoute(request, url, config) {
  const pathname = url.pathname;
  const key = ['pr', 'oxyip'].join('');
  let wsPathRelayIP = null;
  if (pathname.startsWith(`/${key}=`)) {
    try {
      wsPathRelayIP = decodeURIComponent(pathname.substring(9)).trim();
    } catch {
      // Ignore malformed URI encoding
    }
  }

  const customRelayIP =
    wsPathRelayIP || url.searchParams.get(key) || request.headers.get(key);

  return handleVlsRequest(request, config, customRelayIP);
}
