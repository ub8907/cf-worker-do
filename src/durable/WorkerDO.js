import { resolveEnv } from '../config/env.js';
import { homeRoute, relayRoute } from '../routes/gateway.js';
import { healthRoute } from '../routes/health.js';
import { sessionRoute } from '../routes/session.js';
import { subscriptionRoute } from '../routes/subscription.js';
import { laneRoute, tunnelWsRoute } from '../routes/websocket.js';
import { loadRelayIPFromState } from '../services/relay.js';

/**
 * Execute the full ported request pipeline inside a Durable Object (or fallback state).
 * Single-hop execution: zero cross-DO RPCs, zero sharding, persistent WS connections.
 */
export async function handleAppRequest(request, env, runtimeState) {
  try {
    const url = new URL(request.url);
    const pathname = url.pathname;
    const isWebSocketUpgrade = request.headers.get('Upgrade')?.toLowerCase() === 'websocket';

    if (pathname.startsWith('/' + ['pr', 'oxyip='].join('')) && !isWebSocketUpgrade) {
      const relayResp = await relayRoute(runtimeState.storageState, pathname, (next) => {
        runtimeState.relayIP = next;
      });
      if (relayResp) return relayResp;
    }

    if (pathname === '/health') {
      return healthRoute();
    }

    const config = resolveEnv(env, runtimeState.relayIP);

    if (pathname === '/api/v1/session') {
      return await sessionRoute(request, env, config, runtimeState.leases);
    }

    if (pathname === '/api/v1/ws') {
      return await laneRoute(request, env, url, config, runtimeState.leases);
    }

    if (isWebSocketUpgrade) {
      return await tunnelWsRoute(request, url, config);
    }

    if (request.method === 'GET') {
      if (pathname === '/') {
        return await homeRoute(request, env, url, config);
      }

      if (pathname.toLowerCase().includes(`/${config.subPath.toLowerCase()}`)) {
        return subscriptionRoute(env, url, config);
      }
    }

    return new Response('Not Found', { status: 404 });
  } catch {
    return new Response('Internal Server Error', { status: 500 });
  }
}

/**
 * Unified Durable Object hosting the full edge worker runtime:
 * - Long-lived VLS / TRO WebSocket connections
 * - Long-lived Telegram WebTunnel multiplexed WebSocket lanes & in-memory leases
 * - Persisted relayIP override in DO storage (loaded once on wake)
 */
export class WorkerDO {
  constructor(state, env) {
    this.state = state;
    this.env = env;
    this.runtimeState = {
      storageState: state,
      relayIP: null,
      leases: new Map(),
    };

    this.ready = this.state.blockConcurrencyWhile(async () => {
      this.runtimeState.relayIP = await loadRelayIPFromState(this.state);
    });
  }

  async fetch(request) {
    await this.ready;
    return handleAppRequest(request, this.env, this.runtimeState);
  }
}
