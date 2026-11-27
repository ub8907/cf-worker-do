import { handleAppRequest, WorkerDO } from './durable/WorkerDO.js';
import { healthRoute } from './routes/health.js';

export { WorkerDO };

const fallbackRuntimeState = {
  storageState: null,
  relayIP: null,
  leases: new Map(),
};

export default {
  /**
   * Minimal Worker entrypoint:
   * - Serves /health directly at the edge (0 DO requests)
   * - Routes all HTTP and long-lived WebSocket upgrades in 1 hop to a single WorkerDO instance
   * @param {Request} request
   * @param {Record<string, any>} env
   * @param {ExecutionContext} ctx
   * @returns {Promise<Response>}
   */
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.pathname === '/health') {
      return healthRoute();
    }

    if (env?.EDGE_DO) {
      const doName = String(env.DO_NAME || 'main').trim() || 'main';
      const stub = env.EDGE_DO.get(env.EDGE_DO.idFromName(doName));
      return stub.fetch(request);
    }

    return handleAppRequest(request, env, fallbackRuntimeState);
  },
};
