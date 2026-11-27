import { reply } from '../core/utils.js';
import { mkCfg } from '../telegram/crypto.js';
import { encFrame } from '../telegram/frame.js';
import { fallbackLeases } from '../telegram/gateway.js';
import {
  checkSeed,
  isOctet,
  mintSess,
  newLease,
  sigCheck,
  tokenFrom,
} from '../telegram/token.js';
import { handshake } from '../telegram/wire.js';

/** /api/v1/session: Create (POST) and revoke (DELETE) Telegram WebTunnel sessions in DO memory. */
export async function sessionRoute(request, env, config, leases = fallbackLeases) {
  let cfg;
  try {
    cfg = await mkCfg(env, config.mainID);
  } catch {
    return reply(null, 500);
  }

  const method = request.method;
  const auth = tokenFrom(request.headers.get('Authorization'));

  if (method === 'DELETE') {
    if (!auth || !(await sigCheck(auth, cfg.seed, 'session'))) {
      return reply();
    }
    let lease = leases.get(auth);
    if (!lease) {
      lease = newLease(auth);
      leases.set(auth, lease);
    }
    lease.deleted = true;
    return reply(null, 204);
  }

  if (method !== 'POST' || !auth || !isOctet(request)) {
    return reply();
  }
  if (!(await checkSeed(auth, cfg.seed))) {
    return reply();
  }

  try {
    const body = new Uint8Array(await request.arrayBuffer());
    handshake(body);
    const token = await mintSess(cfg.seed);
    return new Response(encFrame(0x11, 0), {
      status: 200,
      headers: {
        'Content-Type': 'application/octet-stream',
        'Cache-Control': 'no-store',
        'X-Session-Token': token,
        'X-Carrier-Mode': 'websocket-lanes',
      },
    });
  } catch {
    return reply();
  }
}
