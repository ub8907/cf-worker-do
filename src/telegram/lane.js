import { TG_LIMITS, TG_PROTO_PREFIX } from '../config/constants.js';
import { reply } from '../core/utils.js';
import { fallbackLeases } from './gateway.js';
import { makeSess } from './session.js';
import { newLease, offeredProtos, sigCheck } from './token.js';

export function parseLaneOffer(request) {
  const offers = offeredProtos(request);
  const proto = offers.length === 1 ? offers[0] : null;
  const parts = proto?.split('.') ?? [];
  const [kind, token = '', id] = parts;
  const laneId = Number(id);

  if (
    parts.length !== 3 ||
    kind !== TG_PROTO_PREFIX ||
    !/^(?:0|[1-9][0-9]{0,7})$/.test(id) ||
    laneId > 0xffffff
  ) {
    return null;
  }

  return { proto, token, laneId };
}

/** Upgrade a Telegram WebSocket lane (or laneId=0 multiplexed carrier) inside WorkerDO. */
export async function handleLaneUpgrade(cfg, proto, token, laneId, leases = fallbackLeases) {
  if (!(await sigCheck(token, cfg.seed, 'session'))) {
    return reply();
  }

  const now = Date.now();
  for (const [key, v] of leases) {
    if (v.expires <= now && !v.active.size) leases.delete(key);
  }

  let lease = leases.get(token);
  if (!lease) {
    if (leases.size >= TG_LIMITS.MAX_LEASES) return reply(null, 503);
    lease = newLease(token);
    leases.set(token, lease);
  }

  if (laneId === 0) {
    if (lease.deleted || lease.active.has(0)) {
      return reply(null, 409);
    }
    lease.active.add(0);
  } else {
    if (
      lease.deleted ||
      lease.used.has(laneId) ||
      lease.active.size >= TG_LIMITS.MAX_ACTIVE_LANES ||
      lease.used.size >= TG_LIMITS.MAX_USED_LANES
    ) {
      return reply(null, 409);
    }
    lease.used.add(laneId);
    lease.active.add(laneId);
  }

  const sess = makeSess({
    skey: cfg.key,
    sid: laneId,
    lease,
    onClose: () => lease.active.delete(laneId),
  });
  const { 0: client, 1: server } = new WebSocketPair();
  try {
    sess.attach(server);
  } catch {
    sess.close();
    return reply(null, 409);
  }

  return new Response(null, {
    status: 101,
    webSocket: client,
    headers: { 'Sec-WebSocket-Protocol': proto, 'Sec-WebSocket-Extensions': '' },
  });
}
