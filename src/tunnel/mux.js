import { CFG, DEC, NIL, S5, WS_READY_STATE_OPEN } from '../config/constants.js';
import { parsePryAddress } from '../core/parser.js';
import { openTcpSocket } from '../core/socket.js';
import { closeSocketQuietly, isSpeedTestSite, u8 } from '../core/utils.js';
import { connect2Http } from './httpTunnel.js';
import { connect2S5 } from './socks5.js';

// Xray-core common/mux (v1.mux.cool) protocol constants
export const MUX_STATUS_NEW = 0x01;
export const MUX_STATUS_KEEP = 0x02;
export const MUX_STATUS_END = 0x03;
export const MUX_STATUS_KEEPALIVE = 0x04;

export const MUX_OPT_DATA = 0x01;
export const MUX_OPT_ERROR = 0x02;

export const MUX_NET_TCP = 0x01;
export const MUX_NET_UDP = 0x02;

const MAX_MUX_FRAME_DATA = Math.min(CFG.dnPack || 32768, 65535);
const DNS_UPSTREAM_HOST = '8.8.4.4';
const DNS_UPSTREAM_PORT = 53;

/**
 * Parse target destination fields from a Mux New (or UDP/XUDP Keep) metadata block.
 * Wire layout inside metadata[4..metaLen]:
 *   network(1B) | port(2B BE) | addrType(1B) | addr(...) [| optional trailing GlobalID(8B)]
 */
function parseMuxTarget(meta) {
  if (meta.byteLength < 8) {
    return { hasError: true, message: 'Mux target metadata too short' };
  }

  const view = new DataView(meta.buffer, meta.byteOffset, meta.byteLength);
  const network = meta[4];
  if (network !== MUX_NET_TCP && network !== MUX_NET_UDP) {
    return { hasError: true, message: `Unsupported mux network: ${network}` };
  }

  const port = view.getUint16(5, false);
  const addrType = meta[7];
  let offset = 8;
  let hostname = '';

  switch (addrType) {
    case 1: {
      if (meta.byteLength < offset + 4) {
        return { hasError: true, message: 'Invalid mux IPv4 length' };
      }
      hostname = `${meta[offset]}.${meta[offset + 1]}.${meta[offset + 2]}.${meta[offset + 3]}`;
      offset += 4;
      break;
    }
    case 2: {
      if (meta.byteLength < offset + 1) {
        return { hasError: true, message: 'Invalid mux domain header' };
      }
      const domainLen = meta[offset];
      offset += 1;
      if (meta.byteLength < offset + domainLen) {
        return { hasError: true, message: 'Invalid mux domain length' };
      }
      hostname = DEC.decode(meta.subarray(offset, offset + domainLen));
      offset += domainLen;
      break;
    }
    case 3: {
      if (meta.byteLength < offset + 16) {
        return { hasError: true, message: 'Invalid mux IPv6 length' };
      }
      const parts = [];
      for (let i = 0; i < 8; i++) {
        parts.push(view.getUint16(offset + i * 2, false).toString(16));
      }
      hostname = parts.join(':');
      offset += 16;
      break;
    }
    default:
      return { hasError: true, message: `Invalid mux address type: ${addrType}` };
  }

  if (!hostname) {
    return { hasError: true, message: 'Empty mux destination hostname' };
  }

  return { hasError: false, network, port, addrType, hostname };
}

/**
 * Encode one Mux.Cool frame (optionally prefixed with VLS 2-byte response header).
 */
export function encodeMuxFrame(sessionId, status, option = 0, payload = null, prefix = null) {
  const hasPayload = Boolean((option & MUX_OPT_DATA) && payload && payload.byteLength >= 0);
  const dataLen = hasPayload ? payload.byteLength : 0;
  const prefixLen = prefix ? prefix.byteLength : 0;
  const totalLen = prefixLen + 6 + (hasPayload ? 2 + dataLen : 0);

  const out = new Uint8Array(totalLen);
  let pos = 0;

  if (prefixLen > 0) {
    out.set(prefix, 0);
    pos += prefixLen;
  }

  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  view.setUint16(pos, 4, false); // metadata length = 4 bytes
  view.setUint16(pos + 2, sessionId & 0xffff, false);
  out[pos + 4] = status & 0xff;
  out[pos + 5] = option & 0xff;
  pos += 6;

  if (hasPayload) {
    view.setUint16(pos, dataLen & 0xffff, false);
    pos += 2;
    if (dataLen > 0) {
      out.set(payload, pos);
    }
  }

  return out;
}

function resolveRelayConfig(relayIP, customRelayIP) {
  let relayConf = null;
  let useRelay = false;

  if (customRelayIP) {
    relayConf = parsePryAddress(customRelayIP);
    if (relayConf && (relayConf.type === S5 || relayConf.type === 'http' || relayConf.type === 'https')) {
      useRelay = true;
    } else if (!relayConf) {
      relayConf = parsePryAddress(relayIP) || { type: 'direct', host: relayIP, port: 443 };
    }
  } else {
    relayConf = parsePryAddress(relayIP) || { type: 'direct', host: relayIP, port: 443 };
    if (relayConf.type === S5 || relayConf.type === 'http' || relayConf.type === 'https') {
      useRelay = true;
    }
  }

  return { relayConf, useRelay };
}

function closeUpstreamQuietly(socket) {
  try {
    socket?.close?.();
  } catch {
    // Ignore close errors
  }
}

/**
 * Create a standalone Xray cmd=3 (v1.mux.cool) demultiplexer bound to one WebSocket.
 * Individual sub-session errors/closes emit Mux End frames without closing the outer WS.
 */
export function createMuxHandler({ webSocket, respHeader, relayIP, customRelayIP }) {
  const sessions = new Map();
  let pendingHeader = respHeader ? u8(respHeader).slice() : null;
  let rxBuffer = NIL;
  let destroyed = false;

  function sendRawFrame(sessionId, status, option = 0, payload = null) {
    if (destroyed || webSocket.readyState !== WS_READY_STATE_OPEN) return false;
    const prefix = pendingHeader;
    pendingHeader = null;
    const frame = encodeMuxFrame(sessionId, status, option, payload, prefix);
    webSocket.send(frame.buffer);
    return true;
  }

  function sendDataChunks(sessionId, chunk) {
    const bytes = u8(chunk);
    if (bytes.byteLength === 0) return;
    for (let offset = 0; offset < bytes.byteLength; offset += MAX_MUX_FRAME_DATA) {
      const slice = bytes.subarray(offset, Math.min(offset + MAX_MUX_FRAME_DATA, bytes.byteLength));
      if (!sendRawFrame(sessionId, MUX_STATUS_KEEP, MUX_OPT_DATA, slice)) {
        return;
      }
    }
  }

  function sendSessionEnd(session, withError = false) {
    if (!session || session.endSent || destroyed) return;
    session.endSent = true;
    sendRawFrame(session.id, MUX_STATUS_END, withError ? MUX_OPT_ERROR : 0, null);
  }

  function terminateSession(session, sendEnd = false, withError = false) {
    if (!session) return;
    if (!session.closed) {
      session.closed = true;
      sessions.delete(session.id);
      if (session.socket) {
        closeUpstreamQuietly(session.socket);
        session.socket = null;
      }
    }
    if (sendEnd) {
      sendSessionEnd(session, withError);
    }
  }

  async function writeToSocket(socket, data) {
    if (!data || data.byteLength === 0) return;
    const writer = socket.writable.getWriter();
    try {
      await writer.write(data);
    } finally {
      try {
        writer.releaseLock();
      } catch {
        // Ignore release errors
      }
    }
  }

  async function pumpUpstreamToMux(session, socket) {
    let hasData = false;
    await socket.readable.pipeTo(
      new WritableStream({
        async write(chunk) {
          if (destroyed || session.closed) {
            throw new Error('Mux sub-session closed');
          }
          hasData = true;
          sendDataChunks(session.id, chunk);
        },
        abort() {},
      })
    );
    return hasData;
  }

  function startTcpSession(session, hostname, port, initialData) {
    const { relayConf, useRelay } = resolveRelayConfig(relayIP, customRelayIP);

    async function dialViaRelay(data) {
      let sock;
      if (relayConf.type === S5) {
        sock = await connect2S5(relayConf, hostname, port, data);
      } else if (relayConf.type === 'http' || relayConf.type === 'https') {
        sock = await connect2Http(relayConf, hostname, port, data);
      } else {
        sock = await openTcpSocket(relayConf.host, relayConf.port);
        if (data.byteLength > 0) {
          await writeToSocket(sock, data);
        }
      }
      return sock;
    }

    async function runSessionLifecycle() {
      let currentSock = null;
      let usedRelay = false;

      if (useRelay) {
        currentSock = await dialViaRelay(initialData);
        usedRelay = true;
      } else {
        try {
          currentSock = await openTcpSocket(hostname, port);
          if (initialData.byteLength > 0) {
            await writeToSocket(currentSock, initialData);
          }
        } catch {
          if (destroyed || session.closed) return;
          currentSock = await dialViaRelay(initialData);
          usedRelay = true;
        }
      }

      if (destroyed || session.closed) {
        closeUpstreamQuietly(currentSock);
        return;
      }

      session.socket = currentSock;
      session.resolveReady?.(true);

      let hasData = false;
      try {
        hasData = await pumpUpstreamToMux(session, currentSock);
      } catch {
        if (!session.closed && !destroyed && !hasData && !usedRelay) {
          closeUpstreamQuietly(currentSock);
          currentSock = await dialViaRelay(initialData);
          if (destroyed || session.closed) {
            closeUpstreamQuietly(currentSock);
            return;
          }
          session.socket = currentSock;
          await pumpUpstreamToMux(session, currentSock);
          terminateSession(session, true, false);
          return;
        }
        throw new Error('Mux TCP upstream stream failed');
      }

      if (!hasData && !usedRelay && !session.closed && !destroyed) {
        closeUpstreamQuietly(currentSock);
        currentSock = await dialViaRelay(initialData);
        if (destroyed || session.closed) {
          closeUpstreamQuietly(currentSock);
          return;
        }
        session.socket = currentSock;
        await pumpUpstreamToMux(session, currentSock);
      }

      terminateSession(session, true, false);
    }

    runSessionLifecycle().catch(() => {
      session.resolveReady?.(false);
      terminateSession(session, true, true);
    });
  }

  async function forwardDnsPacket(session, dnsPayload) {
    if (!dnsPayload || dnsPayload.byteLength === 0) return;

    const tcpQuery = new Uint8Array(2 + dnsPayload.byteLength);
    new DataView(tcpQuery.buffer).setUint16(0, dnsPayload.byteLength, false);
    tcpQuery.set(dnsPayload, 2);

    const tcpSocket = await openTcpSocket(DNS_UPSTREAM_HOST, DNS_UPSTREAM_PORT);
    session.socket = tcpSocket;
    let replyBuf = NIL;
    let expectedLen = -1;

    try {
      await writeToSocket(tcpSocket, tcpQuery);
      const reader = tcpSocket.readable.getReader();
      try {
        while (!destroyed && !session.closed) {
          const { done, value } = await reader.read();
          if (done) break;
          const chunk = u8(value);
          const merged = new Uint8Array(replyBuf.byteLength + chunk.byteLength);
          merged.set(replyBuf, 0);
          merged.set(chunk, replyBuf.byteLength);
          replyBuf = merged;

          if (expectedLen < 0 && replyBuf.byteLength >= 2) {
            expectedLen = new DataView(replyBuf.buffer, replyBuf.byteOffset, 2).getUint16(0, false);
          }
          if (expectedLen >= 0 && replyBuf.byteLength >= 2 + expectedLen) {
            const dnsReply = replyBuf.subarray(2, 2 + expectedLen);
            sendDataChunks(session.id, dnsReply);
            break;
          }
        }
      } finally {
        try {
          reader.releaseLock();
        } catch {
          // Ignore lock release errors
        }
      }
    } finally {
      if (session.socket === tcpSocket) {
        session.socket = null;
      }
      closeUpstreamQuietly(tcpSocket);
    }
  }

  function handleNew(sessionId, option, meta, payload) {
    const existing = sessions.get(sessionId);
    if (existing) {
      terminateSession(existing, false, false);
    }

    const target = parseMuxTarget(meta);
    if (target.hasError || isSpeedTestSite(target.hostname)) {
      sendRawFrame(sessionId, MUX_STATUS_END, MUX_OPT_ERROR, null);
      return;
    }

    if (target.network === MUX_NET_UDP && target.port !== DNS_UPSTREAM_PORT) {
      sendRawFrame(sessionId, MUX_STATUS_END, MUX_OPT_ERROR, null);
      return;
    }

    let resolveReady = null;
    const readyPromise = new Promise((resolve) => {
      resolveReady = resolve;
    });

    const session = {
      id: sessionId,
      network: target.network,
      hostname: target.hostname,
      port: target.port,
      socket: null,
      closed: false,
      endSent: false,
      readyPromise,
      resolveReady,
      writeChain: Promise.resolve(),
    };

    sessions.set(sessionId, session);

    if (target.network === MUX_NET_TCP) {
      const initialData = (option & MUX_OPT_DATA) && payload ? payload : NIL;
      startTcpSession(session, target.hostname, target.port, initialData);
      return;
    }

    if ((option & MUX_OPT_DATA) && payload && payload.byteLength > 0) {
      session.writeChain = session.writeChain
        .then(() => forwardDnsPacket(session, payload))
        .catch(() => terminateSession(session, true, true));
    }
  }

  function handleKeep(sessionId, option, payload) {
    const session = sessions.get(sessionId);
    if (!session || session.closed) return;
    if (!(option & MUX_OPT_DATA) || !payload || payload.byteLength === 0) return;

    if (session.network === MUX_NET_TCP) {
      session.writeChain = session.writeChain
        .then(async () => {
          const ok = await session.readyPromise;
          if (!ok || destroyed || session.closed || !session.socket) return;
          await writeToSocket(session.socket, payload);
        })
        .catch(() => {
          terminateSession(session, true, true);
        });
      return;
    }

    session.writeChain = session.writeChain
      .then(() => forwardDnsPacket(session, payload))
      .catch(() => terminateSession(session, true, true));
  }

  function handleEnd(sessionId, option, payload) {
    const session = sessions.get(sessionId);
    if (!session) return;

    session.endSent = true;
    const hasTrailingData =
      session.network === MUX_NET_TCP &&
      (option & MUX_OPT_DATA) &&
      payload &&
      payload.byteLength > 0;

    if (hasTrailingData) {
      session.writeChain = session.writeChain
        .then(async () => {
          const ok = await session.readyPromise;
          if (!ok || destroyed || session.closed || !session.socket) return;
          await writeToSocket(session.socket, payload);
        })
        .catch(() => {})
        .finally(() => {
          terminateSession(session, false, false);
        });
      return;
    }

    // Drain any in-flight client Keep writes before closing upstream TCP
    session.writeChain = session.writeChain
      .catch(() => {})
      .finally(() => {
        terminateSession(session, false, false);
      });
  }

  function dispatchFrame(sessionId, status, option, meta, payload) {
    switch (status) {
      case MUX_STATUS_NEW:
        handleNew(sessionId, option, meta, payload);
        break;
      case MUX_STATUS_KEEP:
        handleKeep(sessionId, option, payload);
        break;
      case MUX_STATUS_END:
        handleEnd(sessionId, option, payload);
        break;
      case MUX_STATUS_KEEPALIVE:
        // KeepAlive (including optional random padding when MUX_OPT_DATA is set) is silently consumed
        break;
      default:
        throw new Error(`Unknown mux status: ${status}`);
    }
  }

  function push(chunk) {
    if (destroyed) return;
    const incoming = u8(chunk);
    if (incoming.byteLength === 0) return;

    let buf;
    if (rxBuffer.byteLength === 0) {
      buf = incoming;
    } else {
      buf = new Uint8Array(rxBuffer.byteLength + incoming.byteLength);
      buf.set(rxBuffer, 0);
      buf.set(incoming, rxBuffer.byteLength);
    }

    let offset = 0;
    while (offset + 2 <= buf.byteLength) {
      const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
      const metaLen = view.getUint16(offset, false);
      if (metaLen < 4) {
        throw new Error(`Invalid mux metadata length: ${metaLen}`);
      }

      if (offset + 2 + metaLen > buf.byteLength) {
        break;
      }

      const meta = buf.subarray(offset + 2, offset + 2 + metaLen);
      const sessionId = (meta[0] << 8) | meta[1];
      const status = meta[2];
      const option = meta[3];

      let nextOffset = offset + 2 + metaLen;
      let payload = null;

      if (option & MUX_OPT_DATA) {
        if (nextOffset + 2 > buf.byteLength) {
          break;
        }
        const dataLen = view.getUint16(nextOffset, false);
        if (nextOffset + 2 + dataLen > buf.byteLength) {
          break;
        }
        payload = buf.slice(nextOffset + 2, nextOffset + 2 + dataLen);
        nextOffset += 2 + dataLen;
      }

      offset = nextOffset;
      dispatchFrame(sessionId, status, option, meta, payload);
    }

    rxBuffer = offset < buf.byteLength ? buf.slice(offset) : NIL;
  }

  function close() {
    if (destroyed) return;
    destroyed = true;
    rxBuffer = NIL;
    for (const session of [...sessions.values()]) {
      terminateSession(session, false, false);
    }
    sessions.clear();
    closeSocketQuietly(webSocket);
  }

  return {
    push,
    close,
    get activeSessionCount() {
      return sessions.size;
    },
  };
}
