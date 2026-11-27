import { makeReadableStr } from '../core/socket.js';
import { formatIdentifier, isSpeedTestSite } from '../core/utils.js';
import { forwardataTCP } from './tcp.js';
import { parsetroHeader } from './tro.js';
import { forwardataudp } from './udp.js';

export function parseVLsPacketHeader(chunk, token) {
  if (chunk.byteLength < 24) return { hasError: true, message: 'Invalid data' };
  const version = new Uint8Array(chunk.slice(0, 1));
  if (formatIdentifier(new Uint8Array(chunk.slice(1, 17))) !== token) {
    return { hasError: true, message: 'Invalid token' };
  }
  const optLen = new Uint8Array(chunk.slice(17, 18))[0];
  const cmd = new Uint8Array(chunk.slice(18 + optLen, 19 + optLen))[0];
  let isUDP = false;
  if (cmd === 1) {
    // TCP
  } else if (cmd === 2) {
    isUDP = true;
  } else {
    return { hasError: true, message: 'Invalid command' };
  }

  const portIdx = 19 + optLen;
  const port = new DataView(chunk.slice(portIdx, portIdx + 2)).getUint16(0);
  const addrIdx = portIdx + 2;
  let addrLen = 0;
  let addrValIdx = addrIdx + 1;
  let hostname = '';
  const addressType = new Uint8Array(chunk.slice(addrIdx, addrValIdx))[0];

  switch (addressType) {
    case 1:
      addrLen = 4;
      hostname = new Uint8Array(chunk.slice(addrValIdx, addrValIdx + addrLen)).join('.');
      break;
    case 2:
      addrLen = new Uint8Array(chunk.slice(addrValIdx, addrValIdx + 1))[0];
      addrValIdx += 1;
      hostname = new TextDecoder().decode(chunk.slice(addrValIdx, addrValIdx + addrLen));
      break;
    case 3: {
      addrLen = 16;
      const ipv6 = [];
      const ipv6View = new DataView(chunk.slice(addrValIdx, addrValIdx + addrLen));
      for (let i = 0; i < 8; i++) ipv6.push(ipv6View.getUint16(i * 2).toString(16));
      hostname = ipv6.join(':');
      break;
    }
    default:
      return { hasError: true, message: `Invalid address type: ${addressType}` };
  }

  if (!hostname) return { hasError: true, message: `Invalid address: ${addressType}` };
  return {
    hasError: false,
    addressType,
    port,
    hostname,
    isUDP,
    rawIndex: addrValIdx + addrLen,
    version,
  };
}

export async function handleVlsRequest(request, config, customRelayIP) {
  const { mainID, disabletro, relayIP } = config;
  const wssPair = new WebSocketPair();
  const clientSock = wssPair[0];
  const serverSock = wssPair[1];
  serverSock.accept();
  serverSock.binaryType = 'arraybuffer';

  const remoteConnWrapper = { socket: null };
  let isDnsQuery = false;
  const earlyData = request.headers.get('sec-websocket-protocol') || '';
  const readable = makeReadableStr(serverSock, earlyData);

  readable
    .pipeTo(
      new WritableStream({
        async write(chunk) {
          if (isDnsQuery) return await forwardataudp(chunk, serverSock, null);
          if (remoteConnWrapper.socket) {
            const writer = remoteConnWrapper.socket.writable.getWriter();
            await writer.write(chunk);
            writer.releaseLock();
            return;
          }

          if (!disabletro) {
            const troResult = await parsetroHeader(chunk, mainID);
            if (!troResult.hasError) {
              const { port, hostname, rawClientData } = troResult;
              if (isSpeedTestSite(hostname)) {
                throw new Error('Speedtest site is blocked');
              }
              await forwardataTCP(
                hostname,
                port,
                rawClientData,
                serverSock,
                null,
                remoteConnWrapper,
                relayIP,
                customRelayIP
              );
              return;
            }
          }

          const { hasError, message, port, hostname, rawIndex, version, isUDP } =
            parseVLsPacketHeader(chunk, mainID);
          if (hasError) throw new Error(message);

          if (isSpeedTestSite(hostname)) {
            throw new Error('Speedtest site is blocked');
          }

          if (isUDP) {
            if (port === 53) isDnsQuery = true;
            else throw new Error('UDP is not supported');
          }

          const respHeader = new Uint8Array([version[0], 0]);
          const rawData = chunk.slice(rawIndex);
          if (isDnsQuery) return forwardataudp(rawData, serverSock, respHeader);
          await forwardataTCP(
            hostname,
            port,
            rawData,
            serverSock,
            respHeader,
            remoteConnWrapper,
            relayIP,
            customRelayIP
          );
        },
      })
    )
    .catch(() => {
      // Ignore readable stream pipe closure errors
    });

  return new Response(null, { status: 101, webSocket: clientSock });
}
