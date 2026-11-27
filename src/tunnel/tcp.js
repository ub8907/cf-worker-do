import { S5 } from '../config/constants.js';
import { parsePryAddress } from '../core/parser.js';
import { connectStreams, openTcpSocket } from '../core/socket.js';
import { closeSocketQuietly } from '../core/utils.js';
import { connect2Http } from './httpTunnel.js';
import { connect2S5 } from './socks5.js';

export async function forwardataTCP(
  host,
  portNum,
  rawData,
  ws,
  respHeader,
  remoteConnWrapper,
  relayIP,
  customRelayIP
) {
  async function connectDirect(address, port, data) {
    const remoteSock = await openTcpSocket(address, port);
    const writer = remoteSock.writable.getWriter();
    await writer.write(data);
    writer.releaseLock();
    return remoteSock;
  }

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

  async function connecttoPry() {
    let newSocket;
    if (relayConf.type === S5) {
      newSocket = await connect2S5(relayConf, host, portNum, rawData);
    } else if (relayConf.type === 'http' || relayConf.type === 'https') {
      newSocket = await connect2Http(relayConf, host, portNum, rawData);
    } else {
      newSocket = await connectDirect(relayConf.host, relayConf.port, rawData);
    }

    remoteConnWrapper.socket = newSocket;
    newSocket.closed.catch(() => {}).finally(() => closeSocketQuietly(ws));
    connectStreams(newSocket, ws, respHeader, null).catch(() => closeSocketQuietly(ws));
  }

  if (useRelay) {
    await connecttoPry();
  } else {
    try {
      const initialSocket = await connectDirect(host, portNum, rawData);
      remoteConnWrapper.socket = initialSocket;
      connectStreams(initialSocket, ws, respHeader, connecttoPry).catch(() =>
        closeSocketQuietly(ws)
      );
    } catch {
      await connecttoPry();
    }
  }
}
