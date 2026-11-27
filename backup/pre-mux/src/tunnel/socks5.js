import { openTcpSocket } from '../core/socket.js';

export async function connect2S5(relayConf, targetHost, targetPort, initialData) {
  const { host, port, username, password } = relayConf;
  const socket = await openTcpSocket(host, port);
  const writer = socket.writable.getWriter();
  const reader = socket.readable.getReader();

  try {
    const authMethods =
      username && password
        ? new Uint8Array([0x05, 0x02, 0x00, 0x02])
        : new Uint8Array([0x05, 0x01, 0x00]);

    await writer.write(authMethods);
    const methodResponse = await reader.read();
    if (methodResponse.done || methodResponse.value.byteLength < 2) {
      throw new Error('S5 method selection failed');
    }

    const selectedMethod = new Uint8Array(methodResponse.value)[1];
    if (selectedMethod === 0x02) {
      if (!username || !password) {
        throw new Error('S5 requires authentication');
      }
      const userBytes = new TextEncoder().encode(username);
      const passBytes = new TextEncoder().encode(password);
      const authPacket = new Uint8Array(3 + userBytes.length + passBytes.length);
      authPacket[0] = 0x01;
      authPacket[1] = userBytes.length;
      authPacket.set(userBytes, 2);
      authPacket[2 + userBytes.length] = passBytes.length;
      authPacket.set(passBytes, 3 + userBytes.length);
      await writer.write(authPacket);
      const authResponse = await reader.read();
      if (authResponse.done || new Uint8Array(authResponse.value)[1] !== 0x00) {
        throw new Error('S5 authentication failed');
      }
    } else if (selectedMethod !== 0x00) {
      throw new Error(`S5 unsupported auth method: ${selectedMethod}`);
    }

    const hostBytes = new TextEncoder().encode(targetHost);
    const connectPacket = new Uint8Array(7 + hostBytes.length);
    connectPacket[0] = 0x05;
    connectPacket[1] = 0x01;
    connectPacket[2] = 0x00;
    connectPacket[3] = 0x03;
    connectPacket[4] = hostBytes.length;
    connectPacket.set(hostBytes, 5);
    new DataView(connectPacket.buffer).setUint16(5 + hostBytes.length, targetPort, false);
    await writer.write(connectPacket);
    const connectResponse = await reader.read();
    if (connectResponse.done || new Uint8Array(connectResponse.value)[1] !== 0x00) {
      throw new Error('S5 connection failed');
    }

    await writer.write(initialData);
    writer.releaseLock();
    reader.releaseLock();
    return socket;
  } catch (error) {
    try {
      writer.releaseLock();
    } catch {}
    try {
      reader.releaseLock();
    } catch {}
    throw error;
  }
}
