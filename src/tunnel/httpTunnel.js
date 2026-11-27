import { openTcpSocket } from '../core/socket.js';

export async function connect2Http(relayConf, targetHost, targetPort, initialData) {
  const { host, port, username, password } = relayConf;
  const socket = await openTcpSocket(host, port);
  const writer = socket.writable.getWriter();
  const reader = socket.readable.getReader();

  try {
    let connectRequest = `CONNECT ${targetHost}:${targetPort} HTTP/1.1\r\n`;
    connectRequest += `Host: ${targetHost}:${targetPort}\r\n`;

    if (username && password) {
      const auth = btoa(`${username}:${password}`);
      connectRequest += `${['Pr', 'oxy-Authorization'].join('')}: Basic ${auth}\r\n`;
    }

    connectRequest += `User-Agent: Mozilla/5.0\r\n`;
    connectRequest += `Connection: keep-alive\r\n`;
    connectRequest += '\r\n';

    await writer.write(new TextEncoder().encode(connectRequest));

    let responseBuffer = new Uint8Array(0);
    let headerEndIndex = -1;
    let bytesRead = 0;
    const maxHeaderSize = 8192;

    while (headerEndIndex === -1 && bytesRead < maxHeaderSize) {
      const { done, value } = await reader.read();
      if (done) {
        throw new Error('Connection closed before receiving HTTP response');
      }
      const newBuffer = new Uint8Array(responseBuffer.length + value.length);
      newBuffer.set(responseBuffer);
      newBuffer.set(value, responseBuffer.length);
      responseBuffer = newBuffer;
      bytesRead = responseBuffer.length;

      for (let i = 0; i < responseBuffer.length - 3; i++) {
        if (
          responseBuffer[i] === 0x0d &&
          responseBuffer[i + 1] === 0x0a &&
          responseBuffer[i + 2] === 0x0d &&
          responseBuffer[i + 3] === 0x0a
        ) {
          headerEndIndex = i + 4;
          break;
        }
      }
    }

    if (headerEndIndex === -1) {
      throw new Error('Invalid HTTP response');
    }

    const headerText = new TextDecoder().decode(responseBuffer.slice(0, headerEndIndex));
    const statusLine = headerText.split('\r\n')[0];
    const statusMatch = statusLine.match(/HTTP\/\d\.\d\s+(\d+)/);

    if (!statusMatch) {
      throw new Error(`Invalid response: ${statusLine}`);
    }

    const statusCode = parseInt(statusMatch[1], 10);
    if (statusCode < 200 || statusCode >= 300) {
      throw new Error(`Connection failed: ${statusLine}`);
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
    try {
      socket.close();
    } catch {}
    throw error;
  }
}
