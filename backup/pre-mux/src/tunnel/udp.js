import { WS_READY_STATE_OPEN } from '../config/constants.js';
import { openTcpSocket } from '../core/socket.js';

export async function forwardataudp(udpChunk, webSocket, respHeader) {
  try {
    const tcpSocket = await openTcpSocket('8.8.4.4', 53);
    let vlHeader = respHeader;
    const writer = tcpSocket.writable.getWriter();
    await writer.write(udpChunk);
    writer.releaseLock();

    await tcpSocket.readable.pipeTo(
      new WritableStream({
        async write(chunk) {
          if (webSocket.readyState === WS_READY_STATE_OPEN) {
            if (vlHeader) {
              const bytes = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
              const response = new Uint8Array(vlHeader.length + bytes.byteLength);
              response.set(vlHeader, 0);
              response.set(bytes, vlHeader.length);
              webSocket.send(response.buffer);
              vlHeader = null;
            } else {
              webSocket.send(chunk);
            }
          }
        },
      })
    );
  } catch {
    // Ignore UDP DNS forward errors
  }
}
