import { WS_READY_STATE_OPEN } from '../config/constants.js';
import { base64ToArray, closeSocketQuietly } from './utils.js';

let cachedConnect = null;

export async function getConnect() {
  if (!cachedConnect) {
    const mod = await import('cloudflare:sockets');
    cachedConnect = mod.connect;
  }
  return cachedConnect;
}

export async function openTcpSocket(hostname, port) {
  const connect = await getConnect();
  return connect({ hostname, port });
}

export function makeReadableStr(socket, earlyDataHeader) {
  let cancelled = false;
  return new ReadableStream({
    start(controller) {
      socket.addEventListener('message', async (event) => {
        if (cancelled) return;
        let data = event.data;
        if (data instanceof Blob) {
          data = await data.arrayBuffer();
        }
        controller.enqueue(data);
      });
      socket.addEventListener('close', () => {
        if (!cancelled) {
          closeSocketQuietly(socket);
          controller.close();
        }
      });
      socket.addEventListener('error', (err) => controller.error(err));
      const { earlyData, error } = base64ToArray(earlyDataHeader);
      if (error) {
        Promise.resolve().then(() => controller.error(error));
      } else if (earlyData) {
        Promise.resolve().then(() => {
          if (!cancelled) controller.enqueue(earlyData);
        });
      }
    },
    cancel() {
      cancelled = true;
      closeSocketQuietly(socket);
    },
  });
}

export async function connectStreams(remoteSocket, webSocket, headerData, retryFunc) {
  let header = headerData;
  let hasData = false;

  await remoteSocket.readable
    .pipeTo(
      new WritableStream({
        async write(chunk) {
          hasData = true;
          if (webSocket.readyState !== WS_READY_STATE_OPEN) {
            throw new Error('ws.readyState is not open');
          }
          if (header) {
            const bytes = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
            const response = new Uint8Array(header.length + bytes.byteLength);
            response.set(header, 0);
            response.set(bytes, header.length);
            webSocket.send(response.buffer);
            header = null;
          } else {
            webSocket.send(chunk);
          }
        },
        abort() {},
      })
    )
    .catch(() => {
      closeSocketQuietly(webSocket);
    });

  if (!hasData && retryFunc) {
    await retryFunc();
  }
}
