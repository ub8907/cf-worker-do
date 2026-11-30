import { S5 } from '../config/constants.js';

/**
 * Parse relay server address string into structured endpoint configuration.
 * Supports socks://, socks5://, http://, https://, [ipv6]:port, host:port, and host.
 */
export function parsePryAddress(serverStr) {
  if (!serverStr) return null;
  serverStr = serverStr.trim();

  if (serverStr.startsWith('s' + 'ocks://') || serverStr.startsWith(S5 + '://')) {
    const urlStr = serverStr.startsWith(S5 + '://') ? serverStr : S5 + '://' + serverStr.slice(8);
    try {
      const url = new URL(urlStr);
      return {
        type: S5,
        host: url.hostname,
        port: parseInt(url.port, 10) || 1080,
        username: url.username ? decodeURIComponent(url.username) : '',
        password: url.password ? decodeURIComponent(url.password) : '',
      };
    } catch {
      return null;
    }
  }

  if (serverStr.startsWith('http://') || serverStr.startsWith('https://')) {
    try {
      const url = new URL(serverStr);
      return {
        type: 'http',
        host: url.hostname,
        port: parseInt(url.port, 10) || (serverStr.startsWith('https://') ? 443 : 80),
        username: url.username ? decodeURIComponent(url.username) : '',
        password: url.password ? decodeURIComponent(url.password) : '',
      };
    } catch {
      return null;
    }
  }

  if (serverStr.startsWith('[')) {
    const closeBracket = serverStr.indexOf(']');
    if (closeBracket > 0) {
      const host = serverStr.substring(1, closeBracket);
      const rest = serverStr.substring(closeBracket + 1);
      if (rest.startsWith(':')) {
        const port = parseInt(rest.substring(1), 10);
        if (!isNaN(port) && port > 0 && port <= 65535) {
          return { type: 'direct', host, port };
        }
      }
      return { type: 'direct', host, port: 443 };
    }
  }

  const lastColonIndex = serverStr.lastIndexOf(':');
  if (lastColonIndex > 0) {
    const host = serverStr.substring(0, lastColonIndex);
    const portStr = serverStr.substring(lastColonIndex + 1);
    const port = parseInt(portStr, 10);
    if (!isNaN(port) && port > 0 && port <= 65535) {
      return { type: 'direct', host, port };
    }
  }

  return { type: 'direct', host: serverStr, port: 443 };
}

export function validHost(v) {
  const host = String(v || '').trim().toLowerCase().replace(/\.$/, '');
  const labels = host.split('.');
  if (
    !host.includes('.') ||
    host.length > 253 ||
    host.includes(':') ||
    labels.some((label) => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
  ) {
    throw Error('Invalid host');
  }
  return host;
}

/** Normalize UUID / hyphenated hex secret to clean lowercase hex; leave other formats intact for keyFrom. */
export function normHex(v) {
  const str = String(v || '').trim().toLowerCase();
  if (/^[0-9a-f-]+$/.test(str)) {
    const stripped = str.replace(/-/g, '');
    if (
      stripped.length === 32 ||
      (stripped.length === 34 && /^(dd|ee|ef)/.test(stripped))
    ) {
      return stripped;
    }
  }
  return str;
}
