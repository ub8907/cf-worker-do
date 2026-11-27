import { TRO, VLS } from '../config/constants.js';

export function parseCdnItem(cdnItem) {
  let raw = cdnItem;
  let host;
  let port = 443;
  let nodeName = '';

  if (raw.includes('#')) {
    const parts = raw.split('#');
    raw = parts[0];
    nodeName = parts[1];
  }

  if (raw.startsWith('[') && raw.includes(']:')) {
    const ipv6End = raw.indexOf(']:');
    host = raw.substring(0, ipv6End + 1);
    const portStr = raw.substring(ipv6End + 2);
    port = parseInt(portStr, 10) || 443;
  } else if (raw.includes(':')) {
    const parts = raw.split(':');
    host = parts[0];
    port = parseInt(parts[1], 10) || 443;
  } else {
    host = raw;
  }

  return { host, port, nodeName };
}

export function generateVlsLinks({ mainID, domain, echParam, cfipList }) {
  return cfipList.map((cdnItem) => {
    const { host, port, nodeName } = parseCdnItem(cdnItem);
    const vlsNodeName = nodeName ? `${nodeName}-${VLS}` : `Workers-${VLS}`;
    return `${VLS}://${mainID}@${host}:${port}?encryption=none&security=tls&sni=${domain}&fp=firefox&allowInsecure=0&type=ws&host=${domain}&path=%2F%3Fed%3D2560${echParam}#${vlsNodeName}`;
  });
}

export function generateTroLinks({ mainID, domain, echParam, cfipList }) {
  return cfipList.map((cdnItem) => {
    const { host, port, nodeName } = parseCdnItem(cdnItem);
    const troNodeName = nodeName ? `${nodeName}-${TRO}` : `Workers-${TRO}`;
    return `${TRO}://${mainID}@${host}:${port}?security=tls&sni=${domain}&fp=firefox&allowInsecure=0&type=ws&host=${domain}&path=%2F%3Fed%3D2560${echParam}#${troNodeName}`;
  });
}
