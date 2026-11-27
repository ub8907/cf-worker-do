import { sha224 } from '../core/crypto.js';

export async function parsetroHeader(buffer, passwordPlainText) {
  const sha224Password = await sha224(passwordPlainText);

  if (buffer.byteLength < 56) {
    return { hasError: true, message: 'invalid data' };
  }
  const crLfIndex = 56;
  if (
    new Uint8Array(buffer.slice(56, 57))[0] !== 0x0d ||
    new Uint8Array(buffer.slice(57, 58))[0] !== 0x0a
  ) {
    return { hasError: true, message: 'invalid header format' };
  }
  const password = new TextDecoder().decode(buffer.slice(0, crLfIndex));
  if (password !== sha224Password) {
    return { hasError: true, message: 'invalid password' };
  }

  const s5DataBuffer = buffer.slice(crLfIndex + 2);
  if (s5DataBuffer.byteLength < 6) {
    return { hasError: true, message: 'invalid S5 request data' };
  }

  const view = new DataView(s5DataBuffer);
  const cmd = view.getUint8(0);
  if (cmd !== 1) {
    return { hasError: true, message: 'unsupported command, only TCP is allowed' };
  }

  const atype = view.getUint8(1);
  let addressLength = 0;
  let addressIndex = 2;
  let address = '';
  switch (atype) {
    case 1:
      addressLength = 4;
      address = new Uint8Array(s5DataBuffer.slice(addressIndex, addressIndex + addressLength)).join('.');
      break;
    case 3:
      addressLength = new Uint8Array(s5DataBuffer.slice(addressIndex, addressIndex + 1))[0];
      addressIndex += 1;
      address = new TextDecoder().decode(s5DataBuffer.slice(addressIndex, addressIndex + addressLength));
      break;
    case 4: {
      addressLength = 16;
      const dataView = new DataView(s5DataBuffer.slice(addressIndex, addressIndex + addressLength));
      const ipv6 = [];
      for (let i = 0; i < 8; i++) {
        ipv6.push(dataView.getUint16(i * 2).toString(16));
      }
      address = ipv6.join(':');
      break;
    }
    default:
      return { hasError: true, message: `invalid addressType is ${atype}` };
  }

  if (!address) {
    return { hasError: true, message: `address is empty, addressType is ${atype}` };
  }

  const portIndex = addressIndex + addressLength;
  const portBuffer = s5DataBuffer.slice(portIndex, portIndex + 2);
  const portRemote = new DataView(portBuffer).getUint16(0);

  return {
    hasError: false,
    addressType: atype,
    port: portRemote,
    hostname: address,
    rawClientData: s5DataBuffer.slice(portIndex + 4),
  };
}
