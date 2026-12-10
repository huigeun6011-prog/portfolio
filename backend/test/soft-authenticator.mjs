import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';

export const b64u = (bytes) => Buffer.from(bytes).toString('base64url');
export const sha = (bytes) => createHash('sha256').update(bytes).digest();

// 인증기에 필요한 맵, 바이트, 텍스트, 정수만 인코딩한다.
export function cbor(value) {
  const head = (major, size) => {
    const type = major << 5;
    if (size < 24) return Buffer.from([type | size]);
    if (size < 256) return Buffer.from([type | 24, size]);
    if (size < 65536) return Buffer.from([type | 25, size >> 8, size & 255]);
    throw new RangeError('CBOR 값이 너무 큽니다.');
  };
  if (Number.isInteger(value)) return value >= 0 ? head(0, value) : head(1, -1 - value);
  if (typeof value === 'string') return Buffer.concat([head(3, Buffer.byteLength(value)), Buffer.from(value)]);
  if (Buffer.isBuffer(value)) return Buffer.concat([head(2, value.length), value]);
  if (value instanceof Map) {
    return Buffer.concat([head(5, value.size), ...[...value].flatMap(([key, item]) => [cbor(key), cbor(item)])]);
  }
  throw new TypeError('지원하지 않는 CBOR 형식입니다.');
}

export function newAuthenticator({ rpId, origin }) {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const { x, y } = publicKey.export({ format: 'jwk' });
  const credentialId = randomBytes(32);
  const id = b64u(credentialId);
  const cose = cbor(new Map([
    [1, 2], [3, -7], [-1, 1], [-2, Buffer.from(x, 'base64url')], [-3, Buffer.from(y, 'base64url')],
  ]));
  let counter = 0;

  const clientData = (type, challenge) => Buffer.from(JSON.stringify({ type, challenge, origin, crossOrigin: false }));
  const authData = (flags) => {
    const count = Buffer.alloc(4);
    count.writeUInt32BE(++counter);
    return Buffer.concat([sha(rpId), Buffer.from([flags]), count]);
  };
  const credential = (response) => ({ id, rawId: id, type: 'public-key', clientExtensionResults: {}, response });

  return {
    id,
    create(challenge) {
      const length = Buffer.alloc(2);
      length.writeUInt16BE(credentialId.length);
      const data = Buffer.concat([authData(0x45), Buffer.alloc(16), length, credentialId, cose]);
      const attestation = cbor(new Map([['fmt', 'none'], ['attStmt', new Map()], ['authData', data]]));
      return credential({
        attestationObject: b64u(attestation),
        clientDataJSON: b64u(clientData('webauthn.create', challenge)),
      });
    },
    get(challenge, { tamper = false } = {}) {
      const data = authData(0x05);
      const client = clientData('webauthn.get', challenge);
      // 개인키는 서명에만 사용한다.
      const signature = sign('sha256', Buffer.concat([data, sha(client)]), privateKey);
      if (tamper) signature[signature.length - 1] ^= 1;
      return credential({ clientDataJSON: b64u(client), authenticatorData: b64u(data), signature: b64u(signature) });
    },
  };
}
