import { verifyAuthenticationResponse } from '@simplewebauthn/server';
import { randomBytes } from 'node:crypto';
import { sql, route, HttpError, RP_ID, ORIGIN, USERS, sha256, consumeChallenge } from './_lib.js';

// 로그인 2단계: 저장된 공개키로 서명을 확인한 뒤에만 세션 토큰을 발급한다.
export default route(['POST'], async (req) => {
  const { user: userId, response } = req.body || {};
  if (!USERS.includes(userId) || !response || typeof response.id !== 'string') throw new HttpError(400, 'invalid_request');

  const [cred] = await sql`
    select id, public_key, counter, transports from credentials
    where id = ${response.id} and user_id = ${userId}`;
  if (!cred) throw new HttpError(401, 'unauthorized');

  let v;
  try {
    v = await verifyAuthenticationResponse({
      response,
      expectedChallenge: (c) => consumeChallenge('auth', userId, c), // 이미 쓴 챌린지는 여기서 거절된다
      expectedOrigin: ORIGIN,
      expectedRPID: RP_ID,
      credential: {
        id: cred.id,
        publicKey: new Uint8Array(Buffer.from(cred.public_key, 'base64url')),
        counter: Number(cred.counter),
        transports: cred.transports ? JSON.parse(cred.transports) : undefined,
      },
      requireUserVerification: true,
    });
  } catch {
    throw new HttpError(401, 'unauthorized');
  }
  if (!v.verified) throw new HttpError(401, 'unauthorized');

  await sql`update credentials set counter = ${v.authenticationInfo.newCounter} where id = ${cred.id}`;
  const token = randomBytes(32).toString('base64url');
  await sql`
    insert into sessions (token_hash, user_id, credential_id, expires_at)
    values (${sha256(token)}, ${userId}, ${cred.id}, now() + interval '1 hour')`;
  return { token, user: userId, credentialId: cred.id };
});
