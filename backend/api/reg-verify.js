import { verifyRegistrationResponse } from '@simplewebauthn/server';
import { sql, route, HttpError, RP_ID, ORIGIN, authorizeRegistration, consumeChallenge } from './_lib.js';

// 등록 2단계: 챌린지·origin을 확인하고, 공개키와 공개 메타데이터만 저장한다.
export default route(['POST'], async (req) => {
  const userId = await authorizeRegistration(req);
  const { name, response } = req.body || {};
  const label = String(name || '').trim();
  if (!label || label.length > 40) throw new HttpError(400, 'invalid_name');
  if (!response || typeof response !== 'object') throw new HttpError(400, 'invalid_response');

  let v;
  try {
    v = await verifyRegistrationResponse({
      response,
      expectedChallenge: (c) => consumeChallenge('reg', userId, c),
      expectedOrigin: ORIGIN,
      expectedRPID: RP_ID,
      requireUserVerification: true,
    });
  } catch {
    throw new HttpError(400, 'verification_failed');
  }
  if (!v.verified || !v.registrationInfo) throw new HttpError(400, 'verification_failed');

  const { credential } = v.registrationInfo;
  await sql`insert into users (id) values (${userId}) on conflict do nothing`;
  await sql`
    insert into credentials (id, user_id, public_key, counter, transports, name)
    values (${credential.id}, ${userId}, ${Buffer.from(credential.publicKey).toString('base64url')},
            ${credential.counter}, ${JSON.stringify(credential.transports ?? null)}, ${label})`;
  return { ok: true, credentialId: credential.id };
});
