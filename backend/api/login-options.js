import { generateAuthenticationOptions } from '@simplewebauthn/server';
import { sql, route, HttpError, RP_ID, USERS, saveChallenge } from './_lib.js';

// 로그인 1단계: 로그인할 때마다 새 챌린지를 만든다.
export default route(['POST'], async (req) => {
  const userId = (req.body || {}).user;
  if (!USERS.includes(userId)) throw new HttpError(400, 'invalid_user');
  const creds = await sql`select id, transports from credentials where user_id = ${userId}`;
  if (creds.length === 0) throw new HttpError(404, 'no_passkey');
  const options = await generateAuthenticationOptions({
    rpID: RP_ID,
    allowCredentials: creds.map((c) => ({ id: c.id, transports: c.transports ? JSON.parse(c.transports) : undefined })),
    userVerification: 'required',
  });
  await saveChallenge('auth', userId, options.challenge);
  return options;
});
