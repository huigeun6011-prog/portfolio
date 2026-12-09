import { generateRegistrationOptions } from '@simplewebauthn/server';
import { sql, route, RP_ID, authorizeRegistration, saveChallenge } from './_lib.js';

// 등록 1단계: 서버가 새 챌린지를 만들어 보내고, 확인이 끝날 때까지 DB에 보관한다.
export default route(['POST'], async (req) => {
  const userId = await authorizeRegistration(req);
  const existing = await sql`select id, transports from credentials where user_id = ${userId}`;
  const options = await generateRegistrationOptions({
    rpName: 'Portfolio',
    rpID: RP_ID,
    userName: userId,
    userID: new TextEncoder().encode(userId),
    attestationType: 'none',
    excludeCredentials: existing.map((c) => ({ id: c.id, transports: c.transports ? JSON.parse(c.transports) : undefined })),
    authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
  });
  await saveChallenge('reg', userId, options.challenge);
  return options;
});
