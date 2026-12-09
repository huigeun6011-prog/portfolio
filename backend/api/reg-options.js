import { generateRegistrationOptions } from '@simplewebauthn/server';
import { randomBytes } from 'node:crypto';
import { route, RP_ID, authorizeRegistration, saveChallenge } from './_lib.js';

// 등록 1단계: 서버가 새 챌린지를 만들어 보내고, 확인이 끝날 때까지 DB에 보관한다.
export default route(['POST'], async (req) => {
  const userId = await authorizeRegistration(req);
  const name = String((req.body || {}).name || '').slice(0, 40);
  const options = await generateRegistrationOptions({
    rpName: 'Portfolio',
    rpID: RP_ID,
    userName: name ? `${userId} · ${name}` : userId,
    // 패스키마다 사용자 핸들을 새로 만든다: 같은 기기에서 두 번째 패스키를 만들어도 첫 패스키를 덮어쓰지 않는다.
    // excludeCredentials는 쓰지 않는다: 같은 기기에 패스키를 하나 더 두는 것을 막지 않기 위해서다.
    userID: randomBytes(16),
    attestationType: 'none',
    authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
  });
  await saveChallenge('reg', userId, options.challenge);
  return options;
});
