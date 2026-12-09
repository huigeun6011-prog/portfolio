import { sql, route, requireSession } from './_lib.js';

// 로그아웃: 토큰을 무효화한다. 같은 토큰으로 다시 요청하면 401.
export default route(['POST'], async (req) => {
  const s = await requireSession(req);
  await sql`update sessions set revoked = true where token_hash = ${s.tokenHash}`;
  return { ok: true };
});
