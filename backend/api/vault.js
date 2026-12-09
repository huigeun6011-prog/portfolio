import { sql, route, requireSession, HttpError, B64URL } from './_lib.js';

const MAX = 64 * 1024;
const UUID = /^[0-9a-f-]{36}$/;
const ct = (v) => typeof v === 'string' && v.length > 0 && v.length <= MAX && B64URL.test(v);

// 비공개 영역: 모든 메서드가 세션을 요구한다. 사용자는 세션에서만 정하고, 요청에 적은 사용자는 무시한다.
// 서버가 받는 값은 전부 암호문(base64url)이다.
export default route(['GET', 'POST', 'PUT', 'DELETE'], async (req) => {
  const { userId, credentialId } = await requireSession(req);
  const body = req.body || {};

  if (req.method === 'GET') {
    const [wrapped] = await sql`select iv, data from wrapped_keys where credential_id = ${credentialId}`;
    const notes = await sql`select id, iv, data, created_at from notes where user_id = ${userId} order by created_at`;
    const [{ n }] = await sql`select count(*)::int as n from wrapped_keys where user_id = ${userId}`;
    return { wrapped: wrapped ?? null, wrappedCount: n, notes };
  }

  if (req.method === 'PUT') { // 패스키별로 감싼 Vault Key 저장
    if (!ct(body.iv) || !ct(body.data) || typeof body.credentialId !== 'string') throw new HttpError(400, 'invalid_request');
    const [own] = await sql`select id from credentials where id = ${body.credentialId} and user_id = ${userId}`;
    if (!own) throw new HttpError(404, 'not_found');
    await sql`
      insert into wrapped_keys (credential_id, user_id, iv, data)
      values (${body.credentialId}, ${userId}, ${body.iv}, ${body.data})
      on conflict (credential_id) do update set iv = excluded.iv, data = excluded.data`;
    return { ok: true };
  }

  if (req.method === 'POST') {
    if (!ct(body.iv) || !ct(body.data)) throw new HttpError(400, 'invalid_request');
    const [row] = await sql`
      insert into notes (user_id, iv, data) values (${userId}, ${body.iv}, ${body.data}) returning id`;
    return { id: row.id };
  }

  const id = String(req.query.id || '');
  if (!UUID.test(id)) throw new HttpError(400, 'invalid_request');
  await sql`delete from notes where id = ${id} and user_id = ${userId}`;
  return { ok: true };
});
