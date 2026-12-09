import { sql, route, requireSession, HttpError } from './_lib.js';

// 패스키 목록(이름, 등록일)과 삭제. 사용자는 세션에서만 정한다(요청에 적은 사용자는 무시).
export default route(['GET', 'DELETE'], async (req) => {
  const { userId, credentialId } = await requireSession(req);
  if (req.method === 'GET') {
    const rows = await sql`
      select id, name, created_at from credentials where user_id = ${userId} order by created_at`;
    return { current: credentialId, passkeys: rows };
  }
  const id = String(req.query.id || '');
  const [{ n }] = await sql`select count(*)::int as n from credentials where user_id = ${userId}`;
  const [own] = await sql`select id from credentials where id = ${id} and user_id = ${userId}`;
  if (!own) throw new HttpError(404, 'not_found');
  // 마지막 패스키를 지우면 Vault Key를 감싼 값도 함께 사라져 자료를 영영 열 수 없게 된다
  if (n <= 1) throw new HttpError(409, 'last_passkey');
  await sql`delete from sessions where credential_id = ${id}`;
  await sql`delete from credentials where id = ${id} and user_id = ${userId}`;
  return { ok: true };
});
