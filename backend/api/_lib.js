import { neon } from '@neondatabase/serverless';
import { createHash, timingSafeEqual } from 'node:crypto';

export const sql = neon(process.env.DATABASE_URL);
export const RP_ID = process.env.RP_ID;
export const ORIGIN = process.env.ORIGIN;
// shortcut: 사용자는 고정 두 개(본인, 과제 검증용 시험 계정), 다중 사용자가 필요해지면 DB 기반으로 바꾼다
export const USERS = ['owner', 'tester'];
export const B64URL = /^[A-Za-z0-9_-]+$/;

export const sha256 = (s) => createHash('sha256').update(s).digest('hex');

export class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

// 메서드 검사, 에러 응답 통일. 내부 오류 내용은 응답에 싣지 않는다.
export function route(methods, fn) {
  return async (req, res) => {
    try {
      if (!methods.includes(req.method)) throw new HttpError(405, 'method_not_allowed');
      const out = await fn(req, res);
      if (!res.writableEnded) res.status(200).json(out ?? { ok: true });
    } catch (e) {
      if (e instanceof HttpError) return res.status(e.status).json({ error: e.message });
      console.error(e);
      res.status(500).json({ error: 'server_error' });
    }
  };
}

// 인증된 요청만 통과. 실패하면 401.
export async function requireSession(req) {
  const m = /^Bearer ([A-Za-z0-9_-]{20,})$/.exec(req.headers.authorization || '');
  if (!m) throw new HttpError(401, 'unauthorized');
  const tokenHash = sha256(m[1]);
  const [s] = await sql`
    select user_id, credential_id from sessions
    where token_hash = ${tokenHash} and not revoked and expires_at > now()`;
  if (!s) throw new HttpError(401, 'unauthorized');
  return { userId: s.user_id, credentialId: s.credential_id, tokenHash };
}

// 챌린지는 한 번만 소비된다. 이미 썼거나 만료되면 false.
export async function consumeChallenge(kind, userId, challenge) {
  const rows = await sql`
    update challenges set used = true
    where challenge = ${challenge} and kind = ${kind} and user_id = ${userId}
      and not used and expires_at > now()
    returning challenge`;
  return rows.length === 1;
}

export async function saveChallenge(kind, userId, challenge) {
  await sql`delete from challenges where expires_at < now() - interval '1 hour'`;
  await sql`
    insert into challenges (challenge, user_id, kind, expires_at)
    values (${challenge}, ${userId}, ${kind}, now() + interval '5 minutes')`;
}

// 패스키 등록 권한:
//  - 로그인된 사용자: 자기 계정에 패스키 추가
//  - 비로그인: 설정 코드가 맞고, 그 계정에 패스키가 하나도 없을 때만 최초 등록
export async function authorizeRegistration(req) {
  const body = req.body || {};
  if (req.headers.authorization) {
    const s = await requireSession(req);
    return s.userId;
  }
  const userId = body.user;
  if (!USERS.includes(userId)) throw new HttpError(400, 'invalid_user');
  const expected = sha256(process.env.SETUP_CODE || '');
  const given = sha256(String(body.setupCode || ''));
  if (!process.env.SETUP_CODE || !timingSafeEqual(Buffer.from(expected), Buffer.from(given))) {
    throw new HttpError(401, 'unauthorized');
  }
  const [{ n }] = await sql`select count(*)::int as n from credentials where user_id = ${userId}`;
  if (n > 0) throw new HttpError(403, 'already_registered');
  return userId;
}
