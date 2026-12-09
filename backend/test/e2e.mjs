// 소프트웨어 패스키 인증기로 실제 서버 API를 검증하는 테스트(브라우저 PRF 경로는 포함하지 않는다).
// 사용: BASE=https://<공개 주소> SETUP_CODE=... DATABASE_URL=... node test/e2e.mjs
// 주의: 최초 등록에 SETUP_CODE 환경변수가 필요하다(지금 Vercel에서는 삭제되어 이 테스트는 등록 단계에서 실패한다).
//       테스트 계정(owner, tester)에 패스키를 등록하므로, 끝나면 DATABASE_URL로 모든 테이블을 비운다(배포 전 빈 DB에서만 실행).
import { createHash, generateKeyPairSync, sign, randomBytes } from 'node:crypto';
import { neon } from '@neondatabase/serverless';

const BASE = process.env.BASE, SETUP_CODE = process.env.SETUP_CODE;
const ORIGIN = new URL(BASE).origin, RP_ID = new URL(BASE).hostname;
const b64u = (b) => Buffer.from(b).toString('base64url');
const sha = (b) => createHash('sha256').update(b).digest();

// --- 최소 CBOR 인코더 (맵, 바이트, 텍스트, 정수만)
function cbor(v) {
  const head = (major, n) => n < 24 ? Buffer.from([major << 5 | n]) : n < 256 ? Buffer.from([major << 5 | 24, n]) : Buffer.from([major << 5 | 25, n >> 8, n & 255]);
  if (typeof v === 'number') return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (typeof v === 'string') return Buffer.concat([head(3, Buffer.byteLength(v)), Buffer.from(v)]);
  if (Buffer.isBuffer(v)) return Buffer.concat([head(2, v.length), v]);
  if (v instanceof Map) return Buffer.concat([head(5, v.size), ...[...v].flatMap(([k, x]) => [cbor(k), cbor(x)])]);
  throw new Error('cbor');
}

function newAuthenticator() {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  const credId = randomBytes(32);
  let counter = 0;
  const cose = cbor(new Map([[1, 2], [3, -7], [-1, 1], [-2, Buffer.from(jwk.x, 'base64url')], [-3, Buffer.from(jwk.y, 'base64url')]]));
  const cd = (type, challenge) => Buffer.from(JSON.stringify({ type, challenge, origin: ORIGIN, crossOrigin: false }));
  return {
    id: b64u(credId),
    create(challenge) {
      const flags = Buffer.from([0x45]); // UP | UV | AT
      const ctr = Buffer.alloc(4); ctr.writeUInt32BE(++counter);
      const len = Buffer.alloc(2); len.writeUInt16BE(credId.length);
      const authData = Buffer.concat([sha(RP_ID), flags, ctr, Buffer.alloc(16), len, credId, cose]);
      const att = cbor(new Map([['fmt', 'none'], ['attStmt', new Map()], ['authData', authData]]));
      return { id: b64u(credId), rawId: b64u(credId), type: 'public-key', clientExtensionResults: {},
        response: { clientDataJSON: b64u(cd('webauthn.create', challenge)), attestationObject: b64u(att), transports: ['internal'] } };
    },
    get(challenge, { tamper = false } = {}) {
      const ctr = Buffer.alloc(4); ctr.writeUInt32BE(++counter);
      const authData = Buffer.concat([sha(RP_ID), Buffer.from([0x05]), ctr]);
      const clientData = cd('webauthn.get', challenge);
      let sig = sign('sha256', Buffer.concat([authData, sha(clientData)]), privateKey);
      if (tamper) sig = Buffer.from(sig.map((x, i) => i === sig.length - 1 ? x ^ 1 : x));
      return { id: b64u(credId), rawId: b64u(credId), type: 'public-key', clientExtensionResults: {},
        response: { clientDataJSON: b64u(clientData), authenticatorData: b64u(authData), signature: b64u(sig) } };
    },
  };
}

let fails = 0;
const log = [];
function check(name, cond, detail = '') { if (!cond) fails++; log.push(`${cond ? 'PASS' : 'FAIL'}  ${name}${detail ? '  ' + detail : ''}`); }
async function api(path, { method = 'GET', body, token, query } = {}) {
  const res = await fetch(`${BASE}/api/${path}${query ? '?' + new URLSearchParams(query) : ''}`, {
    method, headers: { ...(body ? { 'content-type': 'application/json' } : {}), ...(token ? { authorization: 'Bearer ' + token } : {}) },
    body: body ? JSON.stringify(body) : undefined });
  return { status: res.status, data: await res.json().catch(() => ({})) };
}
const randCt = () => ({ iv: b64u(randomBytes(12)), data: b64u(randomBytes(48)) });

async function register(user, auth, name, extra = {}) {
  const o = await api('reg-options', { method: 'POST', body: { user, ...extra.body }, token: extra.token });
  if (o.status !== 200) return { opts: o };
  const v = await api('reg-verify', { method: 'POST', body: { user, name, response: auth.create(o.data.challenge), ...extra.body }, token: extra.token });
  return { opts: o, verify: v, challenge: o.data.challenge };
}
async function login(user, auth, opts = {}) {
  const o = await api('login-options', { method: 'POST', body: { user } });
  const ch = o.data.challenge;
  const v = await api('login-verify', { method: 'POST', body: { user, response: auth.get(ch, opts) } });
  return { challenge: ch, verify: v, options: o };
}

const owner = newAuthenticator(), owner2 = newAuthenticator(), tester = newAuthenticator();

// 1 비로그인 차단
check('C16/17 로그인 없이 비공개 자료 요청 -> 401', (await api('vault')).status === 401);
check('C16/17 로그인 없이 패스키 목록 요청 -> 401', (await api('passkeys')).status === 401);

// 2 등록
check('등록: 잘못된 설정 코드 -> 401', (await register('owner', owner, 'x', { body: { setupCode: 'wrong' } })).opts.status === 401);
const r1 = await register('owner', owner, '내 기기', { body: { setupCode: SETUP_CODE } });
check('C19 서버가 등록 챌린지를 만들어 보냄', r1.opts.status === 200 && typeof r1.challenge === 'string');
check('C21 등록 후 공개키 저장(검증 성공)', r1.verify?.status === 200);
check('등록: 같은 계정 재등록(설정 코드만) -> 403', (await register('owner', newAuthenticator(), 'y', { body: { setupCode: SETUP_CODE } })).opts.status === 403);
const r2 = await register('tester', tester, '시험 패스키', { body: { setupCode: SETUP_CODE } });
check('시험 계정 패스키 등록', r2.verify?.status === 200);
const r1b = await api('reg-options', { method: 'POST', body: { user: 'owner', setupCode: SETUP_CODE } });
check('C20 등록 챌린지가 요청마다 다름', r1.challenge !== r2.challenge);

// 3 로그인
const a = await login('owner', owner);
check('C27 로그인 챌린지 발급 + C29 서명 확인 성공 -> 토큰', a.verify.status === 200 && !!a.verify.data.token);
const bad = await login('owner', owner, { tamper: true });
check('C30 틀린 서명 -> 401', bad.verify.status === 401);
const replayRes = await api('login-verify', { method: 'POST', body: { user: 'owner', response: owner.get(a.challenge) } });
check('C31 이미 쓴 챌린지 재사용 -> 401', replayRes.status === 401);
const a2 = await login('owner', owner);
check('C28 로그인 챌린지가 요청마다 다름', a.challenge !== a2.challenge);
const tok = a2.verify.data.token;
const tb = (await login('tester', tester)).verify.data.token;

// 4 비공개 자료와 계정 격리 (서버는 암호문만 받는다)
check('Vault Key 감싼 값 저장 PUT', (await api('vault', { method: 'PUT', token: tok, body: { credentialId: owner.id, ...randCt() } })).status === 200);
check('남의 패스키로 PUT -> 404', (await api('vault', { method: 'PUT', token: tok, body: { credentialId: tester.id, ...randCt() } })).status === 404);
const ownerNote = [];
for (let i = 0; i < 3; i++) ownerNote.push((await api('vault', { method: 'POST', token: tok, body: randCt() })).data.id);
const testerNote = [];
for (let i = 0; i < 3; i++) testerNote.push((await api('vault', { method: 'POST', token: tb, body: randCt() })).data.id);
const vo = (await api('vault', { token: tok })).data, vt = (await api('vault', { token: tb })).data;
check('C36 계정 두 개, 각자 자료 3건', vo.notes.length === 3 && vt.notes.length === 3);
check('C37/38 서로의 자료가 섞이지 않음', !vo.notes.some((n) => testerNote.includes(n.id)) && !vt.notes.some((n) => ownerNote.includes(n.id)));
const attack = await api('vault', { token: tok, query: { user: 'tester' } });
check('C40 요청에 다른 계정을 적어도 본인 자료만 반환', attack.status === 200 && attack.data.notes.length === 3 && !attack.data.notes.some((n) => testerNote.includes(n.id)));
const del = await api('vault', { method: 'DELETE', token: tok, query: { id: testerNote[0] } });
const vt2 = (await api('vault', { token: tb })).data;
check('C39 남의 메모 삭제 시도 후에도 건수 동일(3건)', vt2.notes.length === 3, `delete status ${del.status}`);

// 5 로그아웃 후 거절
check('로그아웃', (await api('logout', { method: 'POST', token: tok })).status === 200);
check('C33 로그아웃한 뒤 같은 토큰 -> 401', (await api('vault', { token: tok })).status === 401);

// 6 패스키 복수 등록, 삭제, 마지막 삭제 방지
const tok2 = (await login('owner', owner)).verify.data.token;
const add = await register('owner', owner2, '두 번째 패스키', { token: tok2 });
check('C42 로그인한 상태에서 패스키 추가', add.verify?.status === 200);
const list = (await api('passkeys', { token: tok2 })).data.passkeys;
check('C43 패스키 목록에 이름·등록일', list.length === 2 && list.every((p) => p.name && p.created_at));
check('C44 하나 삭제', (await api('passkeys', { method: 'DELETE', token: tok2, query: { id: owner.id } })).status === 200);
check('C45 삭제한 패스키로 로그인 불가', (await login('owner', owner)).verify.status !== 200);
const tok3 = (await login('owner', owner2)).verify.data.token;
check('C44 남은 패스키로 로그인', !!tok3);
check('C46 마지막 패스키 삭제 방지 -> 409', (await api('passkeys', { method: 'DELETE', token: tok3, query: { id: owner2.id } })).status === 409);

console.log(log.join('\n'));
console.log(fails ? `\n${fails} FAILED` : '\nALL PASSED');

if (process.env.DATABASE_URL) { // 테스트 데이터 정리
  const sql = neon(process.env.DATABASE_URL);
  await sql`truncate table notes, wrapped_keys, sessions, challenges, credentials, users cascade`;
  console.log('cleanup: tables truncated');
}
process.exit(fails ? 1 : 0);
