import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { request } from 'node:http';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { neon } from '@neondatabase/serverless';
import { decodeAttestationObject, decodeCredentialPublicKey, parseAuthenticatorData } from '@simplewebauthn/server/helpers';
import { b64u, newAuthenticator } from './soft-authenticator.mjs';
import { startServer } from './serve-local.mjs';

const root = new URL('../../', import.meta.url);
const envPath = new URL('backend/.env.demo', root);
const defaultOutput = fileURLToPath(new URL('./out/evidence.md', import.meta.url));
const occupied = `select 1 from users union all select 1 from credentials union all
  select 1 from notes union all select 1 from wrapped_keys union all
  select 1 from sessions union all select 1 from challenges`;
const randomValue = (size) => b64u(randomBytes(size));
const blob = () => ({ iv: randomValue(12), data: randomValue(108) });
const allowed = (result) => result.status === 200;
const rejected = (result) => result.status === 401 && result.data?.error === 'unauthorized';
const maskedToken = (value) => `Bearer <masked:${value.slice(0, 4)}…>`;

class DemoError extends Error {}

function requireResult(condition, message) {
  if (!condition) throw new DemoError(message);
}

async function readDemoUrl() {
  let contents;
  try {
    contents = await readFile(envPath, 'utf8');
  } catch {
    throw new DemoError('backend/.env.demo를 읽을 수 없습니다. 격리된 Neon 브랜치의 접속 파일이 필요합니다.');
  }
  const entries = [...contents.matchAll(/^\s*DATABASE_URL[ \t]*=[ \t]*(.+)$/gm)];
  requireResult(entries.length === 1, 'backend/.env.demo에 DATABASE_URL을 한 줄로 지정하세요.');
  const value = entries[0][1].trim().replace(/^(['"])(.*)\1$/, '$2');
  const url = URL.parse(value);
  requireResult(url && ['postgres:', 'postgresql:'].includes(url.protocol) && url.hostname.endsWith('.neon.tech'),
    'backend/.env.demo의 DATABASE_URL에 유효한 Neon 접속 문자열이 필요합니다.');
  return value;
}

function send(baseUrl, path, method, body, token) {
  return new Promise((resolveResponse, rejectResponse) => {
    const payload = body === undefined ? undefined : JSON.stringify(body);
    const headers = {};
    if (payload !== undefined) {
      headers['content-type'] = 'application/json';
      headers['content-length'] = Buffer.byteLength(payload);
    }
    if (token) headers.authorization = `Bearer ${token}`;
    const req = request(new URL(path, baseUrl), { method, headers }, async (res) => {
      try {
        const chunks = [];
        for await (const chunk of res) chunks.push(chunk);
        const text = Buffer.concat(chunks).toString('utf8');
        resolveResponse({ status: res.statusCode, data: JSON.parse(text) });
      } catch {
        resolveResponse({ status: res.statusCode, data: { evidenceError: 'JSON 응답을 읽을 수 없습니다.' } });
      }
    });
    req.once('error', rejectResponse);
    req.setTimeout(60_000, () => req.destroy(new Error('HTTP 요청 시간 초과')));
    req.end(payload);
  });
}

function redact(value, key = '') {
  if (typeof value === 'string') {
    if (key === 'setupCode') return '<masked>';
    if (key === 'token') return maskedToken(value);
    if (key !== 'challenge' && value.length > 100 && /^[A-Za-z0-9_-]+$/.test(value)) {
      return `${value.slice(0, 24)}…(${value.length} chars)`;
    }
    return value;
  }
  if (Array.isArray(value)) return value.map((item) => redact(item, key));
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([name, item]) => [name, redact(item, name)]));
  }
  return value;
}

const json = (value) => JSON.stringify(value, null, 2);
const fenced = (lang, content) => `\`\`\`${lang}\n${content}\n\`\`\``;

function noteIds(result) {
  return Array.isArray(result.data?.notes) ? result.data.notes.map((note) => note.id).sort() : [];
}

function containsOnly(result, ids) {
  return allowed(result) && ids.length === 3 && new Set(ids).size === 3 && json(noteIds(result)) === json([...ids].sort());
}

function assertPublicRegistration(body, challenge, origin) {
  // 전송 필드와 CBOR 공개키의 구성 요소를 확인한다.
  assert.deepEqual(Object.keys(body).sort(), body.setupCode === undefined
    ? ['name', 'response', 'user'] : ['name', 'response', 'setupCode', 'user']);
  const { response } = body;
  assert.deepEqual(Object.keys(response).sort(), ['clientExtensionResults', 'id', 'rawId', 'response', 'type']);
  assert.deepEqual(response.clientExtensionResults, {});
  assert.match(response.id, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(response.id, response.rawId);
  assert.equal(response.type, 'public-key');
  assert.deepEqual(Object.keys(response.response).sort(), ['attestationObject', 'clientDataJSON']);
  const { attestationObject, clientDataJSON } = response.response;
  const attestation = decodeAttestationObject(Buffer.from(attestationObject, 'base64url'));
  assert.deepEqual([...attestation.keys()].sort(), ['attStmt', 'authData', 'fmt']);
  assert.equal(attestation.get('fmt'), 'none');
  assert.deepEqual(attestation.get('attStmt'), new Map());
  const parsed = parseAuthenticatorData(attestation.get('authData'));
  assert.equal(parsed.flags.ed, false);
  assert.equal(b64u(parsed.credentialID), response.id);
  const key = decodeCredentialPublicKey(parsed.credentialPublicKey);
  assert.deepEqual([...key.keys()].sort((a, b) => a - b), [-3, -2, -1, 1, 3]);
  assert.deepEqual([key.get(1), key.get(3), key.get(-1)], [2, -7, 1]);
  assert.equal(key.get(-2).length, 32);
  assert.equal(key.get(-3).length, 32);
  const decoded = JSON.parse(Buffer.from(clientDataJSON, 'base64url').toString('utf8'));
  assert.deepEqual(decoded, { type: 'webauthn.create', challenge, origin, crossOrigin: false });
  return { decoded, publicKey: b64u(parsed.credentialPublicKey) };
}

async function sourceLocations() {
  const targets = [
    ['backend/api/_lib.js', /export async function requireSession\(/],
    ['backend/api/vault.js', /where id = \$\{[^}]+\} and user_id = \$\{userId\}/],
    ['backend/api/passkeys.js', /where id = \$\{[^}]+\} and user_id = \$\{userId\}/],
  ];
  return Promise.all(targets.map(async ([file, pattern]) => {
    const lines = (await readFile(new URL(file, root), 'utf8')).split(/\r?\n/);
    return lines.flatMap((line, index) => pattern.test(line) ? [`${file}:${index + 1}`] : []);
  }));
}

async function runEvidence(baseUrl, sql, setupCode) {
  const rpSettings = { rpId: 'localhost', origin: baseUrl };
  const owner = newAuthenticator(rpSettings);
  const owner2 = newAuthenticator(rpSettings);
  const tester = newAuthenticator(rpSettings);
  const sections = [];
  let section;

  async function scenario(title, criteria, description, run) {
    section = { title, criteria, description, entries: [], checks: {} };
    sections.push(section);
    try {
      await run();
    } catch (error) {
      section.entries.push(error instanceof DemoError ? error.message : '이 시나리오를 완료하지 못했습니다.');
    }
  }

  async function api(name, { method = 'GET', body, token, query, decoded } = {}) {
    const path = `/api/${name}${query ? `?${new URLSearchParams(query)}` : ''}`;
    let result;
    try {
      result = await send(baseUrl, path, method, body, token);
    } catch {
      result = { status: 0, data: { evidenceError: 'HTTP 응답을 받지 못했습니다.' } };
    }
    const lines = [`${method} ${path}`];
    if (token) lines.push(`Authorization: ${maskedToken(token)}`);
    if (body !== undefined) lines.push('Content-Type: application/json');
    lines.push('', body === undefined ? '(본문 없음)' : json(redact(body)), '');
    lines.push(result.status ? `HTTP ${result.status}` : 'HTTP 응답 없음', '', json(redact(result.data)));
    result.evidence = fenced('http', lines.join('\n'));
    if (decoded) result.evidence += `\n\nclientDataJSON 디코딩\n\n${fenced('json', json(decoded))}`;
    section.entries.push(result.evidence);
    return result;
  }

  function check(id, result) {
    section.checks[id] = Boolean(result);
  }

  const registrationOptions = (user, name, access) => api('reg-options', {
    method: 'POST', token: access.token, body: { user, name, ...access.body },
  });
  const challengeFrom = (result) => allowed(result) && typeof result.data?.challenge === 'string' && result.data.challenge;

  async function register(user, auth, name, access, options = undefined) {
    const opts = options ?? await registrationOptions(user, name, access);
    const challenge = challengeFrom(opts);
    requireResult(challenge, `${user} 등록 챌린지를 받지 못했습니다.`);
    const body = { user, name, response: auth.create(challenge), ...access.body };
    const { decoded, publicKey } = assertPublicRegistration(body, challenge, baseUrl);
    const verify = await api('reg-verify', { method: 'POST', body, token: access.token, decoded });
    return { verify, publicKey };
  }

  function verifyLogin(user, response) {
    const decoded = JSON.parse(Buffer.from(response.response.clientDataJSON, 'base64url').toString('utf8'));
    return api('login-verify', { method: 'POST', body: { user, response }, decoded });
  }

  async function login(user, auth, options) {
    const opts = await api('login-options', { method: 'POST', body: { user } });
    const challenge = challengeFrom(opts);
    requireResult(challenge, `${user} 로그인 챌린지를 받지 못했습니다.`);
    const verify = await verifyLogin(user, auth.get(challenge, options));
    return { challenge, verify };
  }

  function receivedToken(result, user, auth) {
    const data = result.data;
    return allowed(result) && data?.user === user && data.credentialId === auth.id &&
      typeof data.token === 'string' && /^[A-Za-z0-9_-]{20,}$/.test(data.token) ? data.token : undefined;
  }

  const initial = { body: { setupCode } };
  const ownerName = '첫 번째 패스키';
  const owner2Name = '두 번째 패스키';
  let unauthVault, ownerLogin, replay, ownerVault, crossVault, wrongPasskey, remainingLogin, deletedLogin;

  await scenario('A. 로그인 없이 접근', ['C15', 'C16', 'C17'],
    '로그인 없이 비공개 자료와 패스키 목록을 서버에 요청해 응답을 확인한다. C15의 증거 범위는 자료 API 응답이다.', async () => {
      unauthVault = await api('vault');
      const unauthPasskeys = await api('passkeys');
      check('C15', rejected(unauthVault) && !('notes' in unauthVault.data));
      check('C16', rejected(unauthVault));
      check('C17', rejected(unauthVault) && rejected(unauthPasskeys));
    });

  await scenario('B. 등록과 공개키', ['C19', 'C20', 'C21', 'C22', 'C23'],
    'owner에 대해 등록 옵션을 두 번 요청하고 공개키 저장을 확인한다. 설정 코드가 틀리거나 빠진 최초 등록 요청도 확인한다.', async () => {
      const wrongCode = await registrationOptions('owner', ownerName, { body: { setupCode: 'wrong' } });
      const missingCode = await registrationOptions('owner', ownerName, {});
      section.checks['최초 등록 설정 코드 검사'] = rejected(wrongCode) && rejected(missingCode);

      const first = await registrationOptions('owner', ownerName, initial);
      const second = await registrationOptions('owner', ownerName, initial);
      const challenge = challengeFrom(first);
      const nextChallenge = challengeFrom(second);
      check('C20', challenge && nextChallenge && challenge !== nextChallenge);
      requireResult(challenge, 'owner 등록 챌린지를 받지 못했습니다.');
      const [pending] = await sql`select challenge, used from challenges
        where challenge = ${challenge} and user_id = 'owner' and kind = 'reg'`;
      section.entries.push(`등록 검증 전 챌린지 DB 조회\n\n${fenced('json', json(pending ?? null))}`);
      check('C19', pending?.challenge === challenge && pending.used === false);

      const registration = await register('owner', owner, ownerName, initial, first);
      check('C23', allowed(registration.verify));
      const rows = await sql`select id, name, public_key from credentials`;
      // 데모가 생성해 확인한 공개키 행만 기록한다.
      const row = rows.find((item) => item.id === owner.id && item.public_key === registration.publicKey);
      section.entries.push(`\`SELECT id, name, public_key FROM credentials\`\n\n${fenced('json', json(row ?? null))}\n\nthis is a public key, not a password`);
      check('C21', allowed(registration.verify) && registration.verify.data.credentialId === owner.id && row?.name === ownerName);
      check('C22', row?.name === ownerName);
    });

  await scenario('C. 로그인, 재사용, 로그아웃', ['C27', 'C28', 'C29', 'C30', 'C31', 'C32', 'C33'],
    '서버가 발급한 챌린지로 정상 서명과 변조 서명을 각각 검증한다. 로그인 뒤에는 Authorization 헤더의 Bearer 세션 토큰으로 사용자를 식별한다.', async () => {
      const first = await api('login-options', { method: 'POST', body: { user: 'owner' } });
      const second = await api('login-options', { method: 'POST', body: { user: 'owner' } });
      const challenge = challengeFrom(first);
      const badChallenge = challengeFrom(second);
      check('C27', challenge && badChallenge);
      check('C28', challenge && badChallenge && challenge !== badChallenge);
      requireResult(challenge && badChallenge, '정상 서명과 변조 서명에 쓸 로그인 챌린지가 필요합니다.');
      ownerLogin = await verifyLogin('owner', owner.get(challenge));
      const bad = await verifyLogin('owner', owner.get(badChallenge, { tamper: true }));
      const token = receivedToken(ownerLogin, 'owner', owner);
      check('C29', token && rejected(bad));
      check('C30', token && rejected(bad));
      replay = await verifyLogin('owner', owner.get(challenge));
      check('C31', token && rejected(replay));
      requireResult(token, 'owner 세션 토큰이 발급되지 않았습니다.');
      const opened = await api('vault', { token });
      const logout = await api('logout', { method: 'POST', token });
      const afterLogout = await api('vault', { token });
      check('C32', allowed(opened) && Array.isArray(opened.data?.notes));
      check('C33', allowed(opened) && allowed(logout) && logout.data?.ok === true && rejected(afterLogout));
    });

  await scenario('D. 계정 간 자료 격리', ['C36', 'C37', 'C38', 'C39', 'C40', 'C41'],
    '각 계정에 암호문 형식의 무작위 데이터와 감싼 Vault Key 형식의 값을 저장한다. 교차 조회는 요청자 자료만 반환하고, 교차 메모 삭제는 HTTP 200으로 응답하더라도 대상 메모가 남아 있는지 확인한다.', async () => {
      const testerRegistration = await register('tester', tester, '시험 패스키', initial);
      requireResult(allowed(testerRegistration.verify), 'tester 패스키 등록에 실패했습니다.');
      const ownerSession = await login('owner', owner);
      const testerSession = await login('tester', tester);
      const ownerToken = receivedToken(ownerSession.verify, 'owner', owner);
      const testerToken = receivedToken(testerSession.verify, 'tester', tester);
      requireResult(ownerToken && testerToken, '두 계정의 세션 토큰이 필요합니다.');

      async function seed(token, credentialId) {
        const wrapped = blob();
        const put = await api('vault', { method: 'PUT', token, body: { credentialId, ...wrapped } });
        const ids = [];
        for (let index = 0; index < 3; index++) {
          const created = await api('vault', { method: 'POST', token, body: blob() });
          if (allowed(created) && typeof created.data?.id === 'string') ids.push(created.data.id);
        }
        requireResult(ids.length === 3, '계정마다 메모가 세 건씩 필요합니다.');
        const opened = await api('vault', { token });
        return { token, credentialId, ids, opened, wrappedSaved: allowed(put) && put.data?.ok === true &&
          opened.data?.wrapped?.iv === wrapped.iv && opened.data?.wrapped?.data === wrapped.data && opened.data?.wrappedCount === 1 };
      }

      const a = await seed(ownerToken, owner.id);
      const b = await seed(testerToken, tester.id);
      ownerVault = a.opened;
      check('C36', a.wrappedSaved && b.wrappedSaved && containsOnly(a.opened, a.ids) && containsOnly(b.opened, b.ids) &&
        a.ids.every((id) => !b.ids.includes(id)));

      async function crossAccess(account, caller, targetName, target) {
        section.entries.push(`**${account} → ${targetName}**`);
        const before = await api('vault', { token: target.token });
        const id = target.ids[0];
        const query = { user: targetName, id };
        const read = await api('vault', { token: caller.token, query, body: { user: targetName } });
        const del = await api('vault', { method: 'DELETE', token: caller.token, query, body: { user: targetName } });
        const after = await api('vault', { token: target.token });
        const wrap = await api('vault', { method: 'PUT', token: caller.token, body: { credentialId: target.credentialId, ...blob() } });
        const passkey = await api('passkeys', { method: 'DELETE', token: caller.token, query: { id: target.credentialId } });
        section.entries.push(`${targetName} 메모 건수 (시도 전 → 후) ${noteIds(before).length} → ${noteIds(after).length}`);
        const intact = containsOnly(before, target.ids) && containsOnly(after, target.ids);
        const ownOnly = containsOnly(read, caller.ids) && read.data.wrapped?.iv === caller.opened.data?.wrapped?.iv &&
          read.data.wrapped?.data === caller.opened.data?.wrapped?.data && !noteIds(read).some((note) => target.ids.includes(note));
        return { read, ownOnly, intact, isolated: ownOnly && allowed(del) && del.data?.ok === true && intact &&
          wrap.status === 404 && wrap.data?.error === 'not_found' && passkey.status === 404 && passkey.data?.error === 'not_found' };
      }

      const ab = await crossAccess('owner', a, 'tester', b);
      const ba = await crossAccess('tester', b, 'owner', a);
      crossVault = ba;
      wrongPasskey = (await login('owner', tester)).verify;
      check('C37', ab.isolated);
      check('C38', ba.isolated);
      check('C39', ab.intact && ba.intact);
      check('C40', ab.ownOnly);
      const locations = await sourceLocations();
      section.entries.push(`세션 검증, Vault 소유권 조건, 패스키 소유권 조건\n\n${fenced('text', locations.flat().join('\n'))}`);
      check('C41', locations.every((matches) => matches.length > 0));
    });

  await scenario('E. 패스키 추가와 삭제', ['C42', 'C43', 'C44', 'C45', 'C46'],
    'owner가 로그인한 상태에서 패스키를 추가하고, 하나를 삭제한 뒤 두 패스키로 각각 로그인을 시도한다. 마지막 패스키는 삭제할 수 없도록 설계되어 409 last_passkey를 반환한다.', async () => {
      const first = await login('owner', owner);
      const token = receivedToken(first.verify, 'owner', owner);
      requireResult(token, '패스키 추가에 필요한 owner 세션이 없습니다.');
      const added = await register('owner', owner2, owner2Name, { token });
      const list = await api('passkeys', { token });
      const passkeys = list.data?.passkeys;
      const pair = allowed(list) && Array.isArray(passkeys) && passkeys.length === 2 &&
        passkeys.some((key) => key.id === owner.id && key.name === ownerName) &&
        passkeys.some((key) => key.id === owner2.id && key.name === owner2Name);
      check('C42', allowed(added.verify) && added.verify.data?.credentialId === owner2.id && pair);
      check('C43', pair && passkeys.every((key) => typeof key.created_at === 'string' && Number.isFinite(Date.parse(key.created_at))));

      const del = await api('passkeys', { method: 'DELETE', token, query: { id: owner.id } });
      remainingLogin = await login('owner', owner2);
      deletedLogin = await login('owner', owner);
      const remainingToken = receivedToken(remainingLogin.verify, 'owner', owner2);
      const deleted = allowed(del) && del.data?.ok === true;
      check('C44', deleted && remainingToken);
      check('C45', deleted && rejected(deletedLogin.verify));
      requireResult(remainingToken, '남은 패스키로 세션을 발급받지 못했습니다.');
      const last = await api('passkeys', { method: 'DELETE', token: remainingToken, query: { id: owner2.id } });
      const remaining = await api('passkeys', { token: remainingToken });
      check('C46', last.status === 409 && last.data?.error === 'last_passkey' && allowed(remaining) &&
        remaining.data?.passkeys?.length === 1 && remaining.data.passkeys[0].id === owner2.id);
    });

  await scenario('F. 성공과 거절 비교', ['C50'],
    '앞에서 기록한 교환을 항목별로 짝지어 정상 요청과 거절 요청을 비교한다. 다른 계정의 세션을 쓴 조회에서는 대상 계정의 메모가 응답에 포함되지 않아야 한다.', async () => {
      function compare(label, success, denied, pass) {
        section.entries.push(`### ${label}`, '**성공 요청**', success?.evidence ?? '기록 없음',
          '**거절 요청**', denied?.evidence ?? '기록 없음', pass ? '**PASS**' : '**FAIL**');
        return Boolean(pass);
      }
      const openedOwner = ownerVault && allowed(ownerVault) && noteIds(ownerVault).length === 3;
      const checks = [
        compare('1. 로그인 없이 열기', ownerVault, unauthVault, openedOwner && unauthVault && rejected(unauthVault)),
        compare('2. 다른 계정의 패스키로 발급받은 세션으로 열기', ownerVault, crossVault?.read,
          openedOwner && crossVault?.ownOnly && wrongPasskey && rejected(wrongPasskey)),
        compare('3. 사용한 챌린지 재사용', ownerLogin, replay,
          ownerLogin && receivedToken(ownerLogin, 'owner', owner) && replay && rejected(replay)),
        compare('4. 패스키 삭제 후 로그인', remainingLogin?.verify, deletedLogin?.verify,
          remainingLogin && receivedToken(remainingLogin.verify, 'owner', owner2) && deletedLogin && rejected(deletedLogin.verify)),
      ];
      check('C50', checks.every(Boolean));
    });

  return sections;
}

function renderReport(sections) {
  const results = [];
  const lines = ['# 패스키 Vault 시연 기록',
    '로컬 API와 소프트웨어 인증기로 수집한 HTTP 기록이다. 화면 표시나 브라우저의 PRF 경로는 이 기록의 검증 범위 밖이다.'];
  let passed = true;
  for (const { title, criteria, description, entries, checks } of sections) {
    const statuses = { ...Object.fromEntries(criteria.map((id) => [id, false])), ...checks };
    const ok = Object.values(statuses).every(Boolean);
    passed &&= ok;
    const verdict = Object.entries(statuses).map(([id, pass]) => `${id} ${pass ? 'PASS' : 'FAIL'}`).join(' · ');
    lines.push(`## ${title} (${criteria.join(', ')})`, description, ...entries, `**${ok ? 'PASS' : 'FAIL'}** · ${verdict}`);
    results.push(...criteria.map((id) => `| ${id} | ${statuses[id] ? 'PASS' : 'FAIL'} |`));
  }
  lines.push('## 기준별 결과', ['| 기준 ID | 결과 |', '| --- | --- |', ...results].join('\n'));
  return { markdown: `${lines.join('\n\n')}\n`, passed };
}

async function main() {
  const databaseUrl = await readDemoUrl();
  const output = resolve(process.argv[2] ?? defaultOutput);
  const setupCode = randomValue(32);
  let sql, guard;
  try {
    sql = neon(databaseUrl);
    [guard] = await sql.query(`select exists (${occupied}) as occupied`);
  } catch {
    throw new DemoError('데모 DB 연결 또는 빈 테이블 확인에 실패했습니다. DB와 초기 스키마를 확인하세요.');
  }
  requireResult(guard?.occupied === false, '데모 테이블 중 하나 이상에 데이터가 있어 중단했습니다.');

  let server, claimed = false, report, cleanupFailed = false;
  const originalError = console.error;
  // 핸들러 내부 예외에서 접속 정보가 콘솔에 노출되지 않게 한다.
  console.error = () => originalError('로컬 API가 내부 오류를 반환했습니다.');
  try {
    // 동시에 시작한 데모 중 하나만 빈 DB를 사용할 수 있다.
    const claim = await sql.query(`insert into challenges (challenge, user_id, kind, expires_at)
      select ':demo-lock:', 'owner', 'demo', 'infinity'::timestamptz
      where not exists (${occupied}) on conflict (challenge) do nothing returning challenge`);
    requireResult(claim.length === 1, '빈 테이블 확인 뒤 데이터가 생겨 데모를 중단했습니다.');
    claimed = true;
    server = await startServer({ port: 0, env: { DATABASE_URL: databaseUrl, RP_ID: 'localhost', SETUP_CODE: setupCode } });
    report = renderReport(await runEvidence(server.baseUrl, sql, setupCode));
  } finally {
    try {
      await server?.close();
    } finally {
      try {
        if (claimed) await sql`truncate table notes, wrapped_keys, sessions, challenges, credentials, users`;
      } catch {
        cleanupFailed = true;
      } finally {
        console.error = originalError;
        if (cleanupFailed) console.error('데모 테이블 정리에 실패했습니다. 데모 브랜치 상태를 확인하세요.');
      }
    }
  }

  try {
    await mkdir(dirname(output), { recursive: true });
    await writeFile(output, report.markdown, { encoding: 'utf8', flag: 'wx' });
  } catch {
    throw new DemoError('보고서를 저장할 수 없습니다. 존재하지 않는 출력 파일 경로를 지정하세요.');
  }
  console.log(`증거 보고서 저장 완료 (${report.passed ? 'PASS' : 'FAIL'}).`);
  if (!report.passed || cleanupFailed) process.exitCode = 1;
}

try {
  await main();
} catch (error) {
  console.error(error instanceof DemoError ? error.message : '데모 실행 중 오류가 발생했습니다.');
  process.exitCode = 1;
}
