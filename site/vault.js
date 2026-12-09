'use strict';
// 암호화와 복호화는 이 파일(브라우저)에서만 한다. 서버로 가는 값은 암호문과 공개 메타데이터뿐이다.
const { startRegistration, startAuthentication } = SimpleWebAuthnBrowser;
const $ = (id) => document.getElementById(id);
const enc = new TextEncoder(), dec = new TextDecoder();

let token = null, vaultKey = null, user = null, credentialId = null; // 메모리에만 둔다(새로고침하면 다시 로그인)

const toB64u = (buf) => {
  let s = ''; for (const b of new Uint8Array(buf)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};
const fromB64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));

function say(text, kind) { const m = $('msg'); m.textContent = text; m.className = 'vault-msg ' + (kind || ''); }

async function api(path, { method = 'GET', body, query } = {}) {
  const res = await fetch('/api/' + path + (query ? '?' + new URLSearchParams(query) : ''), {
    method,
    headers: { ...(body ? { 'content-type': 'application/json' } : {}), ...(token ? { authorization: 'Bearer ' + token } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) { const e = new Error(data.error || 'error'); e.status = res.status; throw e; }
  return data;
}

// ---- 키: 패스키 PRF 출력 -> HKDF -> 감싸기 키(KEK). Vault Key는 무작위이고 패스키마다 감싸서 저장한다.
async function prfSalt() { return new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode('portfolio-vault-v1/prf'))); }
async function kekFrom(prfBytes) {
  const base = await crypto.subtle.importKey('raw', prfBytes, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: enc.encode('portfolio-vault-v1/wrap') },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function seal(key, bytes) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, bytes);
  return { iv: toB64u(iv), data: toB64u(ct) };
}
async function open(key, { iv, data }) {
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64u(iv) }, key, fromB64u(data)));
}
async function wrapVaultKeyFor(prfBytes, targetCredentialId) {
  const raw = await crypto.subtle.exportKey('raw', vaultKey);
  const w = await seal(await kekFrom(prfBytes), raw);
  await api('vault', { method: 'PUT', body: { credentialId: targetCredentialId, ...w } });
}
const importVaultKey = (raw) => crypto.subtle.importKey('raw', raw, 'AES-GCM', true, ['encrypt', 'decrypt']);

// 패스키 인증 + PRF 출력 받기. PRF 출력은 서버로 보내지 않는다.
async function authenticate(userId) {
  const optionsJSON = await api('login-options', { method: 'POST', body: { user: userId } });
  optionsJSON.extensions = { prf: { eval: { first: await prfSalt() } } };
  const response = await startAuthentication({ optionsJSON });
  const prf = response.clientExtensionResults?.prf?.results?.first;
  delete response.clientExtensionResults;
  if (!prf) throw new Error('prf_unsupported');
  const out = await api('login-verify', { method: 'POST', body: { user: userId, response } });
  return { ...out, prf: new Uint8Array(prf) };
}

// ---- 화면 동작
async function login() {
  say('패스키로 인증하는 중…');
  const userId = $('user').value;
  const a = await authenticate(userId);
  token = a.token; user = a.user; credentialId = a.credentialId;
  const v = await api('vault');
  const kek = await kekFrom(a.prf);
  if (v.wrapped) {
    vaultKey = await importVaultKey(await open(kek, v.wrapped));
  } else if (v.wrappedCount === 0) {
    vaultKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
    await wrapVaultKeyFor(a.prf, credentialId);
  } else {
    await api('logout', { method: 'POST' }); token = null;
    throw new Error('not_enrolled');
  }
  await render();
  say('로그인했습니다.', 'ok');
}

async function render() {
  $('logged-out').hidden = true; $('logged-in').hidden = false;
  $('who').textContent = '로그인: ' + user;
  const v = await api('vault');
  const ul = $('notes'); ul.replaceChildren();
  for (const n of v.notes) {
    let note;
    try { note = parseNote(JSON.parse(dec.decode(await open(vaultKey, n)))); } catch { note = { title: '(복호화 실패)', body: '' }; }
    const li = document.createElement('li');
    const det = document.createElement('details'); det.className = 'note';
    const sum = document.createElement('summary'); sum.textContent = note.title;
    const body = document.createElement('div'); body.className = 'note-body'; body.textContent = note.body || '(내용 없음)';
    const meta = document.createElement('div'); meta.className = 'meta'; meta.textContent = new Date(n.created_at).toLocaleString('ko-KR');
    det.append(sum, body, meta);
    const actions = document.createElement('div'); actions.className = 'vault-row';
    const copy = document.createElement('button'); copy.type = 'button'; copy.className = 'btn btn-secondary'; copy.textContent = '내용 복사';
    copy.onclick = () => guard(async () => {
      await navigator.clipboard.writeText(note.body);
      copy.textContent = '복사됨'; setTimeout(() => { copy.textContent = '내용 복사'; }, 1500);
    });
    const del = document.createElement('button'); del.type = 'button'; del.className = 'btn btn-secondary'; del.textContent = '삭제';
    del.onclick = () => guard(async () => { await api('vault', { method: 'DELETE', query: { id: n.id } }); await render(); });
    actions.append(copy, del); li.append(det, actions); ul.append(li);
  }
  if (!v.notes.length) { const li = document.createElement('li'); li.textContent = '저장된 메모가 없습니다.'; ul.append(li); }

  const k = await api('passkeys');
  const pl = $('passkeys'); pl.replaceChildren();
  for (const pk of k.passkeys) {
    const li = document.createElement('li');
    const box = document.createElement('div');
    const name = document.createElement('div'); name.textContent = pk.name + (pk.id === k.current ? ' (현재 사용 중)' : '');
    const meta = document.createElement('div'); meta.className = 'meta'; meta.textContent = '등록일 ' + new Date(pk.created_at).toLocaleDateString('ko-KR');
    box.append(name, meta);
    const del = document.createElement('button'); del.type = 'button'; del.className = 'btn btn-secondary'; del.textContent = '삭제';
    del.onclick = () => guard(async () => { await api('passkeys', { method: 'DELETE', query: { id: pk.id } }); await render(); say('패스키를 삭제했습니다.', 'ok'); });
    li.append(box, del); pl.append(li);
  }
}

// 예전 형식({t})도 읽는다: 첫 줄을 제목으로 쓴다
function parseNote(o) {
  if (o.title !== undefined) return { title: o.title || '(제목 없음)', body: o.body || '' };
  const t = String(o.t ?? '');
  return { title: t.split('\n')[0].slice(0, 40) || '(제목 없음)', body: t };
}

async function addNote(title, body) {
  const w = await seal(vaultKey, enc.encode(JSON.stringify({ title, body })));
  await api('vault', { method: 'POST', body: w });
}

async function registerFirst() {
  const userId = $('user').value, setupCode = $('setup-code').value, name = $('first-name').value;
  say('패스키를 만드는 중…');
  const optionsJSON = await api('reg-options', { method: 'POST', body: { user: userId, setupCode, name } });
  optionsJSON.extensions = { prf: {} };
  const response = await startRegistration({ optionsJSON });
  await api('reg-verify', { method: 'POST', body: { user: userId, setupCode, name, response } });
  $('setup-code').value = '';
  say('패스키를 등록했습니다. 이제 "패스키로 로그인"을 눌러 주세요.', 'ok');
}

async function addPasskey() {
  const name = $('new-name').value;
  const optionsJSON = await api('reg-options', { method: 'POST', body: { name } });
  optionsJSON.extensions = { prf: {} };
  const response = await startRegistration({ optionsJSON });
  await api('reg-verify', { method: 'POST', body: { name, response } });
  // 새 패스키의 PRF 출력을 받아 Vault Key를 그 패스키용으로 감싼다(서버 검증 없는 로컬 확인, 출력은 서버로 가지 않음)
  const cred = await navigator.credentials.get({ publicKey: {
    challenge: crypto.getRandomValues(new Uint8Array(32)),
    allowCredentials: [{ type: 'public-key', id: fromB64u(response.id) }],
    userVerification: 'required',
    extensions: { prf: { eval: { first: await prfSalt() } } },
  } });
  const prf = cred.getClientExtensionResults().prf?.results?.first;
  if (!prf) throw new Error('prf_unsupported');
  await wrapVaultKeyFor(new Uint8Array(prf), response.id);
  await render();
  say('패스키를 추가했습니다.', 'ok');
}

async function logout() {
  try { await api('logout', { method: 'POST' }); } catch { /* 이미 만료됐어도 화면은 닫는다 */ }
  token = vaultKey = user = credentialId = null;
  $('logged-in').hidden = true; $('logged-out').hidden = false;
  say('로그아웃했습니다.', 'ok');
}

const ERR = {
  prf_unsupported: '이 패스키/브라우저는 PRF를 지원하지 않아 키를 만들 수 없습니다.',
  not_enrolled: '이 패스키에는 아직 Vault Key가 연결되지 않았습니다. 기존 패스키로 로그인해 "패스키 추가"를 하세요.',
  unauthorized: '인증에 실패했습니다.', already_registered: '이미 패스키가 등록된 계정입니다.',
  last_passkey: '마지막 패스키는 삭제할 수 없습니다(지우면 자료를 영영 열 수 없습니다).',
  no_passkey: '이 계정에는 등록된 패스키가 없습니다. "처음 설정"에서 먼저 등록하세요.',
};
async function guard(fn) {
  try { await fn(); } catch (e) {
    if (e.status === 401 && token) { token = vaultKey = null; $('logged-in').hidden = true; $('logged-out').hidden = false; }
    say(ERR[e.message] || (e.name === 'NotAllowedError' ? '패스키 인증이 취소되었습니다.' : '실패: ' + e.message), 'err');
  }
}

$('btn-login').onclick = () => guard(login);
$('btn-register').onclick = () => guard(registerFirst);
$('btn-logout').onclick = () => guard(logout);
$('btn-addkey').onclick = () => guard(addPasskey);
$('btn-add').onclick = () => guard(async () => {
  const title = $('note-title').value.trim(), body = $('note-body').value;
  if (!title && !body.trim()) return;
  await addNote(title, body); $('note-title').value = ''; $('note-body').value = ''; await render();
});
$('btn-seed').onclick = () => guard(async () => {
  const seeds = [
    ['[가상] 프로젝트 메모', '패스키 인증 구현 계획\n1) 등록 2) 로그인 3) 비공개 자료 조회'],
    ['[가상] 지원 목록', '예시 회사 A - 서류 제출\n예시 회사 B - 면접 대기'],
    ['[가상] 개인 회고', '이번 주에 배운 것: 챌린지는 한 번만 쓸 수 있다.'],
  ];
  for (const [t, b] of seeds) await addNote(t, b);
  await render();
});
