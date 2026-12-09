-- 서버/DB에는 암호문과 공개키만 저장한다. 평문 메모와 복호화 키는 저장하지 않는다.
create table if not exists users (
  id text primary key,
  created_at timestamptz not null default now()
);

create table if not exists credentials (
  id text primary key,                 -- 패스키 자격 증명 ID (공개 메타데이터)
  user_id text not null references users(id) on delete cascade,
  public_key text not null,            -- 공개키 (base64url). 개인키는 서버에 오지 않는다
  counter bigint not null default 0,
  transports text,
  name text not null,
  created_at timestamptz not null default now()
);

create table if not exists challenges (
  challenge text primary key,
  user_id text not null,
  kind text not null,                  -- 'reg' | 'auth'
  expires_at timestamptz not null,
  used boolean not null default false  -- 한 번 쓰면 재사용 거절
);

create table if not exists sessions (
  token_hash text primary key,         -- 토큰 자체가 아니라 SHA-256 해시만 저장
  user_id text not null references users(id) on delete cascade,
  credential_id text not null,
  expires_at timestamptz not null,
  revoked boolean not null default false
);

-- 패스키마다 PRF 출력이 다르므로, Vault Key를 패스키별로 감싸서(암호문) 저장한다.
create table if not exists wrapped_keys (
  credential_id text primary key references credentials(id) on delete cascade,
  user_id text not null,
  iv text not null,
  data text not null
);

create table if not exists notes (
  id uuid primary key default gen_random_uuid(),
  user_id text not null references users(id) on delete cascade,
  iv text not null,
  data text not null,                  -- AES-GCM 암호문 (base64url)
  created_at timestamptz not null default now()
);
