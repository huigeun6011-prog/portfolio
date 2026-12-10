import { once } from 'node:events';
import { readdir } from 'node:fs/promises';
import { createServer } from 'node:http';

const apiDir = new URL('../api/', import.meta.url);
let started = false;

export async function startServer({ port, env }) {
  if (started) throw new Error('API 모듈은 프로세스당 한 번만 초기화할 수 있습니다.');
  for (const key of ['DATABASE_URL', 'RP_ID', 'SETUP_CODE']) {
    if (typeof env[key] !== 'string' || !env[key]) throw new Error(`서버 설정에 ${key} 값이 필요합니다.`);
  }

  const routes = new Map();
  const active = new Set();
  let ready = false;
  const server = createServer((req, res) => {
    const task = handle(req, res);
    active.add(task);
    void task.then(() => active.delete(task), () => active.delete(task));
  });

  async function handle(req, res) {
    res.status = (status) => {
      res.statusCode = status;
      return res;
    };
    res.json = (value) => {
      if (res.writableEnded) return res;
      res.setHeader('content-type', 'application/json; charset=utf-8');
      res.end(JSON.stringify(value));
      return res;
    };

    try {
      if (!ready) return res.status(503).json({ error: 'starting' });
      const url = new URL(req.url, 'http://localhost');
      const handler = routes.get(url.pathname);
      if (!handler) return res.status(404).json({ error: 'not_found' });
      req.query = Object.fromEntries(url.searchParams);

      try {
        const chunks = [];
        for await (const chunk of req) chunks.push(chunk);
        if (chunks.length) req.body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      } catch {
        return res.status(400).json({ error: 'invalid_json' });
      }
      await handler(req, res);
    } catch {
      if (!res.writableEnded) res.status(500).json({ error: 'server_error' });
    }
  }

  const close = async () => {
    await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
    await Promise.allSettled(active);
  };

  started = true;
  try {
    server.listen(port, 'localhost');
    await once(server, 'listening');
    const baseUrl = `http://localhost:${server.address().port}`;
    // 포트가 0이면 운영체제가 배정한 포트로 기본 origin을 정한다.
    Object.assign(process.env, {
      DATABASE_URL: env.DATABASE_URL,
      RP_ID: env.RP_ID,
      ORIGIN: env.ORIGIN ?? baseUrl,
      SETUP_CODE: env.SETUP_CODE,
    });
    const files = (await readdir(apiDir)).filter((file) => !file.startsWith('_') && file.endsWith('.js'));
    for (const file of files) {
      const { default: handler } = await import(new URL(file, apiDir));
      routes.set(`/api/${file.slice(0, -3)}`, handler);
    }
    ready = true;
    return { baseUrl, close };
  } catch (error) {
    if (server.listening) await close();
    throw error;
  }
}
