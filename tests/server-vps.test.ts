import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { request as httpRequest, type IncomingHttpHeaders } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, it } from 'node:test';
import { AuthStore } from '../src/auth-store.js';
import { BotPool } from '../src/bot-pool.js';
import { FilterStore } from '../src/filter-store.js';
import { MessageHub } from '../src/message-hub.js';
import { createLocalServer, type ServerOptions } from '../src/server.js';
import { SessionStore } from '../src/session-store.js';
import type { LoginCallbacks, LoginHandle, SavedSession, ZaloGateway } from '../src/types.js';

const tempDirs: string[] = [];
function createTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'tool-zalo-vps-'));
  tempDirs.push(dir);
  return dir;
}

class IdleGateway implements ZaloGateway {
  loginQr(_callbacks: LoginCallbacks): LoginHandle {
    return { result: new Promise(() => {}), cancel: () => {} };
  }
  restore(_session: SavedSession): LoginHandle {
    return { result: new Promise(() => {}), cancel: () => {} };
  }
}

interface RawResponse {
  status: number;
  headers: IncomingHttpHeaders;
  body: string;
}

function sendRawRequest(
  port: number,
  path: string,
  opts: { method?: string; headers?: Record<string, string>; body?: string; abortOnHeaders?: boolean } = {},
): Promise<RawResponse> {
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      {
        hostname: '127.0.0.1',
        port,
        path,
        method: opts.method ?? 'GET',
        headers: opts.headers,
      },
      (res) => {
        if (opts.abortOnHeaders) {
          const out: RawResponse = { status: res.statusCode ?? 0, headers: res.headers, body: '' };
          res.destroy();
          resolve(out);
          return;
        }
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      },
    );
    req.on('error', reject);
    if (opts.body) req.write(opts.body);
    req.end();
  });
}

async function startTestServer(options?: ServerOptions) {
  const dir = createTempDir();
  const auth = new AuthStore(dir);
  const store = new SessionStore(dir);
  const filters = new FilterStore(dir);
  const pool = new BotPool({ store, gateway: new IdleGateway() });
  const hub = new MessageHub(pool, filters);
  const server = createLocalServer(pool, auth, filters, hub, options);
  const bound = await server.listen('127.0.0.1', 0);
  return {
    port: bound.port,
    close: async () => {
      pool.shutdown();
      await server.close();
    },
  };
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('VPS hosting, security & SSE options', () => {
  it('blocks non-local Host by default and allows remote Host when allowRemote is true', async () => {
    const localOnly = await startTestServer();
    try {
      const blocked = await sendRawRequest(localOnly.port, '/health', {
        headers: { Host: '203.0.113.10:3000' },
      });
      assert.equal(blocked.status, 403);

      const okLocal = await sendRawRequest(localOnly.port, '/health', {
        headers: { Host: `127.0.0.1:${localOnly.port}` },
      });
      assert.equal(okLocal.status, 200);
    } finally {
      await localOnly.close();
    }

    const remote = await startTestServer({ allowRemote: true });
    try {
      const okIp = await sendRawRequest(remote.port, '/health', {
        headers: { Host: '203.0.113.10:3000' },
      });
      assert.equal(okIp.status, 200);

      // Opening the HTML page via an external link (e.g. from Zalo) is allowed...
      const navHome = await sendRawRequest(remote.port, '/', {
        headers: { Host: '203.0.113.10:3000', 'Sec-Fetch-Site': 'cross-site' },
      });
      assert.equal(navHome.status, 200);

      // ...while cross-site API requests remain blocked.
      const crossApi = await sendRawRequest(remote.port, '/api/auth/me', {
        headers: { Host: '203.0.113.10:3000', 'Sec-Fetch-Site': 'cross-site' },
      });
      assert.equal(crossApi.status, 403);
    } finally {
      await remote.close();
    }
  });

  it('enforces allowedHosts allowlist when configured', async () => {
    const srv = await startTestServer({ allowedHosts: ['zalo.example.com', '203.0.113.20:3000'] });
    try {
      const allowedDomain = await sendRawRequest(srv.port, '/health', {
        headers: { Host: 'zalo.example.com' },
      });
      assert.equal(allowedDomain.status, 200);

      const allowedIp = await sendRawRequest(srv.port, '/health', {
        headers: { Host: '203.0.113.20:3000' },
      });
      assert.equal(allowedIp.status, 200);

      const rejected = await sendRawRequest(srv.port, '/health', {
        headers: { Host: 'evil.example.com' },
      });
      assert.equal(rejected.status, 403);
    } finally {
      await srv.close();
    }
  });

  it('locks registration when allowRegister is false', async () => {
    const srv = await startTestServer({ allowRemote: true, allowRegister: false });
    try {
      const me = await sendRawRequest(srv.port, '/api/auth/me', {
        headers: { Host: '203.0.113.10:3000' },
      });
      assert.equal(me.status, 200);
      assert.deepEqual(JSON.parse(me.body), { user: null, allowRegister: false });

      const reg = await sendRawRequest(srv.port, '/api/auth/register', {
        method: 'POST',
        headers: { Host: '203.0.113.10:3000', 'Content-Type': 'application/json' },
        body: JSON.stringify({ phone: '0911111111', password: 'password123' }),
      });
      assert.equal(reg.status, 403);
    } finally {
      await srv.close();
    }
  });

  it('sets Secure cookie automatically behind HTTPS proxy, rate-limits auth, and disables SSE proxy buffering', async () => {
    const srv = await startTestServer({
      allowRemote: true,
      trustProxy: true,
      cookieSecure: 'auto',
      authRateLimitMax: 3,
      authRateLimitWindowMs: 60_000,
    });
    try {
      // Plain HTTP -> no Secure attribute on cookie
      const regHttp = await sendRawRequest(srv.port, '/api/auth/register', {
        method: 'POST',
        headers: {
          Host: 'zalo.example.com',
          'Content-Type': 'application/json',
          'X-Forwarded-For': '198.51.100.1',
        },
        body: JSON.stringify({ phone: '0988888888', password: 'password123', displayName: 'VPS User' }),
      });
      assert.equal(regHttp.status, 201);
      const httpCookie = String(regHttp.headers['set-cookie']?.[0] ?? '');
      assert.equal(httpCookie.includes('Secure'), false);

      // Behind HTTPS reverse proxy -> Secure attribute is automatically added
      const loginHttps = await sendRawRequest(srv.port, '/api/auth/login', {
        method: 'POST',
        headers: {
          Host: 'zalo.example.com',
          'Content-Type': 'application/json',
          'X-Forwarded-Proto': 'https',
          'X-Forwarded-For': '198.51.100.2',
        },
        body: JSON.stringify({ phone: '0988888888', password: 'password123' }),
      });
      assert.equal(loginHttps.status, 200);
      const httpsCookie = String(loginHttps.headers['set-cookie']?.[0] ?? '');
      assert.equal(httpsCookie.includes('Secure'), true);

      // SSE endpoint sets X-Accel-Buffering: no
      const cookiePair = httpsCookie.split(';')[0]!;
      const sseRes = await sendRawRequest(srv.port, '/api/events', {
        headers: { Host: 'zalo.example.com', Cookie: cookiePair },
        abortOnHeaders: true,
      });
      assert.equal(sseRes.status, 200);
      assert.equal(sseRes.headers['x-accel-buffering'], 'no');

      // Auth rate limit triggers on 4th attempt from same forwarded IP
      for (let i = 0; i < 3; i += 1) {
        const res = await sendRawRequest(srv.port, '/api/auth/login', {
          method: 'POST',
          headers: {
            Host: 'zalo.example.com',
            'Content-Type': 'application/json',
            'X-Forwarded-For': '198.51.100.99',
          },
          body: JSON.stringify({ phone: '0988888888', password: 'wrong-password' }),
        });
        assert.equal(res.status, 401);
      }
      const limited = await sendRawRequest(srv.port, '/api/auth/login', {
        method: 'POST',
        headers: {
          Host: 'zalo.example.com',
          'Content-Type': 'application/json',
          'X-Forwarded-For': '198.51.100.99',
        },
        body: JSON.stringify({ phone: '0988888888', password: 'wrong-password' }),
      });
      assert.equal(limited.status, 429);
      assert.ok(Number(limited.headers['retry-after']) >= 1);
    } finally {
      await srv.close();
    }
  });
});
