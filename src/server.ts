import { readFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { fileURLToPath } from 'node:url';
import { AuthError, AuthStore } from './auth-store.js';
import { BotPool, PoolError } from './bot-pool.js';
import { FilterError, FilterStore } from './filter-store.js';
import { MessageHub } from './message-hub.js';
import type { BotSnapshot, FeedMessage, FilterSettings } from './types.js';

const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);
const MAX_BODY_BYTES = 32_768;
const COOKIE_NAME = 'tool_zalo_sid';
const COOKIE_MAX_AGE = 30 * 24 * 60 * 60; // 30 days

function sendJson(
  res: ServerResponse,
  status: number,
  data: unknown,
  extraHeaders: Record<string, string> = {},
): void {
  const payload = Buffer.from(JSON.stringify(data), 'utf8');
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': payload.length,
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    ...extraHeaders,
  });
  res.end(payload);
}

function readSessionToken(req: IncomingMessage): string | undefined {
  const raw = req.headers.cookie;
  if (!raw) return undefined;
  for (const part of raw.split(';')) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    const name = part.slice(0, eq).trim();
    if (name === COOKIE_NAME) {
      return part.slice(eq + 1).trim() || undefined;
    }
  }
  return undefined;
}

function buildCookie(token: string): string {
  return `${COOKIE_NAME}=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${COOKIE_MAX_AGE}`;
}

function clearCookie(): string {
  return `${COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0`;
}

function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on('data', (chunk: Buffer) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(new PoolError(413, 'Dữ liệu gửi lên quá lớn.'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (total === 0) {
        resolve({});
        return;
      }
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          reject(new PoolError(400, 'Dữ liệu JSON không hợp lệ.'));
          return;
        }
        resolve(parsed as Record<string, unknown>);
      } catch {
        reject(new PoolError(400, 'Dữ liệu JSON không hợp lệ.'));
      }
    });
    req.on('error', () => reject(new PoolError(400, 'Lỗi đọc dữ liệu yêu cầu.')));
  });
}

function isLocalRequest(req: IncomingMessage): boolean {
  const hostHeader = req.headers.host;
  if (!hostHeader) return false;
  try {
    const url = new URL(`http://${hostHeader}`);
    if (!LOCAL_HOSTS.has(url.hostname) || url.username || url.password) return false;
  } catch {
    return false;
  }
  if (req.headers['sec-fetch-site'] === 'cross-site') return false;
  return true;
}

export interface LocalServer {
  server: Server;
  listen: (host: string, port: number) => Promise<{ host: string; port: number }>;
  close: () => Promise<void>;
}

interface SseClient {
  userId: string;
  lastBots: string;
  lastGroups: string;
}

export function createLocalServer(
  pool: BotPool,
  auth: AuthStore,
  filters: FilterStore,
  messages: MessageHub,
): LocalServer {
  const htmlPath = fileURLToPath(new URL('../public/index.html', import.meta.url));
  const indexHtml = readFileSync(htmlPath);
  const sseClients = new Map<ServerResponse, SseClient>();

  const pushToUser = (userId: string, event: string, data: unknown) => {
    if (sseClients.size === 0) return;
    const frame = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
    for (const [client, meta] of sseClients) {
      if (client.writableEnded || client.destroyed) {
        sseClients.delete(client);
        continue;
      }
      if (meta.userId !== userId) continue;
      client.write(frame);
    }
  };

  const broadcastBots = (snapshots: BotSnapshot[]) => {
    if (sseClients.size === 0) return;
    for (const [client, meta] of sseClients) {
      if (client.writableEnded || client.destroyed) {
        sseClients.delete(client);
        continue;
      }
      const userBots = snapshots.filter((b) => b.ownerId === meta.userId);
      const botsPayload = JSON.stringify({ bots: userBots });
      if (botsPayload !== meta.lastBots) {
        meta.lastBots = botsPayload;
        client.write(`event: bots\ndata: ${botsPayload}\n\n`);
      }
      const groupsPayload = JSON.stringify({ groups: pool.listGroups(meta.userId) });
      if (groupsPayload !== meta.lastGroups) {
        meta.lastGroups = groupsPayload;
        client.write(`event: groups\ndata: ${groupsPayload}\n\n`);
      }
    }
  };

  const broadcastMessages = (ownerId: string, list: FeedMessage[]) => {
    pushToUser(ownerId, 'messages', { messages: list });
  };

  const unsubBots = pool.subscribe(broadcastBots);
  const unsubMessages = messages.subscribe(broadcastMessages);

  const keepAliveTimer = setInterval(() => {
    for (const client of sseClients.keys()) {
      if (client.writableEnded || client.destroyed) {
        sseClients.delete(client);
        continue;
      }
      client.write(': ping\n\n');
    }
  }, 25_000);
  keepAliveTimer.unref();

  const server = createServer(async (req, res) => {
    try {
      if (!isLocalRequest(req)) {
        sendJson(res, 403, { error: 'Chỉ cho phép truy cập cục bộ (localhost / 127.0.0.1).' });
        return;
      }

      const method = req.method || 'GET';
      const url = new URL(req.url || '/', `http://${req.headers.host}`);
      const path = url.pathname;

      if (method === 'GET' && path === '/') {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Length': indexHtml.length,
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff',
          'Referrer-Policy': 'no-referrer',
        });
        res.end(indexHtml);
        return;
      }

      if (method === 'GET' && path === '/health') {
        const bots = pool.list();
        sendJson(res, 200, {
          ok: true,
          total: bots.length,
          online: bots.filter((b) => b.status === 'online').length,
        });
        return;
      }

      // --- Public Auth APIs (no OTP) ---
      if (method === 'GET' && path === '/api/auth/me') {
        const user = auth.authenticate(readSessionToken(req));
        sendJson(res, 200, { user });
        return;
      }

      if (method === 'POST' && path === '/api/auth/register') {
        const body = await readJsonBody(req);
        const { user, token, isFirstUser } = auth.register({
          phone: body.phone,
          password: body.password,
          displayName: body.displayName,
        });
        if (isFirstUser) {
          pool.claimUnownedBots(user.id);
        }
        sendJson(res, 201, { user }, { 'Set-Cookie': buildCookie(token) });
        return;
      }

      if (method === 'POST' && path === '/api/auth/login') {
        const body = await readJsonBody(req);
        const { user, token } = auth.login({
          phone: body.phone,
          password: body.password,
        });
        sendJson(res, 200, { user }, { 'Set-Cookie': buildCookie(token) });
        return;
      }

      if (method === 'POST' && path === '/api/auth/logout') {
        auth.logout(readSessionToken(req));
        sendJson(res, 200, { ok: true }, { 'Set-Cookie': clearCookie() });
        return;
      }

      // --- Authenticated APIs (per-user isolated) ---
      const user = auth.authenticate(readSessionToken(req));
      if (!user) {
        sendJson(res, 401, { error: 'Vui lòng đăng nhập để sử dụng.' });
        return;
      }

      if (method === 'GET' && path === '/api/events') {
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-store',
          Connection: 'keep-alive',
          'X-Content-Type-Options': 'nosniff',
        });
        const initialBots = JSON.stringify({ bots: pool.list(user.id) });
        const initialGroups = JSON.stringify({ groups: pool.listGroups(user.id) });
        const initialMessages = JSON.stringify({ messages: messages.list(user.id) });
        const initialFilter = JSON.stringify({ filter: filters.get(user.id) });
        sseClients.set(res, { userId: user.id, lastBots: initialBots, lastGroups: initialGroups });
        res.write(
          `event: bots\ndata: ${initialBots}\n\n` +
            `event: groups\ndata: ${initialGroups}\n\n` +
            `event: filter\ndata: ${initialFilter}\n\n` +
            `event: messages\ndata: ${initialMessages}\n\n`,
        );
        req.on('close', () => {
          sseClients.delete(res);
        });
        return;
      }

      // --- Messages & Order Acceptance ---
      if (method === 'GET' && path === '/api/messages') {
        sendJson(res, 200, { messages: messages.list(user.id) });
        return;
      }

      if (method === 'DELETE' && path === '/api/messages') {
        messages.clear(user.id);
        sendJson(res, 200, { ok: true });
        return;
      }

      const acceptMatch = /^\/api\/messages\/([a-f0-9-]{36})\/accept$/i.exec(path);
      if (method === 'POST' && acceptMatch) {
        const hasBody =
          Boolean(req.headers['transfer-encoding']) ||
          (req.headers['content-length'] !== undefined && req.headers['content-length'] !== '0');
        const overrideText = hasBody
          ? (() => {
              return readJsonBody(req).then((b) => (typeof b.replyText === 'string' ? b.replyText : undefined));
            })()
          : undefined;
        const message = await messages.accept(user.id, acceptMatch[1]!, await overrideText);
        sendJson(res, 200, { message });
        return;
      }

      // --- Keyword Filter Settings ---
      if (method === 'GET' && path === '/api/filters') {
        sendJson(res, 200, { filter: filters.get(user.id) });
        return;
      }

      if (method === 'PUT' && path === '/api/filters') {
        const body = await readJsonBody(req);
        const filter = filters.update(user.id, body as Partial<FilterSettings>);
        messages.reevaluateUserMessages(user.id);
        pushToUser(user.id, 'filter', { filter });
        sendJson(res, 200, { filter });
        return;
      }

      // --- Zalo Groups ---
      if (method === 'GET' && path === '/api/groups') {
        sendJson(res, 200, { groups: pool.listGroups(user.id) });
        return;
      }

      if (method === 'POST' && path === '/api/groups/refresh') {
        const groups = await pool.refreshGroups(user.id);
        pushToUser(user.id, 'groups', { groups });
        sendJson(res, 200, { groups });
        return;
      }

      // --- Bots ---
      if (method === 'GET' && path === '/api/bots') {
        sendJson(res, 200, { bots: pool.list(user.id) });
        return;
      }

      if (method === 'POST' && path === '/api/bots') {
        const bot = pool.createAndLogin(user.id);
        sendJson(res, 201, { bot });
        return;
      }

      const qrMatch = /^\/api\/bots\/([a-f0-9-]{36})\/qr$/i.exec(path);
      if (method === 'GET' && qrMatch) {
        const png = pool.qr(qrMatch[1]!, user.id);
        res.writeHead(200, {
          'Content-Type': 'image/png',
          'Content-Length': png.length,
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff',
        });
        res.end(png);
        return;
      }

      const connectMatch = /^\/api\/bots\/([a-f0-9-]{36})\/connect$/i.exec(path);
      if (method === 'POST' && connectMatch) {
        const body = await readJsonBody(req);
        const bot = pool.connect(connectMatch[1]!, body.forceQr === true, user.id);
        sendJson(res, 200, { bot });
        return;
      }

      const stopMatch = /^\/api\/bots\/([a-f0-9-]{36})\/stop$/i.exec(path);
      if (method === 'POST' && stopMatch) {
        const bot = pool.stop(stopMatch[1]!, user.id);
        sendJson(res, 200, { bot });
        return;
      }

      const botMatch = /^\/api\/bots\/([a-f0-9-]{36})$/i.exec(path);
      if (method === 'DELETE' && botMatch) {
        pool.remove(botMatch[1]!, user.id);
        sendJson(res, 200, { ok: true });
        return;
      }

      sendJson(res, 404, { error: 'Không tìm thấy đường dẫn.' });
    } catch (error) {
      if (error instanceof AuthError || error instanceof PoolError || error instanceof FilterError) {
        sendJson(res, error.status, { error: error.message });
        return;
      }
      sendJson(res, 500, { error: 'Lỗi xử lý yêu cầu cục bộ.' });
    }
  });

  server.on('connection', (socket) => {
    socket.setNoDelay(true);
  });

  const listen = (host: string, port: number) =>
    new Promise<{ host: string; port: number }>((resolve, reject) => {
      server.once('error', reject);
      server.listen(port, host, () => {
        server.off('error', reject);
        const addr = server.address();
        const actualPort = typeof addr === 'object' && addr ? addr.port : port;
        resolve({ host, port: actualPort });
      });
    });

  const close = () =>
    new Promise<void>((resolve) => {
      clearInterval(keepAliveTimer);
      unsubBots();
      unsubMessages();
      for (const client of sseClients.keys()) {
        client.end();
      }
      sseClients.clear();
      if (!server.listening) {
        resolve();
        return;
      }
      server.close(() => resolve());
      server.closeAllConnections();
    });

  return { server, listen, close };
}
