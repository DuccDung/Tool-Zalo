import { resolve } from 'node:path';
import { AuthStore } from './auth-store.js';
import { BotPool } from './bot-pool.js';
import { FilterStore } from './filter-store.js';
import { MessageHub } from './message-hub.js';
import { createLocalServer } from './server.js';
import { SessionStore } from './session-store.js';
import { ZcaGateway } from './zalo-gateway.js';

const host = process.env.HOST?.trim() || '127.0.0.1';
const port = Number(process.env.PORT || 3000);
const dataDir = resolve(process.env.DATA_DIR?.trim() || 'data');
const maxBots = Number(process.env.MAX_BOTS || 8);

function parseBoolEnv(raw: string | undefined, fallback: boolean): boolean {
  if (raw === undefined) return fallback;
  const value = raw.trim().toLowerCase();
  if (value === '1' || value === 'true' || value === 'yes' || value === 'on') return true;
  if (value === '0' || value === 'false' || value === 'no' || value === 'off') return false;
  return fallback;
}

function parseCookieSecure(raw: string | undefined): 'auto' | 'true' | 'false' {
  const value = raw?.trim().toLowerCase();
  if (value === 'true' || value === '1') return 'true';
  if (value === 'false' || value === '0') return 'false';
  return 'auto';
}

const allowRemote = parseBoolEnv(process.env.ALLOW_REMOTE, false);
const allowedHosts = (process.env.ALLOWED_HOSTS || '')
  .split(',')
  .map((item) => item.trim())
  .filter(Boolean);
const trustProxy = parseBoolEnv(process.env.TRUST_PROXY, false);
const cookieSecure = parseCookieSecure(process.env.COOKIE_SECURE);
const allowRegister = parseBoolEnv(process.env.ALLOW_REGISTER, true);

if (!Number.isInteger(port) || port < 0 || port > 65535) {
  throw new Error('Biến PORT không hợp lệ.');
}

const auth = new AuthStore(dataDir);
const store = new SessionStore(dataDir, process.env.TOOL_ZALO_SESSION_KEY);
const filters = new FilterStore(dataDir);
const gateway = new ZcaGateway();
const pool = new BotPool({ store, gateway, maxBots });
const messages = new MessageHub(pool, filters);
const httpServer = createLocalServer(pool, auth, filters, messages, {
  allowRemote,
  allowedHosts,
  trustProxy,
  cookieSecure,
  allowRegister,
});

pool.start();
const bound = await httpServer.listen(host, port);

const existing = pool.list();
const restoringCount = existing.filter((b) => b.autoStart && b.hasSavedSession).length;
const isLocalBind = bound.host === '127.0.0.1' || bound.host === 'localhost' || bound.host === '::1';
console.info(`Tool-Zalo đang chạy tại http://${bound.host}:${bound.port}`);
console.info(
  `Chế độ: ${allowRemote || allowedHosts.length > 0 ? 'VPS/Remote' : 'Local'} · Đăng ký mới: ${allowRegister ? 'Mở' : 'Khóa'} · Tài khoản: ${auth.userCount()} · Bot: ${existing.length} (tự khôi phục: ${restoringCount}).`,
);
if (!isLocalBind && !allowRemote && allowedHosts.length === 0) {
  console.warn('Cảnh báo: HOST đang lắng nghe ngoài localhost nhưng chưa bật ALLOW_REMOTE=true hoặc ALLOWED_HOSTS.');
}

let shuttingDown = false;
async function shutdown(signal: string): Promise<void> {
  if (shuttingDown) return;
  shuttingDown = true;
  console.info(`\nNhận ${signal} — đang lưu phiên và đóng kết nối…`);
  const hardExit = setTimeout(() => process.exit(1), 5_000);
  hardExit.unref();
  pool.shutdown();
  await httpServer.close();
  clearTimeout(hardExit);
  process.exit(0);
}

process.once('SIGINT', () => void shutdown('SIGINT'));
process.once('SIGTERM', () => void shutdown('SIGTERM'));
