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

if (!Number.isInteger(port) || port < 0 || port > 65535) {
  throw new Error('Biến PORT không hợp lệ.');
}

const auth = new AuthStore(dataDir);
const store = new SessionStore(dataDir, process.env.TOOL_ZALO_SESSION_KEY);
const filters = new FilterStore(dataDir);
const gateway = new ZcaGateway();
const pool = new BotPool({ store, gateway, maxBots });
const messages = new MessageHub(pool, filters);
const httpServer = createLocalServer(pool, auth, filters, messages);

pool.start();
const bound = await httpServer.listen(host, port);

const existing = pool.list();
const restoringCount = existing.filter((b) => b.autoStart && b.hasSavedSession).length;
console.info(`Tool-Zalo đang chạy tại http://${bound.host}:${bound.port}`);
console.info(`Tài khoản: ${auth.userCount()} · Tổng bot đã lưu: ${existing.length} (tự khôi phục: ${restoringCount}).`);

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
