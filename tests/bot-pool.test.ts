import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, it } from 'node:test';
import { AuthStore } from '../src/auth-store.js';
import { BotPool } from '../src/bot-pool.js';
import { FilterStore } from '../src/filter-store.js';
import { MessageHub } from '../src/message-hub.js';
import { createLocalServer } from '../src/server.js';
import { SessionStore } from '../src/session-store.js';
import type {
  IncomingMessage,
  LoginCallbacks,
  LoginHandle,
  ReplyTarget,
  SavedSession,
  SessionEvents,
  ZaloGateway,
  ZaloGroup,
  ZaloLiveSession,
} from '../src/types.js';

const TINY_PNG_BASE64 =
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=';

const tempDirs: string[] = [];

function createTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'tool-zalo-pool-'));
  tempDirs.push(dir);
  return dir;
}

class FakeLiveSession implements ZaloLiveSession {
  readonly accountId: string;
  readonly displayName: string;
  private events?: SessionEvents;
  private cookieRev = 1;
  stopped = false;
  startCalls = 0;

  constructor(
    private saved: SavedSession,
    private autoConnect = true,
  ) {
    this.accountId = saved.accountId;
    this.displayName = saved.displayName;
  }

  on(events: SessionEvents): void {
    this.events = events;
  }

  start(): void {
    this.startCalls++;
    if (this.autoConnect && !this.stopped) {
      queueMicrotask(() => {
        if (!this.stopped) this.events?.connected();
      });
    }
  }

  stop(): void {
    this.stopped = true;
  }

  emitConnected(): void {
    this.events?.connected();
  }

  emitClosed(code: number): void {
    this.events?.closed(code);
  }

  emitMessage(msg: Omit<IncomingMessage, 'ownerId' | 'botId' | 'botAccountId'>): void {
    this.events?.message(msg);
  }

  async listGroups(): Promise<ZaloGroup[]> {
    return [];
  }

  exportSession(): SavedSession {
    this.cookieRev++;
    return {
      accountId: this.accountId,
      displayName: this.displayName,
      credentials: {
        ...this.saved.credentials,
        cookie: [{ key: 'zpw_sek', value: `tok-${this.accountId}-${this.cookieRev}`, domain: '.zalo.me', path: '/' }],
      },
    };
  }

  async sendText(_threadId: string, _text: string, _isGroup: boolean): Promise<string> {
    return `sent-${Date.now()}`;
  }

  async replyMessage(_target: ReplyTarget, _text: string, _quote = true, _mention = false) {
    return { msgId: `reply-${Date.now()}`, reusedSocket: true };
  }
}

interface PendingQr {
  callbacks: LoginCallbacks;
  resolve: (session: ZaloLiveSession) => void;
  reject: (err: Error) => void;
  cancelled: boolean;
}

class FakeGateway implements ZaloGateway {
  pendingQrs: PendingQr[] = [];
  liveSessions: FakeLiveSession[] = [];
  restoreCalls = 0;
  failNextRestores = 0;

  loginQr(callbacks: LoginCallbacks): LoginHandle {
    let resolveFn!: (s: ZaloLiveSession) => void;
    let rejectFn!: (e: Error) => void;
    const result = new Promise<ZaloLiveSession>((resolve, reject) => {
      resolveFn = resolve;
      rejectFn = reject;
    });
    const entry: PendingQr = { callbacks, resolve: resolveFn, reject: rejectFn, cancelled: false };
    this.pendingQrs.push(entry);
    queueMicrotask(() => {
      if (!entry.cancelled) callbacks.onQr(TINY_PNG_BASE64);
    });
    return {
      result,
      cancel: () => {
        entry.cancelled = true;
      },
    };
  }

  completeQr(index: number, accountId: string, displayName: string): FakeLiveSession {
    const entry = this.pendingQrs[index]!;
    entry.callbacks.onScanned(displayName);
    const session = new FakeLiveSession({
      accountId,
      displayName,
      credentials: {
        imei: `imei-${accountId}`,
        userAgent: 'TestAgent/1.0',
        cookie: [{ key: 'zpw_sek', value: `init-${accountId}`, domain: '.zalo.me', path: '/' }],
      },
    });
    this.liveSessions.push(session);
    entry.resolve(session);
    return session;
  }

  restore(session: SavedSession): LoginHandle {
    this.restoreCalls++;
    const shouldFail = this.failNextRestores > 0;
    if (shouldFail) this.failNextRestores--;
    let cancelled = false;
    const result = new Promise<ZaloLiveSession>((resolve, reject) => {
      queueMicrotask(() => {
        if (cancelled) {
          reject(new Error('cancelled'));
          return;
        }
        if (shouldFail) {
          reject(new Error('network error'));
          return;
        }
        const live = new FakeLiveSession(session);
        this.liveSessions.push(live);
        resolve(live);
      });
    });
    return {
      result,
      cancel: () => {
        cancelled = true;
      },
    };
  }
}

async function waitFor(predicate: () => boolean, timeoutMs = 2000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await new Promise((r) => setTimeout(r, 15));
  }
  throw new Error('Timed out waiting for condition');
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('BotPool & LocalServer', () => {
  it('completes QR login, saves session, and auto-restores after restart without QR', async () => {
    const dir = createTempDir();
    const store1 = new SessionStore(dir);
    const gw1 = new FakeGateway();
    const pool1 = new BotPool({ store: store1, gateway: gw1 });

    const created = pool1.createAndLogin();
    await waitFor(() => pool1.get(created.id).status === 'qr');
    assert.equal(pool1.qr(created.id).length > 0, true);

    gw1.completeQr(0, '500001', 'Bot Chinh 1');
    await waitFor(() => pool1.get(created.id).status === 'online');

    const onlineSnap = pool1.get(created.id);
    assert.equal(onlineSnap.accountId, '500001');
    assert.equal(onlineSnap.displayName, 'Bot Chinh 1');
    assert.equal(onlineSnap.hasSavedSession, true);
    assert.equal(onlineSnap.hasQr, false);

    // Simulate process restart (graceful shutdown preserves autoStart = true).
    pool1.shutdown();

    const store2 = new SessionStore(dir);
    const gw2 = new FakeGateway();
    const pool2 = new BotPool({ store: store2, gateway: gw2 });
    pool2.start();

    await waitFor(() => pool2.get(created.id).status === 'online');
    assert.equal(gw2.pendingQrs.length, 0);
    assert.equal(gw2.restoreCalls, 1);
    assert.equal(pool2.get(created.id).accountId, '500001');
    pool2.shutdown();
  });

  it('runs 4 bots in one process, blocks duplicate UID, respects manual stop across restart, and dispatches messages', async () => {
    const dir = createTempDir();
    const store = new SessionStore(dir);
    const gw = new FakeGateway();
    const pool = new BotPool({ store, gateway: gw, maxBots: 6 });

    const received: IncomingMessage[] = [];
    pool.onMessage((msg) => {
      received.push(msg);
    });

    const ids: string[] = [];
    for (let i = 1; i <= 4; i++) {
      const slot = pool.createAndLogin();
      ids.push(slot.id);
      await waitFor(() => pool.get(slot.id).status === 'qr');
      gw.completeQr(i - 1, `70000${i}`, `Bot ${i}`);
      await waitFor(() => pool.get(slot.id).status === 'online');
    }

    assert.equal(pool.list().filter((b) => b.status === 'online').length, 4);
    assert.equal(pool.isManagedAccount('700001'), true);
    assert.equal(pool.isManagedAccount('700004'), true);
    assert.equal(pool.isManagedAccount('999999'), false);

    // Attempt to add a 5th bot using duplicate UID '700001' -> must be rejected cleanly.
    const dupSlot = pool.createAndLogin();
    await waitFor(() => pool.get(dupSlot.id).status === 'qr');
    gw.completeQr(4, '700001', 'Bot 1 Dup');
    await waitFor(() => pool.get(dupSlot.id).status === 'error');
    assert.equal(pool.get(dupSlot.id).needsManualLogin, true);
    assert.equal(pool.get(ids[0]!).status, 'online');
    pool.remove(dupSlot.id);

    // Verify fast direct message hook delivery.
    gw.liveSessions[1]!.emitMessage({
      msgId: 'm-1',
      cliMsgId: 'c-1',
      threadId: 'g-100',
      isGroup: true,
      isSelf: false,
      senderId: 'user-9',
      senderName: 'Khach',
      content: 'xin chao',
      timestamp: Date.now(),
      quote: {
        content: 'xin chao',
        msgType: 'webchat',
        propertyExt: undefined,
        uidFrom: 'user-9',
        msgId: 'm-1',
        cliMsgId: 'c-1',
        ts: '1700000000000',
        ttl: 0,
      },
    });
    assert.equal(received.length, 1);
    assert.equal(received[0]!.botId, ids[1]);
    assert.equal(received[0]!.botAccountId, '700002');

    // Manually stop bot #2 -> others remain online; after restart bot #2 stays idle while #1,#3,#4 auto-restore.
    pool.stop(ids[1]!);
    assert.equal(pool.get(ids[1]!).status, 'idle');
    assert.equal(pool.get(ids[0]!).status, 'online');

    pool.shutdown();

    const gw2 = new FakeGateway();
    const pool2 = new BotPool({ store: new SessionStore(dir), gateway: gw2 });
    pool2.start();
    await waitFor(() => pool2.list().filter((b) => b.status === 'online').length === 3);

    assert.equal(pool2.get(ids[0]!).status, 'online');
    assert.equal(pool2.get(ids[1]!).status, 'idle');
    assert.equal(pool2.get(ids[2]!).status, 'online');
    assert.equal(pool2.get(ids[3]!).status, 'online');
    pool2.shutdown();
  });

  it('preserves session and retries on transient restore failure, and halts reconnect on code 3000', async () => {
    const dir = createTempDir();
    const store1 = new SessionStore(dir);
    const gw1 = new FakeGateway();
    const pool1 = new BotPool({ store: store1, gateway: gw1 });

    const created = pool1.createAndLogin();
    await waitFor(() => pool1.get(created.id).status === 'qr');
    gw1.completeQr(0, '600001', 'Bot Retry');
    await waitFor(() => pool1.get(created.id).status === 'online');
    pool1.shutdown();

    // Restart with 1 transient restore failure -> must keep session file and auto-retry to online!
    const gw2 = new FakeGateway();
    gw2.failNextRestores = 1;
    const pool2 = new BotPool({
      store: new SessionStore(dir),
      gateway: gw2,
      timing: { restoreRetryBaseMs: 30, restoreRetryMaxMs: 60, wsRetryDelays: [20] },
    });
    pool2.start();

    await waitFor(() => pool2.get(created.id).status === 'error');
    assert.equal(pool2.get(created.id).hasSavedSession, true);
    assert.equal(pool2.get(created.id).needsManualLogin, false);

    await waitFor(() => pool2.get(created.id).status === 'online');
    assert.equal(gw2.restoreCalls, 2);

    // Transient socket close (1006) -> auto reconnects.
    const live = gw2.liveSessions[0]!;
    live.emitClosed(1006);
    await waitFor(() => live.startCalls >= 2 && pool2.get(created.id).status === 'online');

    // Close code 3000 (another Zalo Web opened) -> stops reconnecting and requires manual QR login.
    live.emitClosed(3000);
    await waitFor(() => pool2.get(created.id).status === 'error');
    assert.equal(pool2.get(created.id).needsManualLogin, true);

    pool2.shutdown();
  });

  it('enforces auth, isolates bots and SSE per user, and migrates pre-auth bots to first user', async () => {
    const dir = createTempDir();
    const gw = new FakeGateway();
    const store = new SessionStore(dir);
    const auth = new AuthStore(dir);
    const filters = new FilterStore(dir);
    const pool = new BotPool({ store, gateway: gw });
    const hub = new MessageHub(pool, filters);

    // Simulate a bot created before auth existed (ownerId: null).
    const legacyBot = pool.createAndLogin(null);
    await waitFor(() => pool.get(legacyBot.id).status === 'qr');
    gw.completeQr(0, '899999', 'Bot Cu');
    await waitFor(() => pool.get(legacyBot.id).status === 'online');

    const localServer = createLocalServer(pool, auth, filters, hub);
    const bound = await localServer.listen('127.0.0.1', 0);
    const base = `http://127.0.0.1:${bound.port}`;

    const extractCookie = (res: Response): string => {
      const raw = res.headers.get('set-cookie');
      assert.ok(raw, 'Expected Set-Cookie header');
      return raw.split(';')[0]!;
    };

    try {
      const homeRes = await fetch(`${base}/`);
      assert.equal(homeRes.status, 200);
      assert.equal((await homeRes.text()).includes('Tool-Zalo'), true);

      // Unauthenticated access to bot routes must return 401.
      assert.equal((await fetch(`${base}/api/bots`)).status, 401);
      assert.equal((await fetch(`${base}/api/events`)).status, 401);
      const anonMe = (await (await fetch(`${base}/api/auth/me`)).json()) as { user: null };
      assert.equal(anonMe.user, null);

      // User A registers -> automatically adopts pre-auth legacy bot.
      const regA = await fetch(`${base}/api/auth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ phone: '0911111111', password: 'passwordA', displayName: 'User A' }),
      });
      assert.equal(regA.status, 201);
      const cookieA = extractCookie(regA);

      const botsA0 = (await (await fetch(`${base}/api/bots`, { headers: { Cookie: cookieA } })).json()) as {
        bots: { id: string }[];
      };
      assert.equal(botsA0.bots.length, 1);
      assert.equal(botsA0.bots[0]!.id, legacyBot.id);

      // User B registers -> isolated empty bot list, cannot access User A's bot.
      const regB = await fetch(`${base}/api/auth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ phone: '0922222222', password: 'passwordB', displayName: 'User B' }),
      });
      assert.equal(regB.status, 201);
      const cookieB = extractCookie(regB);

      const botsB0 = (await (await fetch(`${base}/api/bots`, { headers: { Cookie: cookieB } })).json()) as {
        bots: { id: string }[];
      };
      assert.equal(botsB0.bots.length, 0);

      // User B cannot stop or delete User A's bot.
      assert.equal(
        (await fetch(`${base}/api/bots/${legacyBot.id}/stop`, { method: 'POST', headers: { Cookie: cookieB } })).status,
        404,
      );
      assert.equal(
        (await fetch(`${base}/api/bots/${legacyBot.id}`, { method: 'DELETE', headers: { Cookie: cookieB } })).status,
        404,
      );

      // Connect User B SSE stream and create a bot for User B.
      const sseController = new AbortController();
      const sseRes = await fetch(`${base}/api/events`, {
        headers: { Cookie: cookieB },
        signal: sseController.signal,
      });
      assert.equal(sseRes.status, 200);
      assert.equal(sseRes.headers.get('content-type')?.includes('text/event-stream'), true);
      const reader = sseRes.body!.getReader();
      const decoder = new TextDecoder();
      let sseBuffer = '';
      const pumpSse = (async () => {
        try {
          while (true) {
            const { value, done } = await reader.read();
            if (done) break;
            sseBuffer += decoder.decode(value, { stream: true });
          }
        } catch {
          // Aborted intentionally on cleanup.
        }
      })();

      const createB = await fetch(`${base}/api/bots`, { method: 'POST', headers: { Cookie: cookieB } });
      assert.equal(createB.status, 201);
      const { bot: botB } = (await createB.json()) as { bot: { id: string } };

      await waitFor(() => pool.get(botB.id).status === 'qr');
      // User A cannot fetch User B's QR image.
      assert.equal((await fetch(`${base}/api/bots/${botB.id}/qr`, { headers: { Cookie: cookieA } })).status, 404);
      const qrRes = await fetch(`${base}/api/bots/${botB.id}/qr`, { headers: { Cookie: cookieB } });
      assert.equal(qrRes.status, 200);
      assert.equal(qrRes.headers.get('content-type'), 'image/png');

      gw.completeQr(1, '900002', 'Bot Cua B');
      await waitFor(() => pool.get(botB.id).status === 'online');
      await waitFor(() => sseBuffer.includes('"status":"online"') && sseBuffer.includes('900002'));
      // User B's SSE must NEVER contain User A's bot UID.
      assert.equal(sseBuffer.includes('899999'), false);

      sseController.abort();
      await pumpSse;

      // Logout revokes cookieB.
      assert.equal((await fetch(`${base}/api/auth/logout`, { method: 'POST', headers: { Cookie: cookieB } })).status, 200);
      assert.equal((await fetch(`${base}/api/bots`, { headers: { Cookie: cookieB } })).status, 401);
    } finally {
      pool.shutdown();
      await localServer.close();
    }
  });
});
