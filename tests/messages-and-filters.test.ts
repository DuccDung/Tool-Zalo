import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, it } from 'node:test';
import { AuthStore } from '../src/auth-store.js';
import { BotPool } from '../src/bot-pool.js';
import { FilterStore, defaultFilterSettings } from '../src/filter-store.js';
import { collectFilterDetails, compileFilter, evaluateFilter, fastMatchFilter } from '../src/keyword-matcher.js';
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

const TINY_PNG =
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=';

const tempDirs: string[] = [];
function createTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'tool-zalo-msg-'));
  tempDirs.push(dir);
  return dir;
}

class MockLiveSession implements ZaloLiveSession {
  readonly accountId: string;
  readonly displayName: string;
  private events?: SessionEvents;
  replied: Array<{ target: ReplyTarget; text: string; quote: boolean; mention: boolean }> = [];
  failNextReply = false;

  constructor(
    private readonly saved: SavedSession,
    private readonly groupList: ZaloGroup[] = [
      { id: '1001', name: 'HN - BG' },
      { id: '1002', name: 'Miền Bắc' },
    ],
  ) {
    this.accountId = saved.accountId;
    this.displayName = saved.displayName;
  }

  on(events: SessionEvents): void {
    this.events = events;
  }

  start(): void {
    queueMicrotask(() => this.events?.connected());
  }

  stop(): void {}

  exportSession(): SavedSession {
    return this.saved;
  }

  async listGroups(): Promise<ZaloGroup[]> {
    return this.groupList;
  }

  async sendText(_threadId: string, _text: string, _isGroup: boolean): Promise<string> {
    return 'sent-text-1';
  }

  async replyMessage(target: ReplyTarget, text: string, quote = true, mention = false) {
    if (this.failNextReply) {
      this.failNextReply = false;
      throw new Error('Zalo timeout');
    }
    this.replied.push({ target, text, quote, mention });
    return {
      msgId: `reply-${this.replied.length}`,
      reusedSocket: true,
      protocol: 'h2' as const,
      edgeIp: '49.213.114.19',
      pingRttMs: 3.2,
    };
  }

  emitGroupText(groupId: string, msgId: string, senderId: string, senderName: string, content: string): void {
    const ts = Date.now() - 25;
    const msg: Omit<IncomingMessage, 'ownerId' | 'botId' | 'botAccountId'> = {
      msgId,
      cliMsgId: `cli-${msgId}`,
      threadId: groupId,
      isGroup: true,
      isSelf: false,
      senderId,
      senderName,
      content,
      timestamp: ts,
      quote: {
        content,
        msgType: 'webchat',
        propertyExt: undefined,
        uidFrom: senderId,
        msgId,
        cliMsgId: `cli-${msgId}`,
        ts: String(ts),
        ttl: 0,
      },
    };
    this.events?.message(msg);
  }
}

class MockGateway implements ZaloGateway {
  pending: Array<{ callbacks: LoginCallbacks; resolve: (s: ZaloLiveSession) => void }> = [];
  sessions: MockLiveSession[] = [];

  loginQr(callbacks: LoginCallbacks): LoginHandle {
    let resolveFn!: (s: ZaloLiveSession) => void;
    const result = new Promise<ZaloLiveSession>((resolve) => {
      resolveFn = resolve;
    });
    this.pending.push({ callbacks, resolve: resolveFn });
    queueMicrotask(() => callbacks.onQr(TINY_PNG));
    return { result, cancel: () => {} };
  }

  complete(index: number, accountId: string, displayName: string, groups?: ZaloGroup[]): MockLiveSession {
    const p = this.pending[index]!;
    p.callbacks.onScanned(displayName);
    const s = new MockLiveSession(
      {
        accountId,
        displayName,
        credentials: { imei: `i-${accountId}`, userAgent: 'UA', cookie: [] },
      },
      groups,
    );
    this.sessions.push(s);
    p.resolve(s);
    return s;
  }

  restore(session: SavedSession): LoginHandle {
    const s = new MockLiveSession(session);
    this.sessions.push(s);
    return { result: Promise.resolve(s), cancel: () => {} };
  }
}

async function waitFor(predicate: () => boolean, timeoutMs = 2000): Promise<void> {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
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

describe('KeywordMatcher & FilterStore', () => {
  it('matches Vietnamese keywords case-insensitively with exclude priority and any/all modes', () => {
    const base = {
      ...defaultFilterSettings(),
      enabled: true,
      groupIds: ['1001'],
      includeKeywords: ['Bắc Giang', '300k'],
      includeMode: 'any' as const,
      excludeKeywords: ['đã nhận', 'hủy'],
    };

    const compiledAny = compileFilter(base);
    // Wrong group -> not matched
    assert.equal(evaluateFilter(compiledAny, '9999', 'Đi bắc giang 300k').matched, false);
    // Matches one include keyword with different case/whitespace
    const m1 = evaluateFilter(compiledAny, '1001', '1 khách Mỹ Đình đi   BẮC   GIANG đón ngay');
    assert.equal(m1.matched, true);
    assert.deepEqual(m1.matchedKeywords, ['Bắc Giang']);
    // Exclude keyword overrides include
    const mEx = evaluateFilter(compiledAny, '1001', 'Bắc Giang 300k ĐÃ NHẬN rồi nhé');
    assert.equal(mEx.matched, false);
    assert.equal(mEx.excludedBy, 'đã nhận');

    // Mode 'all' requires every include keyword
    const compiledAll = compileFilter({ ...base, includeMode: 'all' });
    assert.equal(evaluateFilter(compiledAll, '1001', 'Đi Bắc Giang 200k').matched, false);
    const mAll = evaluateFilter(compiledAll, '1001', 'Đi Bắc Giang 300K');
    assert.equal(mAll.matched, true);
    assert.deepEqual(mAll.matchedKeywords, ['Bắc Giang', '300k']);
  });

  it('persists per-user filter settings across restarts', () => {
    const dir = createTempDir();
    const store1 = new FilterStore(dir);
    const saved = store1.update('user-1', {
      groupIds: ['1001', '1002'],
      includeKeywords: ['Hà Nội', 'hà nội', 'Nội Bài'],
      excludeKeywords: ['chốt'],
      replyText: 'Nhận nhé bác!',
      autoAccept: true,
    });
    assert.deepEqual(saved.includeKeywords, ['Hà Nội', 'Nội Bài']);
    assert.equal(saved.replyText, 'Nhận nhé bác!');

    const store2 = new FilterStore(dir);
    assert.deepEqual(store2.get('user-1'), saved);
    assert.equal(store2.get('user-2').autoAccept, false);
  });

  it('fastMatchFilter matches evaluateFilter even with regex metacharacters and NFD Vietnamese accents', () => {
    const compiled = compileFilter({
      ...defaultFilterSettings(),
      enabled: true,
      groupIds: ['1001'],
      includeKeywords: ['HN -> BG', '300k+', '(gấp)', 'Nội Bài'],
      includeMode: 'any',
      excludeKeywords: ['[đã nhận]', 'hủy.'],
    });

    const cases = [
      { g: '1001', text: '1 khách HN -> BG đón ngay' },
      { g: '1001', text: 'Có đơn 300k+ cần xe' },
      { g: '1001', text: 'Khách (gấp) Mỹ Đình' },
      { g: '1001', text: 'Đi ' + 'Nội Bài'.normalize('NFD') + ' 15h' },
      { g: '1001', text: 'HN -> BG [đã nhận] cảm ơn' },
      { g: '1001', text: '300k+ hủy. rồi nhé' },
      { g: '1001', text: '300k+ hủy rồi nhé' }, // literal dot in exclude must NOT act as regex wildcard
      { g: '9999', text: 'HN -> BG 300k+' },
    ];

    for (const c of cases) {
      const fast = fastMatchFilter(compiled, c.g, c.text);
      const details = collectFilterDetails(compiled, fast);
      const full = evaluateFilter(compiled, c.g, c.text);
      assert.deepEqual(details, full);
      assert.equal(fast.matched, full.matched);
    }
    // Verify literal dot in 'hủy.' did NOT falsely exclude 'hủy rồi'
    assert.equal(fastMatchFilter(compiled, '1001', '300k+ hủy rồi nhé').matched, true);
    assert.equal(fastMatchFilter(compiled, '1001', '300k+ hủy. rồi nhé').matched, false);
  });
});

describe('MessageHub & Phase 2 HTTP/SSE APIs', () => {
  it('dedupes across bots in same group, accepts manually once, and auto-accepts immediately when Auto is ON', async () => {
    const dir = createTempDir();
    const gw = new MockGateway();
    const store = new SessionStore(dir);
    const auth = new AuthStore(dir);
    const filters = new FilterStore(dir);
    const pool = new BotPool({ store, gateway: gw });
    const hub = new MessageHub(pool, filters);
    const localServer = createLocalServer(pool, auth, filters, hub);
    const bound = await localServer.listen('127.0.0.1', 0);
    const base = `http://127.0.0.1:${bound.port}`;

    try {
      const regA = await fetch(`${base}/api/auth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ phone: '0933333333', password: 'passwordA', displayName: 'User A' }),
      });
      const cookieA = regA.headers.get('set-cookie')!.split(';')[0]!;

      const regB = await fetch(`${base}/api/auth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ phone: '0944444444', password: 'passwordB', displayName: 'User B' }),
      });
      const cookieB = regB.headers.get('set-cookie')!.split(';')[0]!;

      // User A logs in 2 bots in the same group 1001.
      const b1 = ((await (await fetch(`${base}/api/bots`, { method: 'POST', headers: { Cookie: cookieA } })).json()) as { bot: { id: string } }).bot;
      await waitFor(() => pool.get(b1.id).status === 'qr');
      const s1 = gw.complete(0, '510001', 'Bot A1');
      await waitFor(() => pool.get(b1.id).status === 'online');

      const b2 = ((await (await fetch(`${base}/api/bots`, { method: 'POST', headers: { Cookie: cookieA } })).json()) as { bot: { id: string } }).bot;
      await waitFor(() => pool.get(b2.id).status === 'qr');
      const s2 = gw.complete(1, '510002', 'Bot A2');
      await waitFor(() => pool.get(b2.id).status === 'online');

      // Check groups API returns synced Zalo groups.
      await waitFor(() => pool.get(b1.id).groupCount === 2);
      const groupsRes = (await (await fetch(`${base}/api/groups`, { headers: { Cookie: cookieA } })).json()) as {
        groups: ZaloGroup[];
      };
      assert.equal(groupsRes.groups.length, 2);

      // Save User A filter (manual mode first).
      const putFilter = await fetch(`${base}/api/filters`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json', Cookie: cookieA },
        body: JSON.stringify({
          enabled: true,
          groupIds: ['1001'],
          includeKeywords: ['Bắc Giang'],
          excludeKeywords: ['chốt'],
          replyText: 'Em nhận ạ!',
          quoteAndMention: true,
          autoAccept: false,
        }),
      });
      assert.equal(putFilter.status, 200);

      // Both bots receive the SAME group message -> must dedupe to 1 message for User A.
      s1.emitGroupText('1001', 'msg-100', 'driver-99', 'Trần Hùng', '1 khách đi Bắc Giang 300k');
      s2.emitGroupText('1001', 'msg-100', 'driver-99', 'Trần Hùng', '1 khách đi Bắc Giang 300k');

      // Message sent by our own managed bot (510002) must be ignored.
      s1.emitGroupText('1001', 'msg-selfbot', '510002', 'Bot A2', '1 khách đi Bắc Giang 300k');

      const listA = (await (await fetch(`${base}/api/messages`, { headers: { Cookie: cookieA } })).json()) as {
        messages: Array<{ id: string; groupName: string; matched: boolean; status: string }>;
      };
      assert.equal(listA.messages.length, 1);
      assert.equal(listA.messages[0]!.groupName, 'HN - BG');
      assert.equal(listA.messages[0]!.matched, true);
      assert.equal(listA.messages[0]!.status, 'new');

      // User B sees 0 messages and cannot accept User A's message.
      const listB = (await (await fetch(`${base}/api/messages`, { headers: { Cookie: cookieB } })).json()) as {
        messages: unknown[];
      };
      assert.equal(listB.messages.length, 0);
      assert.equal(
        (await fetch(`${base}/api/messages/${listA.messages[0]!.id}/accept`, {
          method: 'POST',
          headers: { Cookie: cookieB },
        })).status,
        404,
      );

      // User A taps Accept -> replies once quoting the order message WITHOUT @mention and records latency.
      const accRes = await fetch(`${base}/api/messages/${listA.messages[0]!.id}/accept`, {
        method: 'POST',
        headers: { Cookie: cookieA },
      });
      assert.equal(accRes.status, 200);
      const { message: accepted } = (await accRes.json()) as {
        message: { status: string; replyLatencyMs: number; replyMode: string };
      };
      assert.equal(accepted.status, 'accepted');
      assert.equal(accepted.replyMode, 'manual');
      assert.equal(accepted.replyLatencyMs >= 1, true);
      assert.equal(s1.replied.length, 1);
      assert.equal(s1.replied[0]!.text, 'Em nhận ạ!');
      assert.equal(s1.replied[0]!.quote, true);
      assert.equal(s1.replied[0]!.mention, false);
      assert.equal(s1.replied[0]!.target.quote.msgId, 'msg-100');

      // Second tap on same accepted order is idempotent (no duplicate Zalo message!).
      await fetch(`${base}/api/messages/${listA.messages[0]!.id}/accept`, {
        method: 'POST',
        headers: { Cookie: cookieA },
      });
      assert.equal(s1.replied.length, 1);

      // Enable Auto mode -> next matching order replies automatically straight from RAM!
      await fetch(`${base}/api/filters`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json', Cookie: cookieA },
        body: JSON.stringify({ autoAccept: true }),
      });

      s1.emitGroupText('1001', 'msg-200', 'driver-88', 'Lê Minh', '2 khách đi Bắc Giang 450k');
      await waitFor(() => s1.replied.length === 2);
      assert.equal(s1.replied[1]!.quote, true);
      assert.equal(s1.replied[1]!.mention, false);
      assert.equal(s1.replied[1]!.target.quote.msgId, 'msg-200');
      const listAfterAuto = (await (await fetch(`${base}/api/messages`, { headers: { Cookie: cookieA } })).json()) as {
        messages: Array<{ msgId: string; status: string; replyMode: string }>;
      };
      const autoMsg = listAfterAuto.messages.find((m) => m.msgId === 'msg-200')!;
      assert.equal(autoMsg.status, 'accepted');
      assert.equal(autoMsg.replyMode, 'auto');
    } finally {
      pool.shutdown();
      await localServer.close();
    }
  });

  it('streams incremental Delta SSE (msg_add / msg_update) and keeps 65s HTTP Keep-Alive', async () => {
    const dir = createTempDir();
    const gw = new MockGateway();
    const store = new SessionStore(dir);
    const auth = new AuthStore(dir);
    const filters = new FilterStore(dir);
    const pool = new BotPool({ store, gateway: gw });
    const hub = new MessageHub(pool, filters);
    const localServer = createLocalServer(pool, auth, filters, hub);
    const bound = await localServer.listen('127.0.0.1', 0);
    const base = `http://127.0.0.1:${bound.port}`;

    assert.equal(localServer.server.keepAliveTimeout >= 60_000, true);

    const sseAbort = new AbortController();
    try {
      const reg = await fetch(`${base}/api/auth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ phone: '0955555555', password: 'password5', displayName: 'Delta User' }),
      });
      const cookie = reg.headers.get('set-cookie')!.split(';')[0]!;

      const b = ((await (await fetch(`${base}/api/bots`, { method: 'POST', headers: { Cookie: cookie } })).json()) as {
        bot: { id: string };
      }).bot;
      await waitFor(() => pool.get(b.id).status === 'qr');
      const s = gw.complete(0, '520001', 'Bot Delta');
      await waitFor(() => pool.get(b.id).status === 'online');

      await fetch(`${base}/api/filters`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json', Cookie: cookie },
        body: JSON.stringify({
          enabled: true,
          groupIds: ['1001'],
          includeKeywords: ['Hải Phòng'],
          autoAccept: false,
        }),
      });

      const sseRes = await fetch(`${base}/api/events`, {
        headers: { Cookie: cookie },
        signal: sseAbort.signal,
      });
      assert.equal(sseRes.status, 200);
      const reader = sseRes.body!.getReader();
      const decoder = new TextDecoder();
      let buffer = '';
      const receivedEvents: Array<{ event: string; data: Record<string, unknown> }> = [];

      const pump = (async () => {
        try {
          while (true) {
            const { value, done } = await reader.read();
            if (done) break;
            buffer += decoder.decode(value, { stream: true });
            let sep;
            while ((sep = buffer.indexOf('\n\n')) !== -1) {
              const rawFrame = buffer.slice(0, sep);
              buffer = buffer.slice(sep + 2);
              let ev = 'message';
              let dataStr = '';
              for (const line of rawFrame.split('\n')) {
                if (line.startsWith('event:')) ev = line.slice(6).trim();
                else if (line.startsWith('data:')) dataStr += line.slice(5).trim();
              }
              if (dataStr) {
                receivedEvents.push({ event: ev, data: JSON.parse(dataStr) as Record<string, unknown> });
              }
            }
          }
        } catch {
          // Expected abort on teardown.
        }
      })();

      // Initial snapshot sends full `messages` event.
      await waitFor(() => receivedEvents.some((e) => e.event === 'messages'));
      const snapshotCountBefore = receivedEvents.filter((e) => e.event === 'messages').length;

      // Incoming matched order must stream as lightweight `msg_add` delta!
      s.emitGroupText('1001', 'delta-1', 'driver-1', 'Bác Tài', '2 khách đi Hải Phòng 400k');
      await waitFor(() => receivedEvents.some((e) => e.event === 'msg_add'));
      const addEvent = receivedEvents.find((e) => e.event === 'msg_add')!;
      const addedMsg = addEvent.data.message as { id: string; msgId: string; matched: boolean };
      assert.equal(addedMsg.msgId, 'delta-1');
      assert.equal(addedMsg.matched, true);
      assert.equal(receivedEvents.filter((e) => e.event === 'messages').length, snapshotCountBefore);

      // Accepting order must stream as `msg_update` delta with protocol='h2', edgeIp, pingRttMs, and wsLagMs!
      const acc = await fetch(`${base}/api/messages/${addedMsg.id}/accept`, {
        method: 'POST',
        headers: { Cookie: cookie },
      });
      assert.equal(acc.status, 200);
      await waitFor(() => receivedEvents.some((e) => e.event === 'msg_update'));
      const updEvent = receivedEvents.find((e) => e.event === 'msg_update')!;
      const updatedMsg = updEvent.data.message as {
        id: string;
        status: string;
        replyProtocol: string;
        replyEdgeIp: string;
        replyPingMs: number;
        wsLagMs: number;
      };
      assert.equal(updatedMsg.id, addedMsg.id);
      assert.equal(updatedMsg.status, 'accepted');
      assert.equal(updatedMsg.replyProtocol, 'h2');
      assert.equal(updatedMsg.replyEdgeIp, '49.213.114.19');
      assert.equal(updatedMsg.replyPingMs, 3.2);
      assert.equal(typeof updatedMsg.wsLagMs === 'number' && updatedMsg.wsLagMs >= 20, true);

      sseAbort.abort();
      await pump;
    } finally {
      sseAbort.abort();
      pool.shutdown();
      await localServer.close();
    }
  });
});
