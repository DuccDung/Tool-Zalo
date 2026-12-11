import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmdirSync, rmSync, writeFileSync } from 'node:fs';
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
import { ReplyFailure } from '../src/types.js';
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
  loseNextConfirmation = false;
  refuseNextReply = false;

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
    if (this.refuseNextReply) {
      this.refuseNextReply = false;
      const failure = new ReplyFailure('retryable', 'Stream chưa được xử lý.');
      failure.attempts = [{
        protocol: 'h2', edge: '192.0.2.10', reusedSocket: true,
        responseHeadersMs: null, totalMs: 3, outcome: 'retryable', retryReason: 'h2-refused-stream',
      }];
      throw failure;
    }
    this.replied.push({ target, text, quote, mention });
    if (this.loseNextConfirmation) {
      this.loseNextConfirmation = false;
      throw new Error('Zalo timeout');
    }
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
      wsEndpoint: 'ws.example.test (192.0.2.10)',
      wsLagMs: 25,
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

  it('persists per-user filter settings across restarts', async () => {
    const dir = createTempDir();
    const store1 = new FilterStore(dir);
    const saved = await store1.update('user-1', {
      groupIds: ['1001', '1002'],
      includeKeywords: ['Hà Nội', 'hà nội', 'Nội Bài'],
      excludeKeywords: ['chốt'],
      pickupLocations: ['  Mỹ   Đình ', 'mỹ đình', 'Bến xe, Hà Nội'],
      dropoffLocation: 'Bắc Giang',
      replyText: 'Nhận nhé bác!',
      autoAccept: true,
    });
    assert.deepEqual(saved.includeKeywords, ['Hà Nội', 'Nội Bài']);
    assert.deepEqual(saved.pickupLocations, ['Mỹ Đình', 'Bến xe, Hà Nội']);
    assert.deepEqual(saved.dropoffLocations, ['Bắc Giang']);
    assert.equal(saved.pickupLocation, 'Mỹ Đình');
    assert.equal(saved.dropoffLocation, 'Bắc Giang');
    assert.equal(saved.replyText, 'Nhận nhé bác!');

    const store2 = new FilterStore(dir);
    assert.deepEqual(store2.get('user-1'), saved);
    assert.equal(store2.get('user-2').autoAccept, false);

    const cleared = await store2.update('user-1', { pickupLocations: [], pickupLocation: saved.pickupLocation });
    assert.deepEqual(cleared.pickupLocations, []);
    assert.equal(cleared.pickupLocation, '');
    assert.deepEqual(cleared.dropoffLocations, ['Bắc Giang']);
  });

  it('loads saved filters with missing or scalar route settings', () => {
    const dir = createTempDir();
    const { file } = new FilterStore(dir);
    writeFileSync(file, JSON.stringify({
      version: 1,
      byUser: {
        'user-1': { includeKeywords: ['300k'], autoAccept: true },
        'user-2': { pickupLocation: 'Quận 1', dropoffLocation: 'Bình Thạnh, TP HCM' },
      },
    }));
    const store = new FilterStore(dir);
    const saved = store.get('user-1');
    assert.deepEqual(saved.pickupLocations, []);
    assert.deepEqual(saved.dropoffLocations, []);
    assert.equal(saved.autoAccept, true);
    assert.equal(evaluateFilter(store.getCompiled('user-1'), '1001', '1 khách 300k').matched, true);
    assert.deepEqual(store.get('user-2').pickupLocations, ['Quận 1']);
    assert.deepEqual(store.get('user-2').dropoffLocations, ['Bình Thạnh, TP HCM']);
    assert.equal(evaluateFilter(store.getCompiled('user-2'), '1001', 'Quận 1 → Bình Thạnh, TP HCM').matched, true);
  });

  it('publishes only saved filters and composes concurrent patches in order', async () => {
    const dir = createTempDir();
    const store = new FilterStore(dir);
    mkdirSync(store.file);
    await assert.rejects(store.update('user-1', { autoAccept: true }));
    assert.equal(store.peek('user-1').autoAccept, false);
    rmdirSync(store.file);
    await Promise.all([
      store.update('user-1', { includeKeywords: ['Hà Nội'] }),
      store.update('user-1', { autoAccept: true }),
    ]);
    const saved = new FilterStore(dir).get('user-1');
    assert.deepEqual(saved.includeKeywords, ['Hà Nội']);
    assert.equal(saved.autoAccept, true);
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

  it('matches locations in order with optional spacing, accents, and casing', () => {
    const settings = {
      ...defaultFilterSettings(),
      pickupLocations: ['Quận 1'],
      dropoffLocations: ['Bình Thạnh'],
      excludeKeywords: ['đã nhận'],
    };
    const compiled = compileFilter(settings);
    for (const content of [
      'Điểm đón: Quận 1\r\nĐiểm trả: Bình Thạnh',
      '1 khách QUAN 1 -> BINH THANH',
      '2 khách Quận 1 tầm 7h qua Bình Thạnh 300k'.normalize('NFD'),
      'Quận 1 - Bình Thạnh',
      'Quận 1 và Bình Thạnh',
      'qUan1 qua binhthanh',
      'quan1binhthanh',
      'quận1\tbìnhthạnh',
      'Bình Thạnh, Quận 1 7h Bình Thạnh',
    ]) {
      assert.equal(evaluateFilter(compiled, '1001', content).matched, true, content);
    }
    for (const content of [
      'Bình Thạnh → Quận 1',
      'Đón: Bình Thạnh Trả: Quận 1',
      'binhthanhquan1',
      '1 khách Quận 1',
      '1 khách Bình Thạnh',
      'Quận 12 → Bình Thạnh',
      'quan12binhthanh',
      'Quận 1 → Bình Thạnh đã nhận',
    ]) {
      assert.equal(evaluateFilter(compiled, '1001', content).matched, false, content);
    }
    const pickupOnly = compileFilter({ ...settings, dropoffLocations: [] });
    assert.equal(evaluateFilter(pickupOnly, '1001', '1 khách quan1').matched, true);
    assert.equal(evaluateFilter(pickupOnly, '1001', '1 khách quan12').matched, false);
    const dropoffOnly = compileFilter({ ...settings, pickupLocations: [] });
    assert.equal(evaluateFilter(dropoffOnly, '1001', '1 khách binhthanh').matched, true);
    assert.equal(evaluateFilter(dropoffOnly, '1001', '1 khách quan1').matched, false);

    const compactSettings = compileFilter({ ...settings, pickupLocations: ['quan1'], dropoffLocations: ['binhthanh'] });
    assert.equal(evaluateFilter(compactSettings, '1001', 'Quận 1 có khách tới Bình Thạnh').matched, true);
    const withKeyword = compileFilter({ ...settings, includeKeywords: ['gấp'] });
    assert.equal(evaluateFilter(withKeyword, '1001', 'quan1binhthanh').matched, false);
    assert.equal(evaluateFilter(withKeyword, '1001', 'quan1binhthanh gấp').matched, true);
  });

  it('keeps address numbers distinct and requires separate matches for identical locations', () => {
    const settings = { ...defaultFilterSettings(), pickupLocations: ['12 Lê Lợi'], dropoffLocations: ['Quận 1'] };
    const compiled = compileFilter(settings);
    assert.equal(evaluateFilter(compiled, '1001', '12leloi quan1').matched, true);
    assert.equal(evaluateFilter(compiled, '1001', '112leloi quan1').matched, false);

    const adjacentNumbers = compileFilter({ ...settings, pickupLocations: ['12 3/2'] });
    assert.equal(evaluateFilter(adjacentNumbers, '1001', '12 3/2 quan1').matched, true);
    assert.equal(evaluateFilter(adjacentNumbers, '1001', '123/2 quan1').matched, false);

    const sameLocation = compileFilter({ ...settings, pickupLocations: settings.dropoffLocations });
    assert.equal(evaluateFilter(sameLocation, '1001', 'quan1').matched, false);
    assert.equal(evaluateFilter(sameLocation, '1001', 'quan1quan1').matched, true);
  });

  it('accepts any selected pickup followed by any selected dropoff', () => {
    const compiled = compileFilter({
      ...defaultFilterSettings(),
      pickupLocations: ['Quận 1 Bình Thạnh', 'Quận 1', 'Quận 3'],
      dropoffLocations: ['Bình Thạnh', 'Gò Vấp'],
    });
    assert.equal(evaluateFilter(compiled, '1001', 'quan1binhthanh').matched, true);
    assert.equal(evaluateFilter(compiled, '1001', 'quan3govap').matched, true);
    assert.equal(evaluateFilter(compiled, '1001', 'govapquan3').matched, false);
    assert.equal(evaluateFilter(compiled, '1001', 'quan3tanbinh').matched, false);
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
      assert.match(accRes.headers.get('server-timing') ?? '', /^accept;dur=\d/);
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
      s1.emitGroupText('1001', 'old-order', 'driver-88', 'Lê Minh', '2 khách đi Bắc Giang');
      const routeFilter = await fetch(`${base}/api/filters`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json', Cookie: cookieA },
        body: JSON.stringify({
          autoAccept: true, includeKeywords: [],
          pickupLocations: ['Cầu Giấy', 'Mỹ Đình'],
          dropoffLocations: ['Bắc Ninh', 'Bắc Giang'],
        }),
      });
      assert.equal(routeFilter.status, 200);
      const { filter } = await routeFilter.json();
      assert.deepEqual(filter.pickupLocations, ['Cầu Giấy', 'Mỹ Đình']);
      assert.deepEqual(filter.dropoffLocations, ['Bắc Ninh', 'Bắc Giang']);
      assert.equal(s1.replied.length, 1);

      s1.emitGroupText('1001', 'reverse-order', 'driver-88', 'Lê Minh', 'bacgiangmydinh');
      assert.equal(s1.replied.length, 1);
      s1.emitGroupText('1001', 'msg-200', 'driver-88', 'Lê Minh', '2 khách mydinhbacgiang 450k');
      await waitFor(() => s1.replied.length === 2);
      assert.equal(s1.replied[1]!.quote, true);
      assert.equal(s1.replied[1]!.mention, false);
      assert.equal(s1.replied[1]!.target.quote.msgId, 'msg-200');
      const listAfterAuto = (await (await fetch(`${base}/api/messages`, { headers: { Cookie: cookieA } })).json()) as {
        messages: Array<{ msgId: string; matched: boolean; status: string; replyMode: string }>;
      };
      assert.equal(listAfterAuto.messages.find((m) => m.msgId === 'old-order')?.matched, false);
      const reverse = listAfterAuto.messages.find((m) => m.msgId === 'reverse-order');
      assert.equal(reverse?.matched, false);
      assert.equal(reverse?.status, 'new');
      const autoMsg = listAfterAuto.messages.find((m) => m.msgId === 'msg-200')!;
      assert.equal(autoMsg.matched, true);
      assert.equal(autoMsg.status, 'accepted');
      assert.equal(autoMsg.replyMode, 'auto');

      const patch = await fetch(`${base}/api/filters`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json', Cookie: cookieA },
        body: JSON.stringify({ excludeKeywords: ['đã nhận'], fallbackBot: true }),
      });
      assert.equal(patch.status, 200);
      s1.emitGroupText('1001', 'long-order', 'driver-88', 'Lê Minh',
        `2 khách Mỹ Đình đi Bắc Giang ${' '.repeat(2050)}đã nhận`);
      const afterLong = await (await fetch(`${base}/api/messages`, { headers: { Cookie: cookieA } })).json();
      const longOrder = afterLong.messages.find((m: { msgId: string }) => m.msgId === 'long-order');
      assert.equal(longOrder?.matched, false);
      assert.equal(longOrder?.content.length, 2000);
      assert.equal(s1.replied.length, 2);

      s1.loseNextConfirmation = true;
      s1.emitGroupText('1001', 'unknown-order', 'driver-88', 'Lê Minh', '2 khách Mỹ Đình đi Bắc Giang 350k');
      s2.emitGroupText('1001', 'unknown-order', 'driver-88', 'Lê Minh', '2 khách Mỹ Đình đi Bắc Giang 350k');
      const afterTimeout = await (await fetch(`${base}/api/messages`, { headers: { Cookie: cookieA } })).json();
      const unknown = afterTimeout.messages.find((m: { msgId: string }) => m.msgId === 'unknown-order');
      assert.equal(unknown.status, 'unknown');
      assert.equal(unknown.replyCanRetry, false);
      const retry = await fetch(`${base}/api/messages/${unknown.id}/accept`, {
        method: 'POST',
        headers: { Cookie: cookieA },
      });
      assert.equal((await retry.json()).message.status, 'unknown');
      assert.equal(s1.replied.length, 3);
      assert.equal(s2.replied.length, 0);

      s1.refuseNextReply = true;
      s1.emitGroupText('1001', 'fallback-order', 'driver-88', 'Lê Minh', '2 khách Mỹ Đình đi Bắc Giang 350k');
      s2.emitGroupText('1001', 'fallback-order', 'driver-88', 'Lê Minh', '2 khách Mỹ Đình đi Bắc Giang 350k');
      await waitFor(() => s2.replied.length === 1);
      const afterFallback = await (await fetch(`${base}/api/messages`, { headers: { Cookie: cookieA } })).json();
      const fallback = afterFallback.messages.find((m: { msgId: string }) => m.msgId === 'fallback-order');
      assert.equal(fallback.status, 'accepted');
      assert.equal(fallback.replyBotAccountId, s2.accountId);
      assert.equal(s1.replied.length, 3);
      assert.equal(s2.replied[0]?.target.quote.msgId, 'fallback-order');

      const stats = await (await fetch(`${base}/api/reply-stats`, { headers: { Cookie: cookieA } })).json();
      assert.equal(stats.auto.count, 3);
      assert.equal(stats.auto.confirmed, 2);
      assert.equal(stats.auto.unknown, 1);
      assert.equal(stats.auto.backupUsed, 1);
      assert.deepEqual(stats.auto.wsLagMs, { count: 3, p50: 25, p95: 25, p99: 25 });
      assert.deepEqual(stats.auto.ingress, [{
        endpoint: 'ws.example.test (192.0.2.10)', count: 3, wsLagMs: stats.auto.wsLagMs,
      }]);
      assert.deepEqual(stats.auto.retryReasons, { 'h2-refused-stream': 1 });
      assert.equal(stats.manual.count, 1);
      assert.deepEqual(stats.manual.ingress, []);
      const otherStats = await (await fetch(`${base}/api/reply-stats`, { headers: { Cookie: cookieB } })).json();
      assert.equal(otherStats.auto.count, 0);
      assert.deepEqual(otherStats.auto.ingress, []);
      assert.deepEqual(otherStats.auto.retryReasons, {});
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
      await waitFor(() => receivedEvents.filter((e) => e.event === 'msg_update').length >= 2);
      const [pendingEvent, updEvent] = receivedEvents.filter((e) => e.event === 'msg_update');
      assert.equal((pendingEvent!.data.message as { status: string }).status, 'accepting');
      const updatedMsg = updEvent!.data.message as {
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
