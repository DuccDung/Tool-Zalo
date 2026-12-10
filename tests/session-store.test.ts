import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, it } from 'node:test';
import { SessionStore, SessionStoreError } from '../src/session-store.js';
import type { SavedSession } from '../src/types.js';

const tempDirs: string[] = [];

function createTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'tool-zalo-store-'));
  tempDirs.push(dir);
  return dir;
}

function makeSession(accountId = '100001', displayName = 'Bot Mot'): SavedSession {
  return {
    accountId,
    displayName,
    credentials: {
      imei: 'test-imei-123',
      userAgent: 'Mozilla/5.0 Test',
      cookie: [{ key: 'zpw_sek', value: 'secret-token', domain: '.zalo.me', path: '/' }],
    },
  };
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('SessionStore', () => {
  it('auto-generates encryption key and round-trips encrypted session', () => {
    const dir = createTempDir();
    const store = new SessionStore(dir);
    const botId = randomUUID();
    const session = makeSession('888001', 'Nguyen Van A');

    assert.equal(store.hasSession(botId), false);
    store.saveSession(botId, session);
    assert.equal(store.hasSession(botId), true);
    assert.equal(existsSync(store.keyFile), true);

    // Ensure ciphertext on disk does not contain plaintext cookie secrets.
    const rawOnDisk = readFileSync(join(store.sessionsDir, `${botId}.enc`), 'utf8');
    assert.equal(rawOnDisk.includes('secret-token'), false);

    // Re-open store from disk to verify persistence across process restarts.
    const reopened = new SessionStore(dir);
    const restored = reopened.readSession(botId, '888001');
    assert.deepEqual(restored, session);
  });

  it('supports explicit env key without creating key file', () => {
    const dir = createTempDir();
    const envKey = randomBytes(32).toString('base64');
    const store = new SessionStore(dir, envKey);
    const botId = randomUUID();

    store.saveSession(botId, makeSession('888002', 'Bot Env'));
    assert.equal(existsSync(store.keyFile), false);

    const restored = new SessionStore(dir, envKey).readSession(botId, '888002');
    assert.equal(restored.accountId, '888002');
  });

  it('rejects tampered ciphertext, mismatched accountId, or swapped botId file', () => {
    const dir = createTempDir();
    const store = new SessionStore(dir);
    const botA = randomUUID();
    const botB = randomUUID();

    store.saveSession(botA, makeSession('111111', 'Bot A'));

    assert.throws(
      () => store.readSession(botA, '222222'),
      (err: unknown) => err instanceof SessionStoreError && err.kind === 'identity',
    );

    // Copy botA encrypted file to botB -> must fail AAD / botId check.
    const raw = readFileSync(join(store.sessionsDir, `${botA}.enc`), 'utf8');
    writeFileSync(join(store.sessionsDir, `${botB}.enc`), raw);
    assert.throws(
      () => store.readSession(botB, '111111'),
      (err: unknown) => err instanceof SessionStoreError && err.kind === 'corrupt',
    );

    // Tamper encrypted data in botA.
    const parsed = JSON.parse(raw) as { data: string };
    const buf = Buffer.from(parsed.data, 'base64');
    buf[0] = (buf[0]! ^ 0xff) & 0xff;
    parsed.data = buf.toString('base64');
    writeFileSync(join(store.sessionsDir, `${botA}.enc`), JSON.stringify(parsed));

    assert.throws(
      () => store.readSession(botA, '111111'),
      (err: unknown) => err instanceof SessionStoreError && err.kind === 'corrupt',
    );
  });

  it('saves and loads bots metadata and deletes session cleanly', () => {
    const dir = createTempDir();
    const store = new SessionStore(dir);
    const botId = randomUUID();
    const ownerId = randomUUID();
    const bots = [
      {
        id: botId,
        ownerId,
        accountId: '999001',
        displayName: 'Bot 1',
        autoStart: true,
        createdAt: new Date().toISOString(),
      },
    ];

    store.saveBots(bots);
    assert.deepEqual(store.loadBots(), bots);

    // Backward compatibility: legacy bots.json entries without ownerId load with ownerId = null.
    const legacy = {
      version: 1,
      bots: [{ id: botId, accountId: '999001', displayName: 'Bot 1', autoStart: true, createdAt: bots[0]!.createdAt }],
    };
    writeFileSync(store.botsFile, JSON.stringify(legacy));
    assert.equal(store.loadBots()[0]!.ownerId, null);

    store.saveSession(botId, makeSession('999001', 'Bot 1'));
    assert.equal(store.hasSession(botId), true);
    store.deleteSession(botId);
    assert.equal(store.hasSession(botId), false);
  });

  it('serializes concurrent saveSessionAsync calls cleanly without corruption', async () => {
    const dir = createTempDir();
    const store = new SessionStore(dir);
    const botId = randomUUID();

    await Promise.all([
      store.saveSessionAsync(botId, makeSession('777001', 'Version 1')),
      store.saveSessionAsync(botId, makeSession('777001', 'Version 2')),
      store.saveSessionAsync(botId, makeSession('777001', 'Version 3')),
      store.saveSessionAsync(botId, makeSession('777001', 'Version 4')),
      store.saveSessionAsync(botId, makeSession('777001', 'Version 5')),
    ]);

    const restored = store.readSession(botId, '777001');
    assert.equal(restored.displayName, 'Version 5');
  });
});
