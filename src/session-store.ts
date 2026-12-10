import { createCipheriv, createDecipheriv, randomBytes, randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { rename as renameAsync, unlink as unlinkAsync, writeFile as writeFileAsync } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import type { BotRecord, SavedSession } from './types.js';

export type SessionStoreErrorKind = 'missing' | 'corrupt' | 'identity' | 'storage';

export class SessionStoreError extends Error {
  constructor(
    public readonly kind: SessionStoreErrorKind,
    message: string,
  ) {
    super(message);
    this.name = 'SessionStoreError';
  }
}

interface EncryptedRecord {
  version: 1;
  botId: string;
  accountId: string;
  updatedAt: string;
  iv: string;
  tag: string;
  data: string;
}

interface BotsFile {
  version: 1;
  bots: BotRecord[];
}

const MAX_SESSION_BYTES = 1024 * 1024; // 1 MB
const BOT_ID_PATTERN = /^[a-f0-9-]{36}$/i;
const ACCOUNT_ID_PATTERN = /^\d{1,64}$/;

function atomicWrite(targetFile: string, content: string): void {
  const tempFile = `${targetFile}.${randomUUID()}.tmp`;
  try {
    writeFileSync(tempFile, content, { mode: 0o600, flag: 'wx', flush: true });
    renameSync(tempFile, targetFile);
  } finally {
    if (existsSync(tempFile)) {
      try {
        unlinkSync(tempFile);
      } catch {
        // Ignore best-effort temp cleanup failure.
      }
    }
  }
}

async function atomicWriteAsync(targetFile: string, content: string): Promise<void> {
  const tempFile = `${targetFile}.${randomUUID()}.tmp`;
  try {
    await writeFileAsync(tempFile, content, { mode: 0o600, flag: 'wx' });
    await renameAsync(tempFile, targetFile);
  } catch (error) {
    try {
      await unlinkAsync(tempFile);
    } catch {
      // Ignore best-effort temp cleanup failure.
    }
    throw error;
  }
}

function assertBotId(botId: string): void {
  if (!BOT_ID_PATTERN.test(botId)) {
    throw new SessionStoreError('storage', 'Mã bot không hợp lệ.');
  }
}

function parseKey(raw: string): Buffer {
  const trimmed = raw.trim();
  const buf = Buffer.from(trimmed, 'base64');
  if (buf.length !== 32 || buf.toString('base64') !== trimmed) {
    throw new SessionStoreError('storage', 'Khóa mã hóa phiên không hợp lệ (cần 32 byte Base64).');
  }
  return buf;
}

export class SessionStore {
  readonly dataDir: string;
  readonly sessionsDir: string;
  readonly botsFile: string;
  readonly keyFile: string;
  private cachedKey: Buffer | null = null;
  private readonly writeQueues = new Map<string, Promise<void>>();

  constructor(dataDir: string, private readonly envKey?: string) {
    this.dataDir = resolve(dataDir);
    this.sessionsDir = join(this.dataDir, 'sessions');
    this.botsFile = join(this.dataDir, 'bots.json');
    this.keyFile = join(this.dataDir, 'session.key');
    mkdirSync(this.dataDir, { recursive: true, mode: 0o700 });
    mkdirSync(this.sessionsDir, { recursive: true, mode: 0o700 });
  }

  private getKey(): Buffer {
    if (this.cachedKey) return this.cachedKey;
    if (this.envKey && this.envKey.trim()) {
      this.cachedKey = parseKey(this.envKey);
      return this.cachedKey;
    }
    if (existsSync(this.keyFile)) {
      if (statSync(this.keyFile).size > 256) {
        throw new SessionStoreError('storage', 'Tệp khóa phiên không hợp lệ.');
      }
      this.cachedKey = parseKey(readFileSync(this.keyFile, 'utf8'));
      return this.cachedKey;
    }
    const generated = randomBytes(32);
    atomicWrite(this.keyFile, generated.toString('base64'));
    this.cachedKey = generated;
    return generated;
  }

  private sessionPath(botId: string): string {
    assertBotId(botId);
    return join(this.sessionsDir, `${botId}.enc`);
  }

  loadBots(): BotRecord[] {
    if (!existsSync(this.botsFile)) return [];
    let parsed: unknown;
    try {
      parsed = JSON.parse(readFileSync(this.botsFile, 'utf8'));
    } catch {
      throw new SessionStoreError('corrupt', 'Không đọc được tệp danh sách bot (bots.json).');
    }
    const file = parsed as Partial<BotsFile>;
    if (file.version !== 1 || !Array.isArray(file.bots)) {
      throw new SessionStoreError('corrupt', 'Định dạng tệp bots.json không hợp lệ.');
    }
    const seen = new Set<string>();
    const result: BotRecord[] = [];
    for (const item of file.bots) {
      const ownerId =
        item && 'ownerId' in item && item.ownerId !== undefined ? item.ownerId : null;
      if (
        !item ||
        typeof item.id !== 'string' ||
        !BOT_ID_PATTERN.test(item.id) ||
        seen.has(item.id) ||
        (ownerId !== null && (typeof ownerId !== 'string' || !BOT_ID_PATTERN.test(ownerId))) ||
        (item.accountId !== null && (typeof item.accountId !== 'string' || !ACCOUNT_ID_PATTERN.test(item.accountId))) ||
        typeof item.displayName !== 'string' ||
        typeof item.autoStart !== 'boolean'
      ) {
        throw new SessionStoreError('corrupt', 'Bản ghi bot trong bots.json không hợp lệ.');
      }
      seen.add(item.id);
      result.push({
        id: item.id,
        ownerId,
        accountId: item.accountId,
        displayName: item.displayName,
        autoStart: item.autoStart,
        createdAt: typeof item.createdAt === 'string' ? item.createdAt : new Date().toISOString(),
      });
    }
    return result;
  }

  saveBots(bots: BotRecord[]): void {
    const payload: BotsFile = { version: 1, bots };
    try {
      atomicWrite(this.botsFile, JSON.stringify(payload, null, 2));
    } catch {
      throw new SessionStoreError('storage', 'Không ghi được tệp danh sách bot (bots.json).');
    }
  }

  hasSession(botId: string): boolean {
    if (!BOT_ID_PATTERN.test(botId)) return false;
    return existsSync(join(this.sessionsDir, `${botId}.enc`));
  }

  readSession(botId: string, expectedAccountId?: string | null): SavedSession {
    const file = this.sessionPath(botId);
    if (!existsSync(file)) {
      throw new SessionStoreError('missing', 'Chưa có phiên Zalo đã lưu. Hãy đăng nhập bằng QR.');
    }
    try {
      if (statSync(file).size > MAX_SESSION_BYTES * 2) {
        throw new Error('session file too large');
      }
      const record = JSON.parse(readFileSync(file, 'utf8')) as Partial<EncryptedRecord>;
      if (
        record.version !== 1 ||
        record.botId !== botId ||
        typeof record.accountId !== 'string' ||
        !ACCOUNT_ID_PATTERN.test(record.accountId) ||
        typeof record.iv !== 'string' ||
        typeof record.tag !== 'string' ||
        typeof record.data !== 'string'
      ) {
        throw new Error('invalid encrypted record');
      }
      if (expectedAccountId && record.accountId !== expectedAccountId) {
        throw new SessionStoreError('identity', 'Phiên đã lưu không khớp tài khoản Zalo của bot này.');
      }
      const key = this.getKey();
      const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(record.iv, 'base64'));
      decipher.setAAD(Buffer.from(JSON.stringify([1, botId, record.accountId])));
      decipher.setAuthTag(Buffer.from(record.tag, 'base64'));
      const plaintext = Buffer.concat([
        decipher.update(Buffer.from(record.data, 'base64')),
        decipher.final(),
      ]).toString('utf8');
      const session = JSON.parse(plaintext) as Partial<SavedSession>;
      if (
        session.accountId !== record.accountId ||
        typeof session.displayName !== 'string' ||
        !session.credentials ||
        typeof session.credentials.imei !== 'string' ||
        typeof session.credentials.userAgent !== 'string' ||
        !Array.isArray(session.credentials.cookie)
      ) {
        throw new Error('invalid session payload');
      }
      return session as SavedSession;
    } catch (error) {
      if (error instanceof SessionStoreError) throw error;
      throw new SessionStoreError(
        'corrupt',
        'Không đọc được phiên Zalo đã lưu. Kiểm tra khóa mã hóa hoặc đăng nhập lại bằng QR.',
      );
    }
  }

  private encodeSessionRecord(botId: string, session: SavedSession): { file: string; serialized: string } {
    const file = this.sessionPath(botId);
    if (!ACCOUNT_ID_PATTERN.test(session.accountId)) {
      throw new SessionStoreError('storage', 'UID tài khoản Zalo không hợp lệ.');
    }
    const key = this.getKey();
    const plaintext = Buffer.from(JSON.stringify(session), 'utf8');
    if (plaintext.length > MAX_SESSION_BYTES) {
      throw new Error('session payload too large');
    }
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(Buffer.from(JSON.stringify([1, botId, session.accountId])));
    const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const record: EncryptedRecord = {
      version: 1,
      botId,
      accountId: session.accountId,
      updatedAt: new Date().toISOString(),
      iv: iv.toString('base64'),
      tag: cipher.getAuthTag().toString('base64'),
      data: encrypted.toString('base64'),
    };
    return { file, serialized: JSON.stringify(record) };
  }

  saveSession(botId: string, session: SavedSession): void {
    try {
      const { file, serialized } = this.encodeSessionRecord(botId, session);
      atomicWrite(file, serialized);
    } catch (error) {
      if (error instanceof SessionStoreError) throw error;
      throw new SessionStoreError('storage', 'Không lưu được phiên Zalo xuống đĩa.');
    }
  }

  saveSessionAsync(botId: string, session: SavedSession): Promise<void> {
    let encoded: { file: string; serialized: string };
    try {
      encoded = this.encodeSessionRecord(botId, session);
    } catch (error) {
      if (error instanceof SessionStoreError) return Promise.reject(error);
      return Promise.reject(new SessionStoreError('storage', 'Không lưu được phiên Zalo xuống đĩa.'));
    }

    const previous = this.writeQueues.get(botId) ?? Promise.resolve();
    const next = previous
      .catch(() => undefined)
      .then(() => atomicWriteAsync(encoded.file, encoded.serialized))
      .catch((error) => {
        if (error instanceof SessionStoreError) throw error;
        throw new SessionStoreError('storage', 'Không lưu được phiên Zalo xuống đĩa.');
      });

    const tracker = next.then(
      () => undefined,
      () => undefined,
    );
    this.writeQueues.set(botId, tracker);
    void tracker.finally(() => {
      if (this.writeQueues.get(botId) === tracker) {
        this.writeQueues.delete(botId);
      }
    });

    return next;
  }

  deleteSession(botId: string): void {
    const file = this.sessionPath(botId);
    if (existsSync(file)) {
      unlinkSync(file);
    }
  }
}
