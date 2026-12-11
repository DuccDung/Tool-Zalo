import { createHash, randomBytes, randomUUID, scrypt, timingSafeEqual } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { atomicWrite, WriteQueue } from './atomic-write.js';
import type { AuthUser } from './types.js';

export class AuthError extends Error {
  constructor(
    public readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = 'AuthError';
  }
}

interface UserRecord {
  id: string;
  phone: string;
  displayName: string;
  passwordSalt: string;
  passwordHash: string;
  createdAt: string;
}

interface UsersFile {
  version: 1;
  users: UserRecord[];
}

interface StoredSession {
  tokenHash: string;
  userId: string;
  expiresAt: number;
}

interface SessionsFile {
  version: 1;
  sessions: StoredSession[];
}

const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
const MAX_SESSIONS_PER_USER = 10;

function derivePassword(password: string, salt: string): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scrypt(password, salt, 64, (error, key) => {
      if (error) reject(error);
      else resolve(key);
    });
  });
}

function sha256(value: string): string {
  return createHash('sha256').update(value).digest('hex');
}

async function verifyPassword(password: string, saltHex: string, expectedHex: string): Promise<boolean> {
  const actual = await derivePassword(password, saltHex);
  const expected = Buffer.from(expectedHex, 'hex');
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

export function normalizePhone(raw: unknown): string {
  if (typeof raw !== 'string') {
    throw new AuthError(400, 'Vui lòng nhập số điện thoại.');
  }
  let cleaned = raw.trim().replace(/[\s.()-]+/g, '');
  if (/^\+84\d{9,10}$/.test(cleaned)) {
    cleaned = '0' + cleaned.slice(3);
  } else if (/^84\d{9,10}$/.test(cleaned)) {
    cleaned = '0' + cleaned.slice(2);
  }
  if (!/^\d{9,12}$/.test(cleaned)) {
    throw new AuthError(400, 'Số điện thoại không hợp lệ (cần từ 9 đến 12 chữ số).');
  }
  return cleaned;
}

function validatePassword(raw: unknown): string {
  if (typeof raw !== 'string' || raw.length < 6) {
    throw new AuthError(400, 'Mật khẩu phải có ít nhất 6 ký tự.');
  }
  if (raw.length > 128) {
    throw new AuthError(400, 'Mật khẩu tối đa 128 ký tự.');
  }
  return raw;
}

function toAuthUser(record: UserRecord): AuthUser {
  return {
    id: record.id,
    phone: record.phone,
    displayName: record.displayName,
  };
}

export class AuthStore {
  readonly usersFile: string;
  readonly sessionsFile: string;
  private readonly usersById = new Map<string, UserRecord>();
  private readonly usersByPhone = new Map<string, UserRecord>();
  private sessions = new Map<string, StoredSession>();

  constructor(dataDir: string) {
    const dir = resolve(dataDir);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    this.usersFile = join(dir, 'users.json');
    this.sessionsFile = join(dir, 'auth-sessions.json');
    this.loadUsers();
    this.loadSessions();
  }

  private loadUsers(): void {
    if (!existsSync(this.usersFile)) return;
    let parsed: unknown;
    try {
      parsed = JSON.parse(readFileSync(this.usersFile, 'utf8'));
    } catch {
      throw new AuthError(500, 'Không đọc được tệp người dùng (users.json).');
    }
    const file = parsed as Partial<UsersFile>;
    if (file.version !== 1 || !Array.isArray(file.users)) {
      throw new AuthError(500, 'Định dạng tệp users.json không hợp lệ.');
    }
    for (const user of file.users) {
      if (
        !user ||
        typeof user.id !== 'string' ||
        typeof user.phone !== 'string' ||
        typeof user.displayName !== 'string' ||
        typeof user.passwordSalt !== 'string' ||
        typeof user.passwordHash !== 'string'
      ) {
        throw new AuthError(500, 'Bản ghi người dùng trong users.json không hợp lệ.');
      }
      this.usersById.set(user.id, user);
      this.usersByPhone.set(user.phone, user);
    }
  }

  private readonly writes = new WriteQueue();

  private loadSessions(): void {
    if (!existsSync(this.sessionsFile)) return;
    try {
      const parsed = JSON.parse(readFileSync(this.sessionsFile, 'utf8')) as Partial<SessionsFile>;
      if (parsed.version !== 1 || !Array.isArray(parsed.sessions)) return;
      const now = Date.now();
      for (const s of parsed.sessions) {
        if (
          s &&
          typeof s.tokenHash === 'string' &&
          typeof s.userId === 'string' &&
          typeof s.expiresAt === 'number' &&
          s.expiresAt > now &&
          this.usersById.has(s.userId)
        ) {
          this.sessions.set(s.tokenHash, s);
        }
      }
    } catch {
      // Corrupt auth-sessions file simply requires users to log in again.
    }
  }

  private saveSessions(sessions: Map<string, StoredSession>): Promise<void> {
    const payload: SessionsFile = { version: 1, sessions: [...sessions.values()] };
    return atomicWrite(this.sessionsFile, JSON.stringify(payload));
  }

  private activeSessions(): Map<string, StoredSession> {
    const now = Date.now();
    return new Map([...this.sessions].filter(([, session]) => session.expiresAt > now));
  }

  private issueToken(userId: string, sessions: Map<string, StoredSession>): string {
    // Cap concurrent sessions per user to keep the file tiny.
    const existing = [...sessions.values()]
      .filter((s) => s.userId === userId)
      .sort((a, b) => a.expiresAt - b.expiresAt);
    while (existing.length >= MAX_SESSIONS_PER_USER) {
      const oldest = existing.shift();
      if (oldest) sessions.delete(oldest.tokenHash);
    }

    const token = randomBytes(32).toString('base64url');
    const tokenHash = sha256(token);
    sessions.set(tokenHash, {
      tokenHash,
      userId,
      expiresAt: Date.now() + SESSION_TTL_MS,
    });
    return token;
  }

  userCount(): number {
    return this.usersById.size;
  }

  async register(input: {
    phone: unknown;
    password: unknown;
    displayName?: unknown;
  }): Promise<{ user: AuthUser; token: string; isFirstUser: boolean }> {
    const phone = normalizePhone(input.phone);
    const password = validatePassword(input.password);
    const rawName = typeof input.displayName === 'string' ? input.displayName.trim().slice(0, 60) : '';
    const displayName = rawName || phone;

    if (this.usersByPhone.has(phone)) {
      throw new AuthError(409, 'Số điện thoại này đã được đăng ký.');
    }

    const salt = randomBytes(16).toString('hex');
    const record: UserRecord = {
      id: randomUUID(),
      phone,
      displayName,
      passwordSalt: salt,
      passwordHash: (await derivePassword(password, salt)).toString('hex'),
      createdAt: new Date().toISOString(),
    };

    return this.writes.run(async () => {
      if (this.usersByPhone.has(phone)) {
        throw new AuthError(409, 'Số điện thoại này đã được đăng ký.');
      }
      const isFirstUser = this.usersById.size === 0;
      const sessions = this.activeSessions();
      const token = this.issueToken(record.id, sessions);
      const users: UsersFile = { version: 1, users: [...this.usersById.values(), record] };
      // An interrupted registration leaves at most a session for a user that does not exist.
      await this.saveSessions(sessions);
      await atomicWrite(this.usersFile, JSON.stringify(users, null, 2));
      this.usersById.set(record.id, record);
      this.usersByPhone.set(record.phone, record);
      this.sessions = sessions;
      return { user: toAuthUser(record), token, isFirstUser };
    });
  }

  async login(input: { phone: unknown; password: unknown }): Promise<{ user: AuthUser; token: string }> {
    const phone = normalizePhone(input.phone);
    const password = typeof input.password === 'string' ? input.password : '';
    const record = this.usersByPhone.get(phone);
    if (!record || !password || !await verifyPassword(password, record.passwordSalt, record.passwordHash)) {
      throw new AuthError(401, 'Số điện thoại hoặc mật khẩu không đúng.');
    }
    return this.writes.run(async () => {
      const sessions = this.activeSessions();
      const token = this.issueToken(record.id, sessions);
      await this.saveSessions(sessions);
      this.sessions = sessions;
      return { user: toAuthUser(record), token };
    });
  }

  authenticate(token: string | undefined): AuthUser | null {
    if (!token) return null;
    const tokenHash = sha256(token);
    const session = this.sessions.get(tokenHash);
    if (!session) return null;
    if (session.expiresAt <= Date.now()) {
      return null;
    }
    const record = this.usersById.get(session.userId);
    return record ? toAuthUser(record) : null;
  }

  async logout(token: string | undefined): Promise<void> {
    if (!token) return;
    const tokenHash = sha256(token);
    await this.writes.run(async () => {
      const sessions = this.activeSessions();
      if (!sessions.delete(tokenHash)) return;
      await this.saveSessions(sessions);
      this.sessions = sessions;
    });
  }

  flush(): Promise<void> {
    return this.writes.flush();
  }
}
