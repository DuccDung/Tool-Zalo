import { createHash, randomBytes, randomUUID, scryptSync, timingSafeEqual } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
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
        // ignore cleanup error
      }
    }
  }
}

function sha256(value: string): string {
  return createHash('sha256').update(value).digest('hex');
}

function hashPassword(password: string, saltHex: string): string {
  return scryptSync(password, saltHex, 64).toString('hex');
}

function verifyPassword(password: string, saltHex: string, expectedHex: string): boolean {
  const actual = Buffer.from(hashPassword(password, saltHex), 'hex');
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
  private readonly sessions = new Map<string, StoredSession>();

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

  private saveUsers(): void {
    const payload: UsersFile = { version: 1, users: [...this.usersById.values()] };
    atomicWrite(this.usersFile, JSON.stringify(payload, null, 2));
  }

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

  private saveSessions(): void {
    const now = Date.now();
    for (const [hash, s] of this.sessions) {
      if (s.expiresAt <= now) this.sessions.delete(hash);
    }
    const payload: SessionsFile = { version: 1, sessions: [...this.sessions.values()] };
    atomicWrite(this.sessionsFile, JSON.stringify(payload));
  }

  private issueToken(userId: string): string {
    // Cap concurrent sessions per user to keep the file tiny.
    const existing = [...this.sessions.values()]
      .filter((s) => s.userId === userId)
      .sort((a, b) => a.expiresAt - b.expiresAt);
    while (existing.length >= MAX_SESSIONS_PER_USER) {
      const oldest = existing.shift();
      if (oldest) this.sessions.delete(oldest.tokenHash);
    }

    const token = randomBytes(32).toString('base64url');
    const tokenHash = sha256(token);
    this.sessions.set(tokenHash, {
      tokenHash,
      userId,
      expiresAt: Date.now() + SESSION_TTL_MS,
    });
    this.saveSessions();
    return token;
  }

  userCount(): number {
    return this.usersById.size;
  }

  register(input: {
    phone: unknown;
    password: unknown;
    displayName?: unknown;
  }): { user: AuthUser; token: string; isFirstUser: boolean } {
    const phone = normalizePhone(input.phone);
    const password = validatePassword(input.password);
    const rawName = typeof input.displayName === 'string' ? input.displayName.trim().slice(0, 60) : '';
    const displayName = rawName || phone;

    if (this.usersByPhone.has(phone)) {
      throw new AuthError(409, 'Số điện thoại này đã được đăng ký.');
    }

    const isFirstUser = this.usersById.size === 0;
    const salt = randomBytes(16).toString('hex');
    const record: UserRecord = {
      id: randomUUID(),
      phone,
      displayName,
      passwordSalt: salt,
      passwordHash: hashPassword(password, salt),
      createdAt: new Date().toISOString(),
    };

    this.usersById.set(record.id, record);
    this.usersByPhone.set(record.phone, record);
    this.saveUsers();

    const token = this.issueToken(record.id);
    return { user: toAuthUser(record), token, isFirstUser };
  }

  login(input: { phone: unknown; password: unknown }): { user: AuthUser; token: string } {
    const phone = normalizePhone(input.phone);
    const password = typeof input.password === 'string' ? input.password : '';
    const record = this.usersByPhone.get(phone);
    if (!record || !password || !verifyPassword(password, record.passwordSalt, record.passwordHash)) {
      throw new AuthError(401, 'Số điện thoại hoặc mật khẩu không đúng.');
    }
    const token = this.issueToken(record.id);
    return { user: toAuthUser(record), token };
  }

  authenticate(token: string | undefined): AuthUser | null {
    if (!token) return null;
    const tokenHash = sha256(token);
    const session = this.sessions.get(tokenHash);
    if (!session) return null;
    if (session.expiresAt <= Date.now()) {
      this.sessions.delete(tokenHash);
      return null;
    }
    const record = this.usersById.get(session.userId);
    return record ? toAuthUser(record) : null;
  }

  logout(token: string | undefined): void {
    if (!token) return;
    const tokenHash = sha256(token);
    if (this.sessions.delete(tokenHash)) {
      this.saveSessions();
    }
  }
}
