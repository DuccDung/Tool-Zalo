import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, it } from 'node:test';
import { AuthError, AuthStore, normalizePhone } from '../src/auth-store.js';

const tempDirs: string[] = [];

function createTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'tool-zalo-auth-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('AuthStore', () => {
  it('normalizes phone formats consistently', () => {
    assert.equal(normalizePhone('0912 345 678'), '0912345678');
    assert.equal(normalizePhone('+84 912-345-678'), '0912345678');
    assert.equal(normalizePhone('84912345678'), '0912345678');
    assert.throws(
      () => normalizePhone('abc123'),
      (err: unknown) => err instanceof AuthError && err.status === 400,
    );
  });

  it('registers, logs in, persists sessions across restart, and logs out', async () => {
    const dir = createTempDir();
    const auth1 = new AuthStore(dir);

    const reg = await auth1.register({
      phone: '0987 654 321',
      password: 'password123',
      displayName: 'Minh',
    });
    assert.equal(reg.isFirstUser, true);
    assert.equal(reg.user.phone, '0987654321');
    assert.equal(reg.user.displayName, 'Minh');
    assert.deepEqual(auth1.authenticate(reg.token), reg.user);

    // Duplicate phone rejected with 409.
    await assert.rejects(
      () => auth1.register({ phone: '+84987654321', password: 'password123' }),
      (err: unknown) => err instanceof AuthError && err.status === 409,
    );

    // Wrong password rejected with 401.
    await assert.rejects(
      () => auth1.login({ phone: '0987654321', password: 'wrong' }),
      (err: unknown) => err instanceof AuthError && err.status === 401,
    );

    // Second user has isFirstUser = false.
    const reg2 = await auth1.register({ phone: '0900111222', password: 'secret2' });
    assert.equal(reg2.isFirstUser, false);
    assert.equal(reg2.user.displayName, '0900111222');

    // Reopen AuthStore from disk -> token still valid, login works.
    const auth2 = new AuthStore(dir);
    assert.deepEqual(auth2.authenticate(reg.token), reg.user);
    const loginRes = await auth2.login({ phone: '0987654321', password: 'password123' });
    assert.equal(loginRes.user.id, reg.user.id);

    // Logout revokes token immediately.
    await auth2.logout(loginRes.token);
    assert.equal(auth2.authenticate(loginRes.token), null);
  });

  it('serializes concurrent registrations and session updates', async () => {
    const dir = createTempDir();
    const auth = new AuthStore(dir);
    const input = { phone: '0987654321', password: 'password123' };
    const results = await Promise.allSettled([auth.register(input), auth.register(input)]);
    assert.equal(results.filter((result) => result.status === 'fulfilled').length, 1);
    const duplicate = results.find((result) => result.status === 'rejected');
    assert.equal(duplicate?.reason.status, 409);
    const [first, second] = await Promise.all([auth.login(input), auth.login(input)]);
    const reopened = new AuthStore(dir);
    assert.deepEqual(reopened.authenticate(first.token), first.user);
    assert.deepEqual(reopened.authenticate(second.token), second.user);
  });
});
