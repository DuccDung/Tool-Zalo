import { randomUUID } from 'node:crypto';
import { rename, unlink, writeFile } from 'node:fs/promises';

export async function atomicWrite(target: string, content: string): Promise<void> {
  const temporary = `${target}.${randomUUID()}.tmp`;
  try {
    await writeFile(temporary, content, { mode: 0o600, flag: 'wx', flush: true });
    await rename(temporary, target);
  } catch (error) {
    await unlink(temporary).catch(() => undefined);
    throw error;
  }
}

export class WriteQueue {
  private pending = Promise.resolve();

  run<T>(write: () => Promise<T>): Promise<T> {
    const result = this.pending.then(write);
    this.pending = result.then(() => undefined, () => undefined);
    return result;
  }

  flush(): Promise<void> {
    return this.pending;
  }
}
