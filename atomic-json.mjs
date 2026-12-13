import { randomUUID } from 'node:crypto';
import { mkdir, open, rename, unlink, readFile, lstat } from 'node:fs/promises';
import path from 'node:path';

export async function readBoundedJson(filename, maxBytes = 8 * 1024 * 1024) {
  const info = await lstat(filename);
  if (!info.isFile() || info.isSymbolicLink() || info.size > maxBytes) throw new Error('Registro local inválido ou acima do limite.');
  return JSON.parse(await readFile(filename, 'utf8'));
}
export async function writeAtomicJson(filename, value) {
  await mkdir(path.dirname(filename), { recursive: true, mode: 0o700 });
  const temporary = filename + '.' + randomUUID() + '.tmp';
  let handle;
  try {
    handle = await open(temporary, 'wx', 0o600);
    await handle.writeFile(JSON.stringify(value)); await handle.sync(); await handle.close(); handle = null;
    await rename(temporary, filename);
  } finally { if (handle) await handle.close(); await unlink(temporary).catch(() => {}); }
}

// Serializes snapshots, keeps a failed write observable, and allows callers to await durability.
export class JsonJournal {
  constructor(filename) { this.filename = filename; this.tail = Promise.resolve(); this.error = null; }
  write(value) {
    const snapshot = structuredClone(value);
    const pending = this.tail.then(() => writeAtomicJson(this.filename, snapshot));
    this.tail = pending.catch(error => { this.error = error.message; });
    pending.then(() => { this.error = null; }, () => {});
    return pending;
  }
  async read(maxBytes) { return readBoundedJson(this.filename, maxBytes); }
}
