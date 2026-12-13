import { readFile, mkdir, writeFile, rename } from 'node:fs/promises';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { dataDirectory } from './operations.mjs';

// Cached static analysis is only reused AFTER hashing the entire file again.
export class StaticAnalysisCache {
  constructor(directory = dataDirectory()) { this.filename = path.join(directory, 'static-cache.json'); this.items = {}; this.dirty = false; }
  async load() {
    try {
      const parsed = JSON.parse(await readFile(this.filename, 'utf8'));
      if (parsed.version === 1 && parsed.items && typeof parsed.items === 'object') this.items = parsed.items;
    } catch { /* An optional cache is safely rebuilt if unavailable. */ }
    return this;
  }
  get(key) {
    const item = this.items[key];
    if (!item || Date.now() - item.at > 7 * 86400000 || !Array.isArray(item.value?.findings) || !item.value?.engine) return null;
    return structuredClone(item.value);
  }
  put(key, value) { this.items[key] = { at: Date.now(), value: structuredClone(value) }; this.dirty = true; }
  async save() {
    if (!this.dirty) return;
    const items = Object.fromEntries(Object.entries(this.items).sort((a, b) => b[1].at - a[1].at).slice(0, 3000));
    await mkdir(path.dirname(this.filename), { recursive: true });
    const temporary = this.filename + '.' + randomUUID() + '.tmp';
    await writeFile(temporary, JSON.stringify({ version: 1, items }), { flag: 'wx', mode: 0o600 });
    await rename(temporary, this.filename);
  }
}
