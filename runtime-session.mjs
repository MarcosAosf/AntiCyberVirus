import { randomUUID } from 'node:crypto';
import { readFile, unlink } from 'node:fs/promises';
import path from 'node:path';
import { privateDirectory } from './private-directory.mjs';
import { writeAtomicJson } from './atomic-json.mjs';

export class RuntimeSession {
  constructor(directory) { this.directory = path.join(directory, 'runtime'); this.filename = path.join(this.directory, 'session.json'); this.id = randomUUID(); }
  async publish({ port, token, version }) {
    await privateDirectory(this.directory);
    await writeAtomicJson(this.filename, { protocol: 1, product: 'AntiCyberVirus', session: this.id, pid: process.pid, version, url: `http://127.0.0.1:${port}/?token=${token}`, startedAt: new Date().toISOString() });
  }
  async close() {
    try { const record = JSON.parse(await readFile(this.filename, 'utf8')); if (record.session === this.id) await unlink(this.filename); }
    catch (error) { if (error.code !== 'ENOENT') throw error; }
  }
}
