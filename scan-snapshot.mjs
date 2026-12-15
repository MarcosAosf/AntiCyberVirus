import { createHash, randomUUID } from 'node:crypto';
import { open, lstat, unlink, readdir } from 'node:fs/promises';
import path from 'node:path';
import { privateDirectory } from './private-directory.mjs';

export class SnapshotError extends Error {
  constructor(message, code) { super(message); this.code = code; }
}
export class SnapshotStore {
  constructor(directory, { maxBytes = 100 * 1024 * 1024 } = {}) { this.directory = directory; this.maxBytes = maxBytes; this.preparing = null; this.active = new Set(); }
  async prepare() {
    if (!this.preparing) this.preparing = privateDirectory(this.directory).catch(error => { this.preparing = null; throw error; });
    return this.preparing;
  }
  async create(file, { expectedSha256, signal } = {}) {
    signal?.throwIfAborted(); await this.prepare();
    const info = await lstat(file);
    if (!info.isFile() || info.isSymbolicLink()) throw new SnapshotError('O item não é um arquivo regular.', 'SCAN_CHANGED');
    if (info.size > this.maxBytes) throw new SnapshotError('Arquivo acima do limite de ' + Math.floor(this.maxBytes / 1024 / 1024) + ' MiB do motor ClamAV.', 'SCAN_LIMIT');
    let extension = path.extname(file); if (!/^\.[a-z0-9]{1,12}$/i.test(extension)) extension = '.bin';
    const snapshot = path.join(this.directory, randomUUID() + extension);
    let source, destination, bytes = 0;
    try {
      source = await open(file, 'r');
      const opened = await source.stat();
      if (!opened.isFile() || opened.size !== info.size || opened.mtimeMs !== info.mtimeMs || opened.birthtimeMs !== info.birthtimeMs) throw new SnapshotError('O arquivo mudou antes de preparar a análise.', 'SCAN_CHANGED');
      destination = await open(snapshot, 'wx', 0o600); this.active.add(snapshot);
      const hash = createHash('sha256');
      const buffer = Buffer.allocUnsafe(256 * 1024);
      for (;;) {
        signal?.throwIfAborted();
        const { bytesRead } = await source.read(buffer, 0, buffer.length, null);
        if (!bytesRead) break;
        bytes += bytesRead;
        if (bytes > this.maxBytes) throw new SnapshotError('O arquivo cresceu além do limite durante a leitura.', 'SCAN_LIMIT');
        hash.update(buffer.subarray(0, bytesRead));
        let written = 0;
        while (written < bytesRead) { const result = await destination.write(buffer, written, bytesRead - written, null); if (!result.bytesWritten) throw new Error('Não foi possível preservar a cópia de análise.'); written += result.bytesWritten; }
      }
      const digest = hash.digest('hex'), after = await source.stat();
      if (after.size !== opened.size || after.mtimeMs !== opened.mtimeMs || bytes !== opened.size || (expectedSha256 && digest !== expectedSha256)) throw new SnapshotError('O conteúdo mudou em relação à análise estática.', 'SCAN_CHANGED');
      await destination.sync(); await destination.close(); destination = null; await source.close(); source = null;
      return { path: snapshot, sha256: digest, bytes, release: async () => {
        for (let attempt = 0; ; attempt++) {
          try { await unlink(snapshot); break; }
          catch (error) {
            if (error.code === 'ENOENT') break;
            if (!['EPERM', 'EBUSY', 'EACCES'].includes(error.code) || attempt >= 20) throw error;
            await new Promise(resolve => setTimeout(resolve, 50));
          }
        }
        this.active.delete(snapshot);
      } };
    } catch (error) {
      if (destination) await destination.close().catch(() => {}); if (source) await source.close().catch(() => {});
      await unlink(snapshot).catch(() => {}); this.active.delete(snapshot); throw error;
    }
  }
  async discardOrphans() {
    await this.prepare();
    for (const name of await readdir(this.directory)) {
      if (!/^[a-f0-9-]{36}\.[a-z0-9]{1,12}$/i.test(name)) continue;
      const file = path.join(this.directory, name); if (this.active.has(file)) continue;
      const info = await lstat(file);
      // Only application-created regular snapshots; never recurse or follow links.
      if (info.isFile() && !info.isSymbolicLink()) await unlink(file);
    }
  }
}
