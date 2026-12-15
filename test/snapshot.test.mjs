import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, mkdir, writeFile, readFile, rm, symlink, lstat } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { SnapshotStore } from '../scan-snapshot.mjs';
async function fixture(t) {
  const root = await mkdtemp(path.join(os.tmpdir(), 'acv-snapshot-test-'));
  t.after(async () => { assert.equal(path.dirname(root), path.resolve(os.tmpdir())); assert.ok(path.basename(root).startsWith('acv-snapshot-test-')); await rm(root, { recursive: true, force: true }); });
  const store = new SnapshotStore(path.join(root, 'private'), { maxBytes: 1024 }); return { root, store };
}
test('snapshot preserva conteúdo verificado, continua estável após mudança da origem e é removido ao liberar', async t => {
  const { root, store } = await fixture(t), file = path.join(root, 'documento.txt');
  const content = 'conteúdo inicial'; await writeFile(file, content); const hash = createHash('sha256').update(content).digest('hex');
  const snapshot = await store.create(file, { expectedSha256: hash }); assert.equal(snapshot.sha256, hash);
  await writeFile(file, 'outra versão'); assert.equal(await readFile(snapshot.path, 'utf8'), content);
  await snapshot.release(); await assert.rejects(lstat(snapshot.path), { code: 'ENOENT' }); assert.equal(await readFile(file, 'utf8'), 'outra versão');
});
test('snapshot rejeita hash divergente, limite de tamanho e links sem modificar a origem', async t => {
  const { root, store } = await fixture(t), file = path.join(root, 'arquivo.txt'); await writeFile(file, 'preservado');
  await assert.rejects(store.create(file, { expectedSha256: '0'.repeat(64) }), { code: 'SCAN_CHANGED' });
  await writeFile(file, Buffer.alloc(1025)); await assert.rejects(store.create(file), { code: 'SCAN_LIMIT' }); assert.equal((await lstat(file)).size, 1025);
  const outside = path.join(root, 'outside'); await mkdir(outside); const link = path.join(root, 'link'); await symlink(outside, link, process.platform === 'win32' ? 'junction' : 'dir');
  await assert.rejects(store.create(link), { code: 'SCAN_CHANGED' });
});
test('limpeza de snapshots não percorre links nem apaga arquivos desconhecidos', async t => {
  const { root, store } = await fixture(t); await store.prepare();
  const keep = path.join(store.directory, 'arquivo-do-usuario.txt'); await writeFile(keep, 'manter');
  const orphan = path.join(store.directory, '00000000-0000-0000-0000-000000000001.bin'); await writeFile(orphan, 'snapshot órfão');
  await store.discardOrphans(); assert.equal(await readFile(keep, 'utf8'), 'manter'); await assert.rejects(lstat(orphan), { code: 'ENOENT' });
});
