import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, mkdir, writeFile, rm, symlink } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import integrity from '../runtime-integrity.cjs';
import { ClamAVManager } from '../clamav.mjs';

async function fixture(t) {
  const root = await mkdtemp(path.join(os.tmpdir(), 'acv-integrity-test-'));
  t.after(async () => { assert.equal(path.dirname(root), path.resolve(os.tmpdir())); assert.ok(path.basename(root).startsWith('acv-integrity-test-')); await rm(root, { recursive: true, force: true }); });
  const expected = { version: 1, engineVersion: 'fixture', files: { 'engine.dll': createHash('sha256').update('not executable fixture').digest('hex') } };
  await writeFile(path.join(root, 'engine.dll'), 'not executable fixture');
  return { root, expected };
}
test('componentes: aceita conteúdo esperado e rejeita alteração, biblioteca extra e caminho fora da raiz', async t => {
  const { root, expected } = await fixture(t);
  assert.equal((await integrity.verifyRuntime(root, { expected })).state, 'verified');
  await writeFile(path.join(root, 'engine.dll'), 'alterado');
  await assert.rejects(integrity.verifyRuntime(root, { expected }), { code: 'RUNTIME_INTEGRITY' });
  await writeFile(path.join(root, 'engine.dll'), 'not executable fixture');
  await writeFile(path.join(root, 'unexpected.dll'), 'inert fixture');
  await assert.rejects(integrity.verifyRuntime(root, { expected }), /não reconhecido/);
  await rm(path.join(root, 'unexpected.dll'));
  await assert.rejects(integrity.verifyRuntime(root, { expected: { ...expected, files: { '../outside.dll': 'a'.repeat(64) } } }), /manifesto/);
});
test('componentes: junction não pode fornecer biblioteca do motor', async t => {
  const { root, expected } = await fixture(t), outside = path.join(root, 'outside'), component = path.join(root, 'component');
  await mkdir(outside); await writeFile(path.join(outside, 'engine.dll'), 'not executable fixture');
  await symlink(outside, component, process.platform === 'win32' ? 'junction' : 'dir');
  await assert.rejects(integrity.verifyRuntime(component, { expected }), /redirecionada/);
});
test('componente sem integridade válida não inicia FreshClam nem usa silenciosamente base antiga', async t => {
  const { root } = await fixture(t); await writeFile(path.join(root, 'main.cvd'), 'fixture'); await writeFile(path.join(root, 'daily.cvd'), 'fixture');
  let executed = false;
  const manager = new ClamAVManager({ directory: root, find: () => path.join(root, 'clamscan.exe'), verify: async () => { throw integrity.integrityError('arquivo alterado'); }, run: async () => { executed = true; } });
  await assert.rejects(manager.ensure(), { code: 'RUNTIME_INTEGRITY' }); assert.equal(executed, false);
  assert.equal((await manager.status()).state, 'integrity_failed');
});
