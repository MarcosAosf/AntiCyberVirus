import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, readFile, readdir, rm } from 'node:fs/promises';
import { writeFileSync } from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { prepareSandboxSession } from '../sandbox-session.mjs';
async function fixture(t) {
  const root = await mkdtemp(path.join(os.tmpdir(), 'acv-budget-test-')), temporary = path.join(root, 'Engine'), runtime = path.join(root, 'Runtime'), database = path.join(root, 'Database'), worker = path.join(root, 'inert.exe');
  await mkdir(runtime); await mkdir(database); await writeFile(worker, 'inert worker'); await writeFile(path.join(runtime, 'inert.txt'), 'inert runtime'); await writeFile(path.join(database, 'main.cvd'), 'inert main'); await writeFile(path.join(database, 'daily.cvd'), 'inert daily');
  t.after(async () => { assert.deepEqual(await readdir(path.join(temporary, 'Sessions')), []); assert.equal(path.dirname(root), path.resolve(os.tmpdir())); assert.ok(path.basename(root).startsWith('acv-budget-test-')); await rm(root, { recursive: true, force: true }); });
  return { temporary, runtime, database, worker, runtimeFiles: ['inert.txt'], verify: async () => ({ state: 'fixture' }), space: async () => ({ bavail: 8n * 1024n ** 3n, bsize: 1n }) };
}
test('preparação publica progresso de cópias verificadas e separa carga sem porcentagem', async t => {
  const options = await fixture(t), events = [];
  const session = await prepareSandboxSession({ ...options, onProgress: value => events.push(value) });
  try {
    const copied = events.filter(value => value.phase === 'copying'); assert.equal(copied[0].percent, 0); assert.equal(copied.at(-1).percent, 100);
    assert.equal(copied.at(-1).filesCompleted, 4); assert.equal(copied.at(-1).bytesCompleted, copied.at(-1).bytesTotal);
    assert.ok(copied.every((value, index) => !index || value.percent >= copied[index - 1].percent));
    assert.equal(events.at(-1).phase, 'loading'); assert.equal(events.at(-1).percent, null);
    assert.ok(events.at(-1).requiredBytes > events.at(-1).bytesTotal); assert.equal(await readFile(options.worker, 'utf8'), 'inert worker');
  } finally { await session.cleanup(); }
});
test('espaço insuficiente ou falha de consulta impede cópias e remove preparação parcial', async t => {
  const options = await fixture(t); let verified = false;
  for (const space of [async () => ({ bavail: 1n, bsize: 1n }), async () => { throw Object.assign(new Error('volume unavailable'), { code: 'EACCES' }); }]) {
    const events = [];
    await assert.rejects(prepareSandboxSession({ ...options, space, verify: async () => { verified = true; }, onProgress: value => events.push(value) }), error => ['SANDBOX_SPACE', 'EACCES'].includes(error.code));
    assert.equal(verified, false); assert.equal(events.some(value => value.phase === 'copying'), false);
    assert.deepEqual(await readdir(path.join(options.temporary, 'Sessions')), []);
  }
});
test('cancelamento entre cópias remove arquivos privados sem modificar fontes', async t => {
  const options = await fixture(t), controller = new AbortController();
  await assert.rejects(prepareSandboxSession({ ...options, signal: controller.signal, onProgress: value => { if (value.phase === 'copying' && value.filesCompleted === 1) controller.abort(); } }), { name: 'AbortError' });
  assert.equal(await readFile(options.worker, 'utf8'), 'inert worker');
});
test('componente que cresce após planejamento não ultrapassa silenciosamente o orçamento', async t => {
  const options = await fixture(t); let changed = false;
  await assert.rejects(prepareSandboxSession({ ...options, onProgress: value => { if (!changed && value.phase === 'copying') { changed = true; writeFileSync(options.worker, 'larger inert fixture after planning'); } } }), /mudou após o planejamento/);
});
