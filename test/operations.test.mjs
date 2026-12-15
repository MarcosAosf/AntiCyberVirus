import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile, readFile, mkdir } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { OperationStore } from '../operations.mjs';
import { SpaceMap } from '../space-map.mjs';
import { scanTarget } from '../scanner.mjs';

async function fixture(t) {
  const root = await mkdtemp(path.join(os.tmpdir(), 'acv-operations-test-'));
  t.after(async () => { assert.equal(path.dirname(root), path.resolve(os.tmpdir())); assert.ok(path.basename(root).startsWith('acv-operations-test-')); await rm(root, { recursive: true, force: true }); });
  return root;
}
test('operações preservam resultados e recuperam interrupção sem repetir exclusões', async t => {
  const root = await fixture(t), directory = path.join(root, 'journal');
  const store = await new OperationStore(directory).initialize();
  const file = path.join(root, 'preservado.txt'); await writeFile(file, 'não remover');
  const complete = await store.create('review', { title: 'Revisão' });
  await store.update(complete.id, { status: 'completed', result: { candidates: [] } });
  const pending = await store.create('cleanup', { progress: { total: 3, processed: 1 } });
  await store.update(pending.id, { outcome: { moved: [{ id: 'confirmado', path: 'arquivo-de-teste', bytes: 10 }], failed: [] }, inFlight: [{ id: 'sem-confirmacao', path: file }] });
  await assert.rejects(new OperationStore(directory).initialize(), /Outro serviço/);
  await store.close();
  const recovered = await new OperationStore(directory).initialize();
  assert.equal(recovered.get(complete.id).status, 'completed');
  const record = recovered.get(pending.id);
  assert.equal(record.status, 'interrupted'); assert.equal(record.unconfirmed.length, 1);
  assert.equal(record.outcome.moved.length, 1);
  assert.equal(await readFile(file, 'utf8'), 'não remover');
  assert.equal(recovered.list().find(item => item.id === pending.id).moved, 1);
  await recovered.close();
});
test('análise incremental confere conteúdo inteiro e invalida cache quando arquivo muda', async t => {
  const root = await fixture(t), file = path.join(root, 'arquivo.txt'), cacheDirectory = path.join(root, 'cache');
  await writeFile(file, 'conteúdo inicial');
  const first = await scanTarget(file, { cacheDirectory });
  const second = await scanTarget(file, { cacheDirectory });
  assert.equal(first.static_cache.hits, 0); assert.equal(second.static_cache.hits, 1);
  assert.equal(first.files[0].sha256, second.files[0].sha256);
  await writeFile(file, 'conteúdo alterado');
  const third = await scanTarget(file, { cacheDirectory });
  assert.equal(third.static_cache.hits, 0); assert.notEqual(third.files[0].sha256, second.files[0].sha256);
  const full = await scanTarget(file, { cacheDirectory, incremental: false });
  assert.equal(full.static_cache.enabled, false); assert.equal(full.static_cache.hits, 0);
});
test('lock de processo reutilizado é recuperado sem encerrar o processo atual', async t => {
  const root = await fixture(t), directory = path.join(root, 'journal'); await mkdir(directory);
  await writeFile(path.join(directory, 'service.lock'), JSON.stringify({ pid: process.pid, session: 'previous-session', processStartedAt: Date.now() - 86400000 }));
  const store = await new OperationStore(directory).initialize();
  assert.equal(process.kill(process.pid, 0), true);
  const owner = JSON.parse(await readFile(path.join(directory, 'service.lock'), 'utf8')); assert.equal(owner.session, store.session);
  await store.close(); await assert.rejects(store.create('scan'), /fechado/);
});

test('mapa de espaço soma categorias e identifica apenas possíveis duplicados', () => {
  const root = path.resolve('fixtures'), map = new SpaceMap();
  map.add(path.join(root, 'a', 'filme.mp4'), 2 * 1024 * 1024, root);
  map.add(path.join(root, 'b', 'filme.mp4'), 2 * 1024 * 1024, root);
  map.add(path.join(root, 'relatorio.pdf'), 1024, root);
  const result = map.result();
  assert.equal(result.files, 3); assert.equal(result.logicalBytes, 4 * 1024 * 1024 + 1024);
  assert.equal(result.categories[0].name, 'Vídeos'); assert.equal(result.similar.length, 1);
  assert.equal(result.largestByCategory['Documentos'].length, 1);
});
