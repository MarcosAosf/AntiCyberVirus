import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile, readFile } from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { ThreatCatalog } from '../threat-catalog.mjs';

async function fixture(t, limit = 3000) {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'acv-threat-test-'));
  t.after(async () => { assert.equal(path.dirname(directory), path.resolve(os.tmpdir())); assert.ok(path.basename(directory).startsWith('acv-threat-test-')); await rm(directory, { recursive: true, force: true }); });
  const catalog = await new ThreatCatalog(directory, { limit }).initialize(); return { catalog, directory };
}
function report(file, sha256 = 'a'.repeat(64)) { return { files: [{ path: path.resolve(file), sha256, bytes: 12, own_engine: { verdict: 'suspicious', findings: [{ title: 'Sinal fictício de teste' }] }, detections: [] }] }; }
test('alertas sobrevivem ao reinício, revisão não é exclusão e uma nova detecção reabre o item', async t => {
  const { catalog, directory } = await fixture(t);
  const finding = report('fixture.txt');
  await catalog.ingest(finding, 'scan-one'); const item = catalog.list().items[0]; assert.equal(catalog.summary().attention, 1);
  await catalog.review(item.id); assert.equal(catalog.summary().attention, 0);
  await catalog.ingest(finding, 'scan-one'); assert.equal(catalog.get(item.id).state, 'reviewed'); assert.equal(catalog.get(item.id).occurrences, 1);
  await catalog.close(); const recovered = await new ThreatCatalog(directory).initialize();
  assert.equal(recovered.get(item.id).state, 'reviewed');
  await recovered.ingest(finding, 'scan-two'); assert.equal(recovered.summary().attention, 1); assert.equal(recovered.get(item.id).occurrences, 2);
  await recovered.close();
});
test('estado da quarentena e restauração acompanham identidade e destino', async t => {
  const { catalog } = await fixture(t); const data = report('original.txt');
  await catalog.ingest(data, 'one'); const item = catalog.list().items[0];
  await catalog.quarantined(item.path, item.sha256, 'quarantine-one'); assert.equal(catalog.summary().quarantined, 1);
  const restored = await catalog.restored({ id: 'quarantine-one', previousPath: item.path, sha256: item.sha256, bytes: 12 }, path.resolve('other.txt'));
  assert.equal(restored.state, 'restored'); assert.equal(catalog.summary().attention, 1); assert.equal(catalog.summary().quarantined, 0);
  assert.equal(catalog.get(item.id).restoredTo, path.resolve('other.txt'));
  await catalog.close();
});
test('limite preserva alertas pendentes, sinaliza excesso e reaproveita espaço de itens revisados', async t => {
  const { catalog, directory } = await fixture(t, 2);
  await catalog.ingest(report('a.txt'), 'a'); await catalog.ingest(report('b.txt'), 'b'); await catalog.ingest(report('c.txt'), 'c');
  assert.equal(catalog.summary().attention, 2); assert.equal(catalog.summary().overflow, 1); assert.ok(catalog.summary().warning);
  const reviewed = catalog.list().items[0]; await catalog.review(reviewed.id); await catalog.ingest(report('d.txt'), 'd');
  assert.equal(catalog.summary().total, 2); assert.equal(catalog.get(reviewed.id), null);
  await catalog.close(); const recovered = await new ThreatCatalog(directory, { limit: 2 }).initialize(); assert.equal(recovered.summary().overflow, 1); await recovered.close();
});
test('registro adulterado é preservado e não autoriza quarentena pelo catálogo', async t => {
  const { catalog, directory } = await fixture(t); await catalog.ingest(report('a.txt'), 'a'); const entry = catalog.list().items[0]; await catalog.close();
  const file = path.join(directory, entry.id + '.json'); const invalid = { ...entry, path: path.resolve('substituido.txt') }; await writeFile(file, JSON.stringify(invalid));
  const recovered = await new ThreatCatalog(directory).initialize(); assert.equal(recovered.get(entry.id), null); assert.ok(recovered.summary().warning);
  assert.equal(JSON.parse(await readFile(file, 'utf8')).path, invalid.path); await recovered.close();
});
test('resultado tardio não desfaz quarentena; arquivo reaparecido volta a pedir revisão', async t => {
  const { catalog, directory } = await fixture(t); const file = path.join(directory, 'origem.txt'), data = report(file);
  await catalog.ingest(data, 'first'); const item = catalog.list().items[0]; await catalog.quarantined(file, item.sha256, 'quarantine');
  await catalog.ingest(data, 'late-result'); assert.equal(catalog.get(item.id).state, 'quarantined');
  await writeFile(file, 'fixture benigna recriada'); await catalog.ingest(data, 'new-result'); assert.equal(catalog.get(item.id).state, 'pending');
  await catalog.close();
});

test('exportação inclui todos os estados sem mudar a revisão ou expor conteúdo dos arquivos', async t => {
  const { catalog } = await fixture(t);
  await catalog.ingest(report('pendente.txt'), 'pending'); await catalog.ingest(report('revisado.txt'), 'reviewed'); await catalog.ingest(report('quarentena.txt'), 'quarantined');
  const items = catalog.list({ filter: 'all' }).items;
  await catalog.review(items.find(item => item.path.endsWith('revisado.txt')).id);
  const contained = items.find(item => item.path.endsWith('quarentena.txt')); await catalog.quarantined(contained.path, contained.sha256, 'fixture');
  const before = catalog.summary(), exported = await catalog.exportRecords();
  assert.deepEqual(new Set(exported.items.map(item => item.state)), new Set(['pending', 'reviewed', 'quarantined']));
  assert.equal(exported.schema, 'anticybervirus.threat-catalog'); assert.equal(exported.items.length, 3); assert.deepEqual(catalog.summary(), before);
  assert.deepEqual(before.capacity, { limit: 3000, used: 3, invalid: 0, free: 2997 });
  await catalog.close(); await assert.rejects(catalog.exportRecords(), /disponível/);
});

test('manutenção recusa pendências, quarentena e revisões antigas; remoção não apaga origem e nova detecção reaparece', async t => {
  const { catalog, directory } = await fixture(t); const file = path.join(directory, 'benigno.txt'); await writeFile(file, 'fixture benigna');
  const data = report(file); await catalog.ingest(data, 'first'); const item = catalog.list().items[0];
  await assert.rejects(catalog.removeReviewed(item.id, catalog.summary().revision), /Somente/);
  await catalog.quarantined(item.path, item.sha256, 'fixture'); await assert.rejects(catalog.removeReviewed(item.id, catalog.summary().revision), /Somente/);
  await catalog.restored({ id: 'fixture', previousPath: item.path, sha256: item.sha256, bytes: 15 }, item.path);
  await assert.rejects(catalog.removeReviewed(item.id, catalog.summary().revision), /Somente/);
  await catalog.review(item.id); const oldRevision = catalog.summary().revision;
  const detection = catalog.ingest(data, 'new-detection'); const removal = catalog.removeReviewed(item.id, oldRevision);
  await detection; await assert.rejects(removal, /mudou/); assert.equal(catalog.get(item.id).state, 'pending');
  await catalog.review(item.id); const removed = await catalog.removeReviewed(item.id, catalog.summary().revision);
  assert.equal(removed.sourceFilesModified, false); assert.equal(await readFile(file, 'utf8'), 'fixture benigna'); assert.equal(catalog.summary().capacity.free, 3000);
  await catalog.close(); const recovered = await new ThreatCatalog(directory).initialize();
  await recovered.ingest(data, 'new-detection'); assert.equal(recovered.summary().total, 0);
  await recovered.ingest(data, 'after-maintenance'); assert.equal(recovered.get(item.id).state, 'pending'); await recovered.close();
});
