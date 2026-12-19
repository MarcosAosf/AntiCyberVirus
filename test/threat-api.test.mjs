import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { mkdtemp, mkdir, writeFile, readFile, lstat, rm } from 'node:fs/promises';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import os from 'node:os';
const resident = createRequire(import.meta.url)('../desktop/resident.cjs');

test('catálogo na API preserva achado após 60 operações, recusa conteúdo alterado e acompanha quarentena/restauração', { skip: process.platform !== 'win32', timeout: 120000 }, async t => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'acv-threat-api-'));
  const data = path.join(root, 'AntiCyberVirus'), journal = path.join(data, 'operations'), temp = path.join(root, 'Temp');
  await mkdir(journal, { recursive: true }); await mkdir(temp);
  const original = path.join(root, 'benigno.txt'), content = 'Fixture de teste do catalogo: arquivo inofensivo.';
  const clean = path.join(root, 'limpo.txt'); await writeFile(original, content); await writeFile(clean, 'outra fixture benigna');
  const sha256 = createHash('sha256').update(content).digest('hex'), oldId = randomUUID(), at = new Date(Date.now() - 3600000).toISOString();
  // Seed only this fixture's historical report; no malware sample is created or executed.
  const report = { files: [{ path: original, sha256, bytes: Buffer.byteLength(content), own_engine: { verdict: 'suspicious', findings: [{ title: 'Sinal fictício de teste' }] }, detections: [] }] };
  await writeFile(path.join(journal, oldId + '.json'), JSON.stringify({ version: 1, id: oldId, kind: 'scan', status: 'completed', startedAt: at, finishedAt: at, result: report }));
  const project = fileURLToPath(new URL('..', import.meta.url)); let child, live;
  t.after(async () => {
    if (child?.exitCode === null && !child.signalCode) { const exit = once(child, 'exit'); child.kill(); await exit; }
    assert.equal(path.dirname(root), path.resolve(os.tmpdir())); assert.ok(path.basename(root).startsWith('acv-threat-api-')); await rm(root, { recursive: true, force: true });
  });
  async function launch() {
    child = spawn(process.execPath, ['server.mjs'], { cwd: project, windowsHide: true, stdio: ['ignore', 'ignore', 'pipe'], env: { ...process.env, LOCALAPPDATA: root, TEMP: temp, TMP: temp, ANTICYBERVIRUS_RESIDENT: '1' } });
    for (let n = 0; n < 150; n++) { live = await resident.connect(data); if (live) return; await new Promise(resolve => setTimeout(resolve, 100)); }
    throw new Error('A fixture do serviço não abriu.');
  }
  async function request(route, body) {
    const headers = { 'content-type': 'application/json', 'x-anticybervirus-token': live.token };
    const response = await fetch(live.origin + route, body === undefined ? { headers } : { method: 'POST', headers, body: JSON.stringify(body) });
    return { status: response.status, data: await response.json() };
  }
  await launch();
  assert.equal((await fetch(live.origin + '/api/threats')).status, 403);
  assert.equal((await fetch(live.origin + '/api/threats/export')).status, 403);
  assert.equal((await fetch(live.origin + '/api/threats/remove', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' })).status, 403);
  const first = await request('/api/threats'); assert.equal(first.data.summary.attention, 1); const id = first.data.items[0].id;
  const exported = await request('/api/threats/export'); assert.equal(exported.status, 200); assert.equal(exported.data.items[0].id, id); assert.equal(exported.data.schema, 'anticybervirus.threat-catalog');
  assert.equal((await request('/api/threats/remove', { id, revision: first.data.summary.revision })).status, 409);
  for (let n = 0; n < 61; n++) {
    const start = await request('/api/scan', { target: clean, engines: [] }); assert.equal(start.status, 202);
    for (let poll = 0; ; poll++) {
      const operation = await request('/api/operations/item?id=' + start.data.id);
      if (operation.data.status === 'completed') break;
      if (poll > 200) throw new Error('A análise da fixture não concluiu.');
      await new Promise(resolve => setTimeout(resolve, 10));
    }
    // A completed result may still be releasing the active-scan reservation.
    await new Promise(resolve => setTimeout(resolve, 5));
  }
  assert.equal((await request('/api/operations/item?id=' + oldId)).status, 404);
  assert.equal((await request('/api/threats')).data.items[0].id, id);
  await writeFile(original, 'conteudo modificado'); assert.equal((await request('/api/quarantine', { threatId: id })).status, 409);
  assert.equal(await readFile(original, 'utf8'), 'conteudo modificado');
  await writeFile(original, content);
  const moved = await request('/api/quarantine', { threatId: id }); assert.equal(moved.status, 200); assert.equal(moved.data.quarantined, true);
  await assert.rejects(lstat(original), { code: 'ENOENT' }); assert.equal((await request('/api/threats?filter=quarantined')).data.items[0].state, 'quarantined');
  const containedExit = once(child, 'exit'); await resident.shutdown(live); await containedExit;
  await launch(); assert.equal((await request('/api/threats?filter=quarantined')).data.items[0].state, 'quarantined');
  const restored = await request('/api/quarantine/restore', { id: moved.data.id }); assert.equal(restored.status, 200); assert.equal(await readFile(original, 'utf8'), content);
  assert.equal((await request('/api/threats')).data.items[0].state, 'restored');
  await request('/api/threats/review', { id }); assert.equal((await request('/api/threats')).data.summary.attention, 0);
  const exit = once(child, 'exit'); await resident.shutdown(live); await exit;
  await launch(); assert.equal((await request('/api/threats?filter=all')).data.items[0].state, 'reviewed');
  const current = await request('/api/threats');
  assert.equal((await request('/api/threats/remove', { id, revision: current.data.summary.revision - 1 })).status, 409);
  assert.equal((await request('/api/threats/remove', { id, revision: current.data.summary.revision })).status, 200);
  assert.equal((await request('/api/threats/export')).data.items.length, 0); assert.equal(await readFile(original, 'utf8'), content);
  const finish = once(child, 'exit'); await resident.shutdown(live); await finish;
});
