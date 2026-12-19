import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, mkdir, writeFile, utimes, rm, stat } from 'node:fs/promises';
import { once } from 'node:events';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

test('API: trabalhos, preferências e limpeza de temporário criado pelo teste', { skip: process.platform !== 'win32', timeout: 40000 }, async t => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'acv-api-test-'));
  const temp = path.join(root, 'Temp'); await mkdir(temp);
  const file = path.join(temp, 'descartavel-criado-pelo-teste.tmp');
  await writeFile(file, 'Arquivo descartavel criado pelo teste do AntiCyberVirus.');
  const date = new Date(Date.now() - 9 * 86400000); await utimes(file, date, date);
  const extras = [];
  for (let n = 1; n < 12; n++) {
    const extra = path.join(temp, 'outro-descartavel-' + n + '.tmp');
    await writeFile(extra, 'temporario de teste ' + n); await utimes(extra, date, date); extras.push(extra);
  }
  const child = spawn(process.execPath, ['server.mjs'], { cwd: fileURLToPath(new URL('..', import.meta.url)), env: { ...process.env, LOCALAPPDATA: root, TEMP: temp, TMP: temp }, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
  t.after(async () => {
    if (child.exitCode === null && !child.signalCode) { const exit = once(child, 'exit'); child.kill(); await exit; }
    assert.equal(path.dirname(root), path.resolve(os.tmpdir()));
    assert.ok(path.basename(root).startsWith('acv-api-test-'));
    await rm(root, { recursive: true, force: true });
  });
  const url = await new Promise((resolve, reject) => {
    let output = '';
    const timeout = setTimeout(() => reject(new Error('Servidor não iniciou.')), 10000);
    child.once('error', reject);
    child.once('exit', () => { clearTimeout(timeout); reject(new Error('Servidor encerrou.')); });
    child.stdout.on('data', chunk => {
      output += chunk;
      const match = output.match(/http:\/\/127\.0\.0\.1:\d+\/\?token=[A-Za-z0-9_-]+/);
      if (match) { clearTimeout(timeout); resolve(new URL(match[0])); }
    });
  });
  const headers = { 'content-type': 'application/json', 'x-anticybervirus-token': url.searchParams.get('token') };
  const request = async (route, body) => {
    const response = await fetch(url.origin + route, body === undefined ? { headers } : { method: 'POST', headers, body: JSON.stringify(body) });
    return { status: response.status, data: await response.json() };
  };
  const waitForJob = async id => {
    for (let count = 0; count < 100; count++) {
      const response = await request('/api/cleanup/status?id=' + id);
      if (response.data.status !== 'running') return response.data;
      await new Promise(resolve => setTimeout(resolve, 50));
    }
    throw new Error('Trabalho não terminou.');
  };
  assert.equal((await fetch(url.origin + '/api/optimization/preferences')).status, 403);
  assert.equal((await fetch(url.origin + '/api/protection')).status, 403);
  assert.equal((await request('/api/protection')).data.monitor.enabled, false);
  assert.equal((await request('/api/protection/monitor', { enabled: 'yes' })).status, 400);
  assert.equal((await request('/api/protection/monitor', { enabled: false })).data.enabled, false);
  assert.equal((await request('/api/cleanup/scan', { scope: 'invalid' })).status, 400);
  assert.equal((await request('/api/optimization/preferences')).data.observation.enabled, false);
  const start = await request('/api/cleanup/scan', { scope: 'temporary', months: 3, tempDays: 7 });
  assert.equal(start.status, 202);
  const job = await waitForJob(start.data.id);
  assert.equal(job.status, 'completed');
  assert.equal(job.result.candidates.length, 12);
  const candidate = job.result.candidates.find(item => item.path === file);
  assert.equal(candidate.path, file);
  await request('/api/optimization/preferences', { ignore: candidate.key });
  const again = await request('/api/cleanup/scan', { scope: 'temporary' });
  assert.equal((await waitForJob(again.data.id)).result.candidates.length, 11);
  await request('/api/optimization/preferences', { reset: true });
  assert.equal((await request('/api/cleanup/trash', { scanId: job.id, ids: [candidate.id] })).status, 400);
  await writeFile(extras[0], 'Arquivo de teste alterado depois da análise.');
  const result = await request('/api/cleanup/trash', { scanId: job.id, ids: job.result.candidates.map(item => item.id), confirmed: true });
  assert.equal(result.status, 200);
  assert.equal(result.data.failed.length, 1, JSON.stringify(result.data.failed));
  assert.equal(result.data.moved.length, 11);
  await assert.rejects(stat(file), { code: 'ENOENT' });
  const saved = await request('/api/optimization/preferences');
  assert.equal(saved.data.history[0].moved, 11);
  assert.ok(saved.data.history[0].bytes > 0);
  assert.equal(saved.data.observation.enabled, false);
  const batchFiles = [];
  for (let n = 0; n < 12; n++) {
    const entry = path.join(temp, 'grupo-' + n + '.tmp'); await writeFile(entry, 'novo descartável de teste'); await utimes(entry, date, date); batchFiles.push(entry);
  }
  const reviewStart = await request('/api/cleanup/scan', { scope: 'temporary' });
  const review = await waitForJob(reviewStart.data.id);
  const asyncStart = await request('/api/cleanup/start', { scanId: review.id, ids: review.result.candidates.map(item => item.id), confirmed: true });
  assert.equal(asyncStart.status, 202);
  const waitForOperation = async id => {
    for (let n = 0; n < 200; n++) {
      const operation = (await request('/api/operations/item?id=' + id)).data;
      if (operation.status !== 'running') return operation;
      await new Promise(resolve => setTimeout(resolve, 50));
    }
    throw new Error('Operação não encerrou.');
  };
  const completed = await waitForOperation(asyncStart.data.id);
  assert.equal(completed.status, 'completed'); assert.equal(completed.outcome.moved.length, 12); assert.equal(completed.progress.total, 12);
  assert.equal((await request('/api/operations')).data.operations.filter(item => item.kind === 'cleanup').length, 1);
  assert.equal((await request('/api/operations/export?id=' + completed.id)).data.outcome.moved.length, 12);
  const staleReview = (await request('/api/cleanup/status?id=' + review.id)).data;
  assert.equal(staleReview.result.candidates.length, 0);
  // Stop cooperatively; never start another batch after acknowledging the request.
  for (let n = 0; n < 30; n++) { const entry = path.join(temp, 'parada-' + n + '.tmp'); await writeFile(entry, 'descartável da parada'); await utimes(entry, date, date); }
  const stopReviewStart = await request('/api/cleanup/scan', { scope: 'temporary' });
  const stopReview = await waitForJob(stopReviewStart.data.id);
  const stopStart = await request('/api/cleanup/start', { scanId: stopReview.id, ids: stopReview.result.candidates.map(item => item.id), confirmed: true });
  await request('/api/operations/cancel', { id: stopStart.data.id });
  const cancelled = await waitForOperation(stopStart.data.id);
  assert.equal(cancelled.status, 'cancelled'); assert.ok(cancelled.progress.processed <= 10); assert.ok(cancelled.progress.processed < cancelled.progress.total);

});
