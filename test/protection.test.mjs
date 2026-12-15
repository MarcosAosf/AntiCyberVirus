import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rm, symlink } from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { ClamAVManager } from '../clamav.mjs';
import { FileMonitor } from '../file-monitor.mjs';
import { scanTarget } from '../scanner.mjs';

async function fixture(t) {
  const root = await mkdtemp(path.join(os.tmpdir(), 'acv-protection-test-'));
  t.after(async () => { assert.equal(path.dirname(root), path.resolve(os.tmpdir())); assert.ok(path.basename(root).startsWith('acv-protection-test-')); await rm(root, { recursive: true, force: true }); });
  return root;
}
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));

test('ClamAV: atualização única, base completa, confirmação de frescor e cooldown', async t => {
  const root = await fixture(t); let calls = 0, now = Date.now();
  const manager = new ClamAVManager({ verify: async () => ({ state: 'fixture' }), directory: root, find: () => path.join(root, 'clamscan.exe'), now: () => now, run: async () => {
    calls++; await pause(20); await writeFile(path.join(root, 'main.cvd'), 'fixture'); await writeFile(path.join(root, 'daily.cvd'), 'fixture'); return { code: 0 };
  } });
  assert.equal((await manager.status()).state, 'missing');
  const results = await Promise.all([manager.update(), manager.update(), manager.ensure()]);
  assert.equal(calls, 1); assert.ok(results.every(result => result.fresh));
  assert.equal((await manager.status()).state, 'ready');
  await manager.update(); assert.equal(calls, 1);
  now += 25 * 60 * 60 * 1000;
  assert.equal((await manager.status()).state, 'stale');
  manager.run = async () => { calls++; return { code: 1, output: 'CDN indisponível' }; };
  const stale = await manager.ensure(); assert.equal(stale.fresh, false); assert.match(stale.warning, /CDN/);
  await assert.rejects(manager.update({ force: true }), /CDN/); assert.equal(calls, 2);
  assert.ok((await manager.status()).nextAttemptAt);
  now += 7 * 60 * 60 * 1000;
  manager.run = async () => { calls++; return { code: 0 }; };
  await manager.update(); assert.equal((await manager.status()).state, 'ready');
});

test('ClamAV: base incompleta não fica pronta; cancelar análise não interrompe atualização compartilhada', async t => {
  const root = await fixture(t);
  const incomplete = new ClamAVManager({ verify: async () => ({ state: 'fixture' }), directory: root, find: () => 'fixture', run: async () => { await writeFile(path.join(root, 'daily.cvd'), 'fixture'); return { code: 0 }; } });
  await assert.rejects(incomplete.update(), /incompleta/);
  assert.equal((await incomplete.status()).databaseReady, false);
  const directory = path.join(root, 'second'); let finish;
  const shared = new ClamAVManager({ verify: async () => ({ state: 'fixture' }), directory, find: () => 'fixture', run: () => new Promise(resolve => { finish = resolve; }) });
  const controller = new AbortController(); const scan = shared.ensure(controller.signal);
  while (!finish) await pause(5);
  controller.abort(); await assert.rejects(scan, { name: 'AbortError' }); assert.equal((await shared.status()).state, 'updating');
  await writeFile(path.join(directory, 'main.cvd'), 'fixture'); await writeFile(path.join(directory, 'daily.cvd'), 'fixture'); finish({ code: 0 });
  await shared.flight; assert.equal((await shared.status()).state, 'ready');
});

test('Monitor: linha de base, eventos, estabilidade, alterações, ocupado, desligamento e persistência', async t => {
  const root = await fixture(t), watched = path.join(root, 'watched'); await mkdir(watched);
  const existing = path.join(watched, 'existente.txt'); await writeFile(existing, 'existente');
  let busy = true; const scans = [];
  const monitor = new FileMonitor({ directory: root, roots: async () => [watched], busy: () => busy, interval: 600000, settle: 25, scan: async file => { scans.push(file); return { result: 'no_detection', operationId: 'fixture', coverage: { engines: { clamav: 'no_detection' } } }; } });
  t.after(() => monitor.stop());
  await monitor.setEnabled(true); assert.equal(monitor.queue.size, 0);
  const file = path.join(watched, 'novo.txt'); await writeFile(file, 'novo');
  await monitor.event(watched, 'novo.txt', monitor.epoch); await pause(35); await monitor.drain(); assert.equal(scans.length, 0);
  // Writing again before the scheduled scan must postpone it until stable.
  await writeFile(file, 'novo conteúdo maior'); busy = false; await monitor.drain(); assert.equal(scans.length, 0);
  await pause(100); await monitor.drain(); assert.equal(scans.length, 1); assert.equal(scans[0], file);
  await writeFile(existing, 'existente alterado'); await monitor.reconcile(); await pause(100); await monitor.drain(); assert.equal(scans.length, 2);
  await monitor.setEnabled(false); await writeFile(file, 'após desativar'); await monitor.drain(); assert.equal(scans.length, 2);
  const restored = new FileMonitor({ directory: root, roots: async () => [watched], scan: async () => assert.fail('não deveria analisar') });
  await restored.initialize(); assert.equal(restored.status().enabled, false); restored.stop();
});

test('Monitor: fila limitada, reconciliação de subpastas e recusa de links para fora', async t => {
  const root = await fixture(t), watched = path.join(root, 'watched'), outside = path.join(root, 'outside');
  await mkdir(watched); await mkdir(outside); await writeFile(path.join(outside, 'fora.txt'), 'preservado');
  const scanned = [];
  const monitor = new FileMonitor({ directory: root, roots: async () => [watched], busy: () => true, queueLimit: 1, settle: 20, interval: 600000, scan: async file => { scanned.push(file); return { result: 'no_detection' }; } });
  t.after(() => monitor.stop()); await monitor.setEnabled(true);
  const sub = path.join(watched, 'nova'); await mkdir(sub); await writeFile(path.join(sub, 'arquivo.txt'), 'fixture'); await monitor.reconcile();
  assert.equal(monitor.queue.size, 1);
  await writeFile(path.join(watched, 'outro.txt'), 'fixture'); await monitor.event(watched, 'outro.txt', monitor.epoch); assert.ok(monitor.status().dropped >= 1); assert.match(monitor.status().warning, /Fila cheia/);
  monitor.queue.clear(); await symlink(outside, path.join(watched, 'link'), process.platform === 'win32' ? 'junction' : 'dir');
  await monitor.event(watched, path.join('link', 'fora.txt'), monitor.epoch); assert.equal(monitor.queue.size, 0); assert.deepEqual(scanned, []);
});

test('Relatório: motivo parcial, hash integral e motores não executados explícitos', async t => {
  const root = await fixture(t), file = path.join(root, 'grande.bin');
  await writeFile(file, Buffer.alloc(16 * 1024 * 1024 + 1));
  const report = await scanTarget(file, { incremental: false });
  assert.equal(report.result, 'partial'); assert.equal(report.coverage.partial_sample, 1); assert.equal(report.coverage.full_file_static, 0);
  assert.equal(report.coverage.engines.clamav, 'not_executed'); assert.equal(report.coverage.engines.defender, 'not_executed');
  assert.match(report.coverage.partial_reasons[0], /SHA-256/); assert.equal(report.files[0].sha256.length, 64);
});

test('Monitor: recupera pendências e confere mudanças desde o último inventário após reabrir', async t => {
  const root = await fixture(t), watched = path.join(root, 'watched'); await mkdir(watched);
  const existing = path.join(watched, 'existente.txt'); await writeFile(existing, 'primeira versão');
  const first = new FileMonitor({ directory: root, roots: async () => [watched], busy: () => true, scan: async () => assert.fail('monitor ocupado') });
  await first.setEnabled(true);
  const pending = path.join(watched, 'pendente.txt'); await writeFile(pending, 'pendência'); await first.event(watched, 'pendente.txt', first.epoch);
  await first.close();
  await writeFile(existing, 'segunda versão, alterada enquanto fechado');
  const scanned = [];
  const second = new FileMonitor({ directory: root, roots: async () => [watched], busy: () => true, settle: 10, scan: async file => { scanned.push(file); return { result: 'no_detection' }; } });
  t.after(async () => { await second.close(); });
  await second.initialize();
  assert.equal(second.enabled, true); assert.ok(second.status().recovered >= 1);
  assert.ok(second.queue.has(pending)); assert.ok(second.queue.has(existing));
  second.busy = () => false;
  for (let attempt = 0; attempt < 100 && scanned.length < 2; attempt++) { await pause(20); await second.drain(); }
  assert.deepEqual(new Set(scanned), new Set([pending, existing]));
});
