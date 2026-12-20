import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { PassThrough, Writable } from 'node:stream';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { ResidentEngine } from '../resident-engine.mjs';

async function fixture(t, settings = {}) {
  const root = await mkdtemp(path.join(os.tmpdir(), 'acv-resident-test-'));
  const children = [];
  const launch = () => {
    const child = new EventEmitter(); child.pid = children.length + 1; child.stdout = new PassThrough(); child.stderr = new PassThrough();
    let buffer = '', killed = false, readyTimer;
    child.kill = () => { if (!killed) { killed = true; clearTimeout(readyTimer); queueMicrotask(() => child.emit('exit', 0)); } };
    child.stdin = new Writable({ write(data, _encoding, callback) {
      buffer += data;
      if (buffer.includes('\n')) {
        const message = JSON.parse(buffer.trim()); buffer = '';
        if (settings.crash) queueMicrotask(() => child.emit('exit', 2));
        else if (!settings.hang) queueMicrotask(() => child.stdout.write(JSON.stringify({ type: 'result', id: message.id, status: 'no_detection', sha256: settings.wrongHash ? '0'.repeat(64) : message.expectedSha256 }) + '\n'));
      }
      callback();
    } });
    children.push(child);
    const ready = () => { if (!killed) child.stdout.write(JSON.stringify({ type: 'ready', protocol: 1, engine: 'ClamAV', version: settings.version || '1.5.5', signatures: 10, isolation: settings.badPolicy ? {} : { mode: 'appcontainer', appContainer: true, capabilities: 0, networkIsolated: true, activeProcesses: 1, memoryMiB: 2048, cpuPercent: 25, ...settings.policy } }) + '\n'); };
    if (settings.readyDelay) readyTimer = setTimeout(ready, settings.readyDelay); else queueMicrotask(ready);
    return child;
  };
  const engine = new ResidentEngine({ worker: 'fixture', launch, verify: settings.verify || (async () => ({ state: 'fixture' })), snapshots: { create: async (file, options) => ({ path: file, sha256: options.expectedSha256 || 'a'.repeat(64), release: async () => {} }) }, temporary: path.join(root, 'temp'), timeout: settings.timeout || 1000 });
  const options = { runtime: root, database: root };
  t.after(async () => { engine.close(); await engine.tail; assert.equal(path.dirname(root), path.resolve(os.tmpdir())); assert.ok(path.basename(root).startsWith('acv-resident-test-')); await rm(root, { recursive: true, force: true }); });
  return { engine, root, options, children };
}

test('motor persistente reutiliza processo, serializa solicitações e recarrega após atualização da base', async t => {
  const { engine, root, options, children } = await fixture(t);
  const responses = await Promise.all([engine.scan('one', { ...options, expectedSha256: 'a'.repeat(64) }), engine.scan('two', options)]);
  assert.equal(children.length, 1); assert.equal(responses[0].sha256, 'a'.repeat(64)); assert.equal(engine.status().filesScanned, 2);
  await writeFile(path.join(root, 'daily.cvd'), 'database changed');
  await engine.scan('three', options); assert.equal(children.length, 2);
  assert.equal(engine.status().transport, 'private-stdio');
});
test('motor persistente recusa ABI inesperada e interrompe processo sem aguardar indefinidamente', async t => {
  const wrong = await fixture(t, { version: '99' });
  await assert.rejects(wrong.engine.scan('one', wrong.options), /Inicialização/);
  const hung = await fixture(t, { hang: true, timeout: 30 });
  await assert.rejects(hung.engine.scan('one', hung.options), /tempo de resposta/);
  assert.equal(hung.engine.status().state, 'stopped');
});
test('cancelamento libera solicitação pendente e uma análise posterior reinicia o motor', async t => {
  const settings = { hang: true };
  const { engine, options, children } = await fixture(t, settings);
  const controller = new AbortController(); const pending = engine.scan('one', { ...options, signal: controller.signal });
  while (!engine.pending) await new Promise(resolve => setTimeout(resolve, 5));
  controller.abort(); await assert.rejects(pending, { name: 'AbortError' });
  settings.hang = false; assert.equal((await engine.scan('two', options)).status, 'no_detection'); assert.equal(children.length, 2);
});
test('falha de processo é informada e reinícios repetidos têm limite', async t => {
  const { engine, options } = await fixture(t, { crash: true });
  for (let n = 0; n < 3; n++) await assert.rejects(engine.scan('one', options), /encerrou/);
  await assert.rejects(engine.scan('four', options), /falhas repetidas/);
});
test('worker sem limites confirmados não recebe conteúdo para análise', async t => {
  const { engine, options } = await fixture(t, { badPolicy: true });
  await assert.rejects(engine.scan('one', options), /limites de recursos/);
  assert.equal(engine.status().filesScanned, 0);
});
test('motor não aceita confirmação com isolamento rebaixado ou capacidades adicionais', async t => {
  for (const policy of [{ mode: 'job-limits' }, { appContainer: false }, { capabilities: 1 }, { networkIsolated: false }]) {
    const { engine, options } = await fixture(t, { policy });
    await assert.rejects(engine.scan('one', options), /AppContainer/); assert.equal(engine.status().filesScanned, 0);
  }
});
test('resposta com hash diferente da cópia autorizada não vira resultado limpo', async t => {
  const { engine, options } = await fixture(t, { wrongHash: true });
  await assert.rejects(engine.scan('one', options), /identidade de conteúdo/);
  assert.equal(engine.status().filesScanned, 0);
});
test('cancelar repetidamente na preparação não consome o limite de falhas do motor', async t => {
  const settings = { readyDelay: 1000 }; const { engine, options } = await fixture(t, settings);
  for (let n = 0; n < 3; n++) {
    const controller = new AbortController();
    const pending = engine.scan('one', { ...options, signal: controller.signal });
    const rejected = assert.rejects(pending, { name: 'AbortError' });
    for (let wait = 0; wait < 1000 && !engine.child; wait++) await new Promise(resolve => setTimeout(resolve, 10));
    controller.abort(); await rejected; assert.equal(engine.failures.length, 0); assert.equal(engine.status().state, 'stopped');
  }
  settings.readyDelay = 0;
  assert.equal((await engine.scan('two', options)).status, 'no_detection');
});

test('encerrar durante a verificação impede início tardio do parser e permite nova análise', async t => {
  let entered, release, calls = 0; const started = new Promise(resolve => { entered = resolve; }), barrier = new Promise(resolve => { release = resolve; });
  const { engine, options, children } = await fixture(t, { verify: async () => { if (!calls++) { entered(); await barrier; } return { state: 'fixture' }; } });
  const pending = engine.scan('one', options), rejected = assert.rejects(pending, { name: 'AbortError' });
  await started; await engine.close(); release(); await rejected;
  assert.equal(children.length, 0); assert.equal(engine.failures.length, 0);
  assert.equal((await engine.scan('two', options)).status, 'no_detection');
});

test('encerramento enquanto aguarda limpeza anterior também cancela o início agendado', async t => {
  const { engine, options, children } = await fixture(t); let release;
  engine.stopping = new Promise(resolve => { release = resolve; });
  const pending = engine.ensure(options.runtime, options.database), rejected = assert.rejects(pending, { name: 'AbortError' });
  for (let n = 0; n < 1000 && !engine.starting; n++) await new Promise(resolve => setTimeout(resolve, 2));
  assert.ok(engine.starting); const closed = engine.close(); release(); await closed; await rejected;
  assert.equal(children.length, 0); assert.equal(engine.failures.length, 0);
});

test('encerrar durante descoberta das bases impede preparação posterior', async t => {
  const { engine, options, children } = await fixture(t); let entered, release;
  const started = new Promise(resolve => { entered = resolve; }), barrier = new Promise(resolve => { release = resolve; });
  engine.fingerprint = async () => { entered(); await barrier; return 'fixture'; };
  const pending = engine.ensure(options.runtime, options.database), rejected = assert.rejects(pending, { name: 'AbortError' });
  await started; await engine.close(); release(); await rejected;
  assert.equal(children.length, 0); assert.equal(engine.failures.length, 0);
});
