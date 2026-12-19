import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, readFile, readdir, rm } from 'node:fs/promises';
import { execFile, spawn } from 'node:child_process';
import { once } from 'node:events';
import { createInterface } from 'node:readline';
import { promisify } from 'node:util';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import { ResidentEngine } from '../resident-engine.mjs';
import { prepareSandboxSession } from '../sandbox-session.mjs';
const exec = promisify(execFile);
const project = fileURLToPath(new URL('..', import.meta.url));

test('motor padrão usa AppContainer e pipes privados, mantém permissões, recarrega base e recupera cancelamento/falha', { skip: process.platform !== 'win32', timeout: 120000 }, async t => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'acv-contained-test-'));
  const binary = path.join(project, 'dist', 'test-runtime', 'AntiCyberVirusFixture.exe');
  const compiler = path.join(process.env.WINDIR || 'C:\\Windows', 'Microsoft.NET', 'Framework64', 'v4.0.30319', 'csc.exe');
  await mkdir(path.dirname(binary), { recursive: true });
  await exec(compiler, ['/nologo', '/optimize+', '/platform:x64', '/target:exe', '/reference:System.Web.Extensions.dll', '/out:' + binary, ...['EngineFixture.cs', 'SandboxLauncher.cs', 'EngineIsolation.cs'].map(name => path.join(project, 'native', name))], { windowsHide: true, timeout: 30000 });
  const temporary = path.join(root, 'Engine'), runtime = path.join(root, 'Runtime'), database = path.join(root, 'Database');
  await mkdir(runtime); await mkdir(database);
  await writeFile(path.join(runtime, 'inert.txt'), 'benign runtime placeholder'); await writeFile(path.join(database, 'main.cvd'), 'fixture main'); await writeFile(path.join(database, 'daily.cvd'), 'daily-one');
  const original = path.join(root, 'original.txt'); await writeFile(original, 'benign fixture');
  const engine = new ResidentEngine({ worker: binary, temporary, verify: async () => ({ state: 'fixture' }), prepareSession: options => prepareSandboxSession({ ...options, runtimeFiles: ['inert.txt'] }) });
  t.after(async () => {
    await engine.close(); await engine.tail;
    assert.deepEqual(await readdir(path.join(temporary, 'Sessions')), [], 'Preserve the test directory if a profile could not be cleaned: ' + root);
    assert.equal(path.dirname(root), path.resolve(os.tmpdir())); assert.ok(path.basename(root).startsWith('acv-contained-test-')); await rm(root, { recursive: true, force: true });
  });
  const oldSecret = process.env.ANTICYBERVIRUS_TEST_SECRET; process.env.ANTICYBERVIRUS_TEST_SECRET = 'fixture-must-not-be-inherited';
  t.after(() => { if (oldSecret === undefined) delete process.env.ANTICYBERVIRUS_TEST_SECRET; else process.env.ANTICYBERVIRUS_TEST_SECRET = oldSecret; });
  const options = { runtime, database };
  assert.equal((await engine.scan(original, options)).status, 'no_detection');
  const initial = engine.status();
  for (const name of ['privateReadDenied', 'databaseWriteDenied', 'environmentClean', 'childProcessBlocked']) assert.equal(initial.info[name], true, name);
  assert.equal(initial.info.isolation.mode, 'appcontainer'); assert.equal(initial.info.isolation.capabilities, 0); assert.equal(initial.info.isolation.networkIsolated, true);
  await assert.rejects(exec(binary, ['--cleanup-sandbox', engine.child.spawnargs[2]], { windowsHide: true, timeout: 10000 }), error => /guardian is still active/.test(error.stdout));
  assert.equal((await engine.scan(original, options)).status, 'no_detection'); assert.equal(engine.status().starts, 1);
  await writeFile(path.join(database, 'daily.cvd'), 'daily-two-updated'); await engine.scan(original, options); assert.equal(engine.status().starts, 2); assert.equal(engine.status().info.databaseTag, 'daily-two-updated');
  await writeFile(original, 'ACV_TEST_DELAY');
  const controller = new AbortController(), pending = engine.scan(original, { ...options, signal: controller.signal });
  const rejected = assert.rejects(pending, { name: 'AbortError' });
  for (let n = 0; n < 1000 && !engine.pending; n++) await new Promise(resolve => setTimeout(resolve, 10));
  assert.ok(engine.pending); controller.abort(); await rejected;
  await writeFile(original, 'benign fixture after cancellation'); await engine.scan(original, options);
  await writeFile(original, 'ACV_TEST_CRASH'); await assert.rejects(engine.scan(original, options), /encerrou/);
  await writeFile(original, 'benign fixture after failure'); assert.equal((await engine.scan(original, options)).status, 'no_detection');
  assert.equal(await readFile(original, 'utf8'), 'benign fixture after failure');
});

test('encerrar o serviço interrompe parser ocupado; a próxima sessão recolhe cópias órfãs', { skip: process.platform !== 'win32', timeout: 60000 }, async t => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'acv-parent-test-')), temporary = path.join(root, 'Engine'), runtime = path.join(root, 'Runtime'), database = path.join(root, 'Database');
  const binary = path.join(project, 'dist', 'test-runtime', 'AntiCyberVirusFixture.exe');
  await mkdir(runtime); await mkdir(database); await writeFile(path.join(runtime, 'inert.txt'), 'fixture'); await writeFile(path.join(database, 'main.cvd'), 'fixture'); await writeFile(path.join(database, 'daily.cvd'), 'fixture');
  const original = path.join(root, 'original.txt'); await writeFile(original, 'ACV_TEST_DELAY');
  const child = spawn(process.execPath, [path.join(project, 'test-support', 'engine-parent.mjs'), JSON.stringify({ temporary, runtime, database, binary, original })], { windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
  const engine = new ResidentEngine({ worker: binary, temporary, verify: async () => ({ state: 'fixture' }), prepareSession: options => prepareSandboxSession({ ...options, runtimeFiles: ['inert.txt'] }) });
  t.after(async () => {
    if (child.exitCode === null && child.signalCode === null) { const exited = once(child, 'exit'); child.kill(); await exited; }
    await engine.close();
    assert.deepEqual(await readdir(path.join(temporary, 'Sessions')), [], 'Preserve failed guardian diagnostics: ' + root);
    assert.equal(path.dirname(root), path.resolve(os.tmpdir())); assert.ok(path.basename(root).startsWith('acv-parent-test-')); await rm(root, { recursive: true, force: true });
  });
  const lines = createInterface({ input: child.stdout });
  const ready = await Promise.race([once(lines, 'line').then(([line]) => JSON.parse(line)), once(child, 'exit').then(() => { throw new Error('Parent fixture exited before readiness.'); })]);
  lines.close(); const exited = once(child, 'exit'); child.kill(); await exited;
  for (let n = 0; n < 100; n++) {
    let live = false; for (const pid of [ready.guardian, ready.worker]) { try { process.kill(pid, 0); live = true; } catch (error) { if (error.code !== 'ESRCH') throw error; } }
    if (!live) break; if (n === 99) throw new Error('The guardian did not stop its parser.'); await new Promise(resolve => setTimeout(resolve, 50));
  }
  await writeFile(original, 'benign recovery fixture'); assert.equal((await engine.scan(original, { runtime, database })).status, 'no_detection');
  await assert.rejects(readFile(path.join(ready.session, 'session.json')), { code: 'ENOENT' });
});

test('cancelar a preparação da sandbox remove cópias sem iniciar o parser nem consumir limite de falhas', { skip: process.platform !== 'win32', timeout: 30000 }, async t => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'acv-prepare-test-')), runtime = path.join(root, 'Runtime'), database = path.join(root, 'Database'), temporary = path.join(root, 'Engine');
  await mkdir(runtime); await mkdir(database); await writeFile(path.join(runtime, 'inert.txt'), 'fixture'); await writeFile(path.join(database, 'main.cvd'), 'fixture'); await writeFile(path.join(database, 'daily.cvd'), 'fixture');
  const controller = new AbortController(); let verified = 0;
  const engine = new ResidentEngine({ worker: path.join(project, 'dist', 'test-runtime', 'AntiCyberVirusFixture.exe'), temporary, verify: async () => { if (++verified === 2) controller.abort(); return { state: 'fixture' }; }, prepareSession: options => prepareSandboxSession({ ...options, runtimeFiles: ['inert.txt'] }) });
  t.after(async () => { await engine.close(); assert.deepEqual(await readdir(path.join(temporary, 'Sessions')), []); assert.equal(path.dirname(root), path.resolve(os.tmpdir())); assert.ok(path.basename(root).startsWith('acv-prepare-test-')); await rm(root, { recursive: true, force: true }); });
  await assert.rejects(engine.ensure(runtime, database, controller.signal), { name: 'AbortError' }); assert.equal(engine.status().starts, 0); assert.equal(engine.failures.length, 0);
});
