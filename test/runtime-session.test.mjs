import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, mkdir, readFile, writeFile } from 'node:fs/promises';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createRequire } from 'node:module';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
const resident = createRequire(import.meta.url)('../desktop/resident.cjs');

test('serviço residente publica sessão privada, reconecta e encerra por solicitação autenticada', { skip: process.platform !== 'win32', timeout: 30000 }, async t => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'acv-session-test-'));
  const temp = path.join(directory, 'Temp'); await mkdir(temp);
  const data = path.join(directory, 'AntiCyberVirus');
  const root = fileURLToPath(new URL('..', import.meta.url));
  const child = spawn(process.execPath, ['server.mjs'], { cwd: root, env: { ...process.env, LOCALAPPDATA: directory, TEMP: temp, TMP: temp, ANTICYBERVIRUS_RESIDENT: '1' }, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
  let live;
  t.after(async () => {
    if (child.exitCode === null && !child.signalCode) { const exit = once(child, 'exit'); child.kill(); await exit; }
    assert.equal(path.dirname(directory), path.resolve(os.tmpdir())); assert.ok(path.basename(directory).startsWith('acv-session-test-')); await rm(directory, { recursive: true, force: true });
  });
  for (let n = 0; n < 100; n++) { live = await resident.connect(data); if (live) break; await new Promise(resolve => setTimeout(resolve, 100)); }
  assert.ok(live); assert.equal(live.pid, child.pid);
  assert.equal((await fetch(live.origin + '/api/session')).status, 403);
  const reused = await resident.start({ directory: data, executable: 'must-not-launch', args: [], env: {}, launch: () => assert.fail('should reuse existing process') });
  assert.equal(reused.reused, true); assert.equal(reused.pid, child.pid);
  const record = JSON.parse(await readFile(resident.sessionFile(data), 'utf8'));
  await writeFile(resident.sessionFile(data), JSON.stringify({ ...record, session: '00000000-0000-0000-0000-000000000000' }));
  assert.equal(await resident.connect(data), null); // A listening port alone is not proof of service identity.
  await writeFile(resident.sessionFile(data), JSON.stringify(record));
  const exited = once(child, 'exit'); await resident.shutdown(live); await exited;
  assert.equal(child.exitCode, 0); assert.equal(await resident.connect(data), null);
});
