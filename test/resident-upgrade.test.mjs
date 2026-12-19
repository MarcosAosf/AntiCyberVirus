import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, unlink, rm } from 'node:fs/promises';
import { randomBytes, randomUUID } from 'node:crypto';
import { createServer } from 'node:http';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import os from 'node:os';
import { VERSION } from '../scanner.mjs';
const resident = createRequire(import.meta.url)('../desktop/resident.cjs');

test('desktop só substitui backend antigo após encerramento autenticado e sem operação ativa', { skip: process.platform !== 'win32', timeout: 30000 }, async t => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'acv-upgrade-test-')), directory = path.join(root, 'AntiCyberVirus'), temp = path.join(root, 'Temp');
  await mkdir(path.join(directory, 'runtime'), { recursive: true }); await mkdir(temp);
  const token = randomBytes(24).toString('base64url'), session = randomUUID(); let busy = true, launched = 0, child, live;
  const legacy = createServer(async (req, res) => {
    if (req.headers['x-anticybervirus-token'] !== token) { res.writeHead(403); return res.end(); }
    res.setHeader('content-type', 'application/json');
    if (req.url === '/api/session') return res.end(JSON.stringify({ product: 'AntiCyberVirus', protocol: 1, session, pid: process.pid, version: 'before-appcontainer' }));
    if (req.url === '/api/service/shutdown') {
      if (busy) { res.writeHead(409); return res.end(JSON.stringify({ error: 'operação da fixture em andamento' })); }
      await unlink(resident.sessionFile(directory)); res.writeHead(202); res.end('{}'); legacy.close(); return;
    }
    res.writeHead(404); res.end('{}');
  });
  await new Promise(resolve => legacy.listen(0, '127.0.0.1', resolve));
  await writeFile(resident.sessionFile(directory), JSON.stringify({ product: 'AntiCyberVirus', protocol: 1, session, pid: process.pid, version: 'before-appcontainer', url: `http://127.0.0.1:${legacy.address().port}/?token=${token}` }));
  t.after(async () => {
    legacy.close(); legacy.closeAllConnections();
    if (child?.exitCode === null && !child.signalCode) { const exited = once(child, 'exit'); if (live) await resident.shutdown(live).catch(() => child.kill()); else child.kill(); await exited; }
    assert.equal(path.dirname(root), path.resolve(os.tmpdir())); assert.ok(path.basename(root).startsWith('acv-upgrade-test-')); await rm(root, { recursive: true, force: true });
  });
  const config = { directory, executable: process.execPath, args: [fileURLToPath(new URL('../server.mjs', import.meta.url))], env: { ...process.env, LOCALAPPDATA: root, TEMP: temp, TMP: temp }, version: VERSION, launch: (...args) => { launched++; child = spawn(...args); return child; } };
  await assert.rejects(resident.start(config), /versão anterior.*operação/); assert.equal(launched, 0); assert.equal((await resident.connect(directory)).version, 'before-appcontainer');
  busy = false; live = await resident.start(config); assert.equal(launched, 1); assert.equal(live.version, VERSION); assert.notEqual(live.session, session);
});
