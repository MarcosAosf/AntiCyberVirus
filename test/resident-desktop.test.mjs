import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import os from 'node:os';
import { _electron } from 'playwright';
const require = createRequire(import.meta.url), resident = require('../desktop/resident.cjs');

test('desktop residente: fechar janela preserva serviço, cliente reconecta e watchdog recupera falha', { skip: process.platform !== 'win32', timeout: 45000 }, async t => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'acv-resident-ui-test-'));
  const local = path.join(directory, 'Local'), temp = path.join(directory, 'Temp'), roaming = path.join(directory, 'Roaming');
  for (const folder of [local, temp, roaming]) await mkdir(folder);
  const root = fileURLToPath(new URL('..', import.meta.url)), data = path.join(local, 'AntiCyberVirus');
  const env = { ...process.env, LOCALAPPDATA: local, TEMP: temp, TMP: temp, APPDATA: roaming, ANTICYBERVIRUS_TEST_LIFETIME: '0', ANTICYBERVIRUS_DISABLE_BUNDLED_CLAMAV: '1', ANTICYBERVIRUS_TEST_SOFTWARE_RENDERING: '1', npm_node_execpath: process.execPath }; delete env.ELECTRON_RUN_AS_NODE;
  let app, live;
  t.after(async () => {
    if (app) await app.evaluate(({ app }) => app.emit('before-quit'));
    live = await resident.connect(data);
    if (live) {
      await resident.shutdown(live);
    }
    if (app) await app.close();
    if (live) {
      for (let n = 0; n < 150; n++) {
        try { process.kill(live.pid, 0); await new Promise(resolve => setTimeout(resolve, 100)); }
        catch { break; }
      }
      assert.throws(() => process.kill(live.pid, 0), 'fixture service must exit before deleting its directory');
    }
    assert.equal(path.dirname(directory), path.resolve(os.tmpdir())); assert.ok(path.basename(directory).startsWith('acv-resident-ui-test-'));
    await rm(directory, { recursive: true, force: true });
  });
  const launch = async () => {
    app = await _electron.launch({ executablePath: require('electron'), args: [path.join(root, 'desktop', 'main.cjs')], cwd: root, env });
    const page = await app.firstWindow(); await page.locator('#connection.connected').waitFor({ timeout: 25000 }); return page;
  };
  let page = await launch(); live = await resident.connect(data); assert.ok(live); const firstPid = live.pid;
  assert.equal(live.version, require('../package.json').version);
  await app.evaluate(({ BrowserWindow }) => BrowserWindow.getAllWindows()[0].close());
  assert.equal(await app.evaluate(({ BrowserWindow }) => BrowserWindow.getAllWindows()[0].isVisible()), false);
  assert.equal((await resident.connect(data)).pid, firstPid);
  const reconnected = await resident.start({ directory: data, executable: 'must-not-launch', args: [], env: {}, launch: () => assert.fail('should reconnect') });
  assert.equal(reconnected.pid, firstPid);
  // Only this test's isolated, authenticated service is deliberately terminated.
  process.kill(firstPid);
  for (let n = 0; n < 200; n++) {
    live = await resident.connect(data); if (live && live.pid !== firstPid) break;
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  assert.ok(live && live.pid !== firstPid);
  let shownPid;
  for (let attempt = 0; attempt < 100; attempt++) {
    shownPid = await page.evaluate(() => window.antiCyberVirus.backgroundSettings().then(value => value.servicePid)).catch(() => null);
    if (shownPid === live.pid) break;
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  assert.equal(shownPid, live.pid);
});
