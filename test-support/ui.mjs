import { mkdtemp, mkdir, rm } from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { _electron } from 'playwright';
export async function launchFixture(t) {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'acv-ui-test-'));
  const local = path.join(directory, 'Local'), temp = path.join(local, 'Temp'), roaming = path.join(directory, 'Roaming');
  await mkdir(temp, { recursive: true }); await mkdir(roaming);
  const root = fileURLToPath(new URL('..', import.meta.url));
  const env = { ...process.env, ANTICYBERVIRUS_DISABLE_BUNDLED_CLAMAV: '1', ANTICYBERVIRUS_TEST_SOFTWARE_RENDERING: '1', ANTICYBERVIRUS_TEST_LIFETIME: '1', LOCALAPPDATA: local, APPDATA: roaming, TEMP: temp, TMP: temp, npm_node_execpath: process.execPath }; delete env.ELECTRON_RUN_AS_NODE;
  let app;
  t.after(async () => { if (app) await app.close(); assertFixture(directory); await rm(directory, { recursive: true, force: true }); });
  app = await _electron.launch({ executablePath: createRequire(import.meta.url)('electron'), args: [path.join(root, 'desktop', 'main.cjs')], cwd: root, env, acceptDownloads: true, timeout: 30000 });
  const page = await app.firstWindow(); const errors = []; page.on('pageerror', error => errors.push(error.message));
  await page.locator('#connection.connected').waitFor({ timeout: 25000 });
  await mkdir(path.join(root, 'artifacts'), { recursive: true });
  return { app, page, root, directory, local, temp, errors };
}
function assertFixture(directory) { if (path.dirname(directory) !== path.resolve(os.tmpdir()) || !path.basename(directory).startsWith('acv-ui-test-')) throw new Error('Diretório de teste inválido.'); }
export async function openView(page, view) {
  if (await page.locator('#workspace-dialog').evaluate(el => el.open)) await page.locator('#workspace-close').click();
  if (!(await page.locator('#main-menu').evaluate(el => el.open))) await page.locator('#main-menu > summary').click();
  await page.locator('[data-view="' + view + '"]').click();
}
export async function confirmAction(page, action) { await action(); await page.locator('#app-dialog[open]').waitFor(); await page.locator('#app-dialog-accept').click(); }
