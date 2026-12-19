// Validate the real NSIS payload without changing installed-app registry entries or shortcuts.
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, mkdir, readdir, rm, realpath } from 'node:fs/promises';
import { createReadStream } from 'node:fs';
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import os from 'node:os';
import { _electron } from 'playwright';
const require = createRequire(import.meta.url), resident = require('../desktop/resident.cjs'), pkg = require('../package.json'), clam = require('../assets/clamav-package.json');
const exec = promisify(execFile), project = fileURLToPath(new URL('..', import.meta.url));
if (process.platform !== 'win32') throw new Error('O teste do instalador requer Windows.');
if (!process.env.ANTICYBERVIRUS_CLAMAV_ROOT || !process.env.ANTICYBERVIRUS_CLAMAV_DB) throw new Error('Informe runtime e definições oficiais preparados.');
const root = await mkdtemp(path.join(os.tmpdir(), 'acv-installer-smoke-'));
let app, live, scanId, removable = false;
const local = path.join(root, 'Local'), temp = path.join(root, 'Temp'), roaming = path.join(root, 'Roaming'), application = path.join(root, 'application'), archive = path.join(root, 'archive');
const data = path.join(local, 'AntiCyberVirus');
async function hash(file) { const value = createHash('sha256'); for await (const chunk of createReadStream(file)) value.update(chunk); return value.digest('hex'); }
async function request(route, body) {
  const headers = { 'content-type': 'application/json', 'x-anticybervirus-token': live.token };
  const response = await fetch(live.origin + route, { headers, ...(body === undefined ? {} : { method: 'POST', body: JSON.stringify(body) }), signal: AbortSignal.timeout(15000) });
  const result = await response.json(); if (!response.ok) throw new Error(result.error || 'Falha no aplicativo empacotado.'); return result;
}
try {
  for (const directory of [local, temp, roaming, archive, application]) await mkdir(directory);
  const installer = path.join(project, 'dist-desktop', `AntiCyberVirus-Setup-${pkg.version}-x64.exe`), seven = path.join(project, 'node_modules', 'electron-winstaller', 'vendor', '7z.exe');
  await exec(seven, ['t', installer], { windowsHide: true, timeout: 60000, maxBuffer: 1024 * 1024 });
  await exec(seven, ['x', '-y', '-o' + archive, installer, '$PLUGINSDIR\\app-64.7z'], { windowsHide: true, timeout: 60000, maxBuffer: 1024 * 1024 });
  await exec(seven, ['x', '-y', '-o' + application, path.join(archive, '$PLUGINSDIR', 'app-64.7z')], { windowsHide: true, timeout: 60000, maxBuffer: 1024 * 1024 });
  const resources = path.join(application, 'resources');
  for (const name of ['AntiCyberVirusClamWorker.exe', 'AntiCyberVirusService.exe']) if (await hash(path.join(resources, name)) !== await hash(path.join(project, 'dist', name))) throw new Error('O instalador contém um componente diferente da compilação validada: ' + name);
  if (await hash(path.join(resources, 'clamav-win-x64.zip')) !== clam.sha256) throw new Error('O pacote ClamAV do instalador não corresponde ao manifesto.');
  const env = { ...process.env, LOCALAPPDATA: local, APPDATA: roaming, TEMP: temp, TMP: temp, ANTICYBERVIRUS_TEST_LIFETIME: '0', ANTICYBERVIRUS_TEST_SOFTWARE_RENDERING: '1', ANTICYBERVIRUS_DISABLE_BUNDLED_CLAMAV: '1' };
  for (const key of ['ELECTRON_RUN_AS_NODE', 'ANTICYBERVIRUS_NATIVE_WORKER', 'ANTICYBERVIRUS_DISABLE_NATIVE_ENGINE', 'ANTICYBERVIRUS_ALLOW_LEGACY_CLAMSCAN']) delete env[key];
  app = await _electron.launch({ executablePath: path.join(application, 'AntiCyberVirus.exe'), args: ['--background'], cwd: application, env, timeout: 30000 });
  const page = await app.firstWindow(); await page.locator('#connection.connected').waitFor({ timeout: 30000 });
  live = await resident.connect(data); if (!live || live.version !== pkg.version) throw new Error('O desktop do instalador não confirmou a versão do serviço.');
  const started = await request('/api/scan', { target: path.join(project, 'LICENSE'), engines: ['clamav'] }); scanId = started.id;
  let job;
  for (let n = 0; n < 1800; n++) { job = await request('/api/scan/status?id=' + scanId); if (job.status !== 'running') break; await new Promise(resolve => setTimeout(resolve, 100)); }
  const policy = job?.result?.clamav?.engine?.info?.isolation;
  if (job?.status !== 'completed' || job.result.result !== 'no_detection' || policy?.mode !== 'appcontainer' || !policy.appContainer || policy.capabilities !== 0 || policy.networkIsolated !== true || job.result.clamav.engine.integrity?.state !== 'verified' || job.result.clamav.engine.info.version !== '1.5.5') throw new Error('O aplicativo do instalador não confirmou análise real em AppContainer: ' + JSON.stringify(job));
  console.log(JSON.stringify({ installerPayload: true, version: live.version, officialArchiveVerified: true, clamavSignatures: job.result.clamav.engine.info.signatures, isolation: policy }));
} finally {
  try {
  if (app) await app.evaluate(({ app }) => app.emit('before-quit')).catch(() => {});
  live ||= await resident.connect(data);
  if (live) {
    if (scanId) await request('/api/operations/cancel', { id: scanId }).catch(() => {});
    for (let attempt = 0; ; attempt++) {
      try { await resident.shutdown(live); break; }
      catch (error) { if (attempt >= 100) throw error; await new Promise(resolve => setTimeout(resolve, 100)); }
    }
    for (let n = 0; n < 150; n++) { try { process.kill(live.pid, 0); } catch (error) { if (error.code === 'ESRCH') { removable = true; break; } throw error; } await new Promise(resolve => setTimeout(resolve, 100)); }
  } else removable = true;
  } finally { if (app) await app.close(); }
  if (removable) {
    let sessions = []; try { sessions = await readdir(path.join(data, 'EngineTemp', 'Sessions')); } catch (error) { if (error.code !== 'ENOENT') throw error; }
    if (sessions.length) throw new Error('Sessões preservadas para diagnóstico: ' + root);
    if (path.dirname(await realpath(root)) !== await realpath(os.tmpdir()) || !path.basename(root).startsWith('acv-installer-smoke-')) throw new Error('Pasta de validação inválida.');
    await rm(root, { recursive: true, force: true, maxRetries: 8, retryDelay: 250 });
  } else throw new Error('O serviço de teste não encerrou; pasta preservada: ' + root);
}
