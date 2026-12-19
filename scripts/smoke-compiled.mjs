import { spawn } from 'node:child_process';
import { mkdtemp, mkdir, rm } from 'node:fs/promises';
import { once } from 'node:events';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import os from 'node:os';
const resident = createRequire(import.meta.url)('../desktop/resident.cjs');
const project = fileURLToPath(new URL('..', import.meta.url));
const withClamAV = process.argv.includes('--with-clamav');
if (withClamAV && (!process.env.ANTICYBERVIRUS_CLAMAV_ROOT || !process.env.ANTICYBERVIRUS_CLAMAV_DB)) throw new Error('Informe runtime e definições oficiais preparados antes de executar o smoke com ClamAV.');
const directory = await mkdtemp(path.join(os.tmpdir(), 'acv-compiled-smoke-'));
const temp = path.join(directory, 'Temp'); await mkdir(temp);
const data = path.join(directory, 'AntiCyberVirus');
const child = spawn(path.join(project, 'dist', 'AntiCyberVirusService.exe'), [], { windowsHide: true, stdio: ['ignore', 'ignore', 'pipe'], env: { ...process.env, LOCALAPPDATA: directory, TEMP: temp, TMP: temp, ANTICYBERVIRUS_RESIDENT: '1' } });
let live, stderr = '';
child.stderr.on('data', data => { stderr = (stderr + data).slice(-4000); });
try {
  for (let n = 0; n < 100; n++) { live = await resident.connect(data); if (live) break; if (child.exitCode !== null || child.signalCode) throw new Error(stderr || 'O serviço compilado encerrou durante a abertura.'); await new Promise(resolve => setTimeout(resolve, 100)); }
  if (!live || live.pid !== child.pid) throw new Error('O serviço compilado não confirmou a sessão isolada.');
  const headers = { 'content-type': 'application/json', 'x-anticybervirus-token': live.token };
  if ((await fetch(live.origin + '/api/protection')).status !== 403) throw new Error('A API compilada aceitou acesso sem autenticação.');
  if ((await fetch(live.origin + '/api/threats')).status !== 403) throw new Error('O catálogo compilado aceitou acesso sem autenticação.');
  const catalog = await fetch(live.origin + '/api/threats', { headers }).then(response => response.json());
  if (!catalog.summary?.available || catalog.summary.total !== 0 || catalog.items?.length !== 0) throw new Error('O catálogo compilado não iniciou corretamente no perfil isolado.');
  if ((await fetch(live.origin + '/api/threats/export')).status !== 403) throw new Error('A exportação compilada aceitou acesso sem autenticação.');
  const exported = await fetch(live.origin + '/api/threats/export', { headers }).then(response => response.json());
  if (exported.schema !== 'anticybervirus.threat-catalog' || exported.items?.length !== 0 || !exported.summary?.capacity?.free) throw new Error('A exportação compilada não confirmou os registros e a capacidade do catálogo.');
  const started = await fetch(live.origin + '/api/scan', { method: 'POST', headers, body: JSON.stringify({ target: path.join(project, 'LICENSE'), engines: withClamAV ? ['clamav'] : [] }) }).then(response => response.json());
  let job;
  for (let n = 0; n < 600; n++) { job = await fetch(live.origin + '/api/scan/status?id=' + started.id, { headers }).then(response => response.json()); if (job.status !== 'running') break; await new Promise(resolve => setTimeout(resolve, 100)); }
  if (job.status !== 'completed' || job.result?.result !== 'no_detection') throw new Error('A análise compilada não concluiu como esperado.');
  if (withClamAV && (job.result.clamav?.mode !== 'resident-library' || job.result.clamav?.engine?.info?.isolation?.mode !== 'appcontainer' || job.result.clamav?.engine?.integrity?.state !== 'verified')) throw new Error('O motor compilado não confirmou execução, integridade e isolamento.');
  if (withClamAV) {
    const coverage = job.result.clamav;
    if (coverage.files_requested !== 1 || coverage.files_processed !== 1 || coverage.files_scanned !== 1 || coverage.files_partial !== 0 || coverage.files_errors !== 0 || coverage.files_unprocessed !== 0 || coverage.findings_total !== 0 || coverage.findings_omitted !== 0) throw new Error('A cobertura do ClamAV compilado não corresponde à fixture benigna.');
    if (coverage.engine.info.isolation.appContainer !== true || coverage.engine.info.isolation.capabilities !== 0 || coverage.engine.info.isolation.networkIsolated !== true) throw new Error('O fluxo padrão não confirmou AppContainer sem capacidades de rede.');
  }
  const exited = once(child, 'exit');
  for (let n = 0; ; n++) { try { await resident.shutdown(live); break; } catch (error) { if (n >= 50) throw error; await new Promise(resolve => setTimeout(resolve, 100)); } }
  await exited;
  if (child.exitCode !== 0) throw new Error('O serviço compilado não encerrou corretamente.');
  console.log(JSON.stringify({ compiled: true, version: job.result.version, result: job.result.result, clamav: job.result.clamav?.mode || 'not-executed', ...(withClamAV ? { integrity: 'verified', limits: job.result.clamav.engine.info.isolation } : {}) }));
} finally {
  if (child.exitCode === null && !child.signalCode) { const exited = once(child, 'exit'); child.kill(); await exited; }
  if (path.dirname(directory) !== path.resolve(os.tmpdir()) || !path.basename(directory).startsWith('acv-compiled-smoke-')) throw new Error('Pasta de teste inválida.');
  await rm(directory, { recursive: true, force: true });
}
