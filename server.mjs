import { ThreatCatalog } from './threat-catalog.mjs';
import { RuntimeSession } from './runtime-session.mjs';
import { residentEngine } from './resident-engine.mjs';
import { FileMonitor } from './file-monitor.mjs';
import { clamAVManager } from './clamav.mjs';
import { OperationStore, dataDirectory } from './operations.mjs';
import { randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { readFile, lstat } from 'node:fs/promises';
import { getAsset, isSea } from 'node:sea';
import { listQuarantined, quarantineFinding, restoreQuarantined, scanCleanupCandidates, scanTarget, status, VERSION } from './scanner.mjs';
import { itemKey, optimizationPreferences, updateOptimizationPreferences, scanInstalledPrograms, sampleProgramUsage, trashCleanupCandidates } from './optimization.mjs';

const root = path.dirname(fileURLToPath(import.meta.url));
const webRoot = path.join(root, 'public');
const token = randomBytes(24).toString('base64url');
const allowedFiles = new Map([
  ['/', ['index.html', 'text/html; charset=utf-8']],
  ['/app.js', ['app.js', 'text/javascript; charset=utf-8']],
  ['/style.css', ['style.css', 'text/css; charset=utf-8']],
  ['/dashboard.js', ['dashboard.js', 'text/javascript; charset=utf-8']],
]);
const activeScans = new Map();
const scanJobs = new Map();
const cleanupReports = new Map();
const cleanupJobs = new Map();
let cleanupBusy = false;
let reviewStarting = false;
let remediationBusy = false;
const operations = new OperationStore();
const threats = new ThreatCatalog(path.join(dataDirectory(), 'Threats'));
const operationsReady = operations.initialize().then(async () => {
  try {
    await threats.initialize();
    const scans = [...operations.records.values()].filter(record => record.kind === 'scan' && record.result).sort((a, b) => a.startedAt.localeCompare(b.startedAt));
    for (const record of scans) await threats.ingest(record.result, record.id);
    for (const item of await listQuarantined()) {
      if (!item.present || item.state !== 'quarantined') continue;
      let missing = false;
      try { await lstat(item.originalPath); } catch (error) { missing = error.code === 'ENOENT'; }
      if (missing) await threats.quarantined(item.originalPath, item.sha256, item.id);
    }
  } catch (error) { threats.unavailable(error); }
});
const cleanupRuns = new Map();
const resident = process.env.ANTICYBERVIRUS_RESIDENT === '1';
const runtimeSession = new RuntimeSession(dataDirectory());
let shuttingDown = false;
let scanStarting = false;
let monitorChanging = false;
const monitor = new FileMonitor({
  busy: () => scanStarting || activeScans.size > 0 || cleanupBusy || remediationBusy || shuttingDown,
  scan: async (target, signal) => {
    const job = await beginScan(target, { title: 'Monitoramento · arquivo alterado', clamav: true, signal });
    await job.completion;
    if (!job.result) throw new Error(job.error || 'Análise interrompida.');
    return { ...job.result, operationId: job.id };
  },
});
async function beginScan(target, { title, defender = false, clamav = false, incremental = true, signal } = {}) {
  if (shuttingDown) throw new Error('O serviço está encerrando.');
  if (scanStarting || activeScans.size) throw new Error('Já existe uma varredura em andamento.');
  scanStarting = true;
  try {
    const operation = await operations.create('scan', { title, target });
    const id = operation.id;
    const job = { id, status: 'running', progress: { files_scanned: 0, files_discovered: 0, errors_count: 0, current_path: '', roots: [] }, result: null, error: null, controller: new AbortController() };
    const abort = () => job.controller.abort();
    if (signal?.aborted || shuttingDown) abort(); else signal?.addEventListener('abort', abort, { once: true });
    scanJobs.set(id, job); activeScans.set(id, job);
    job.completion = scanTarget(target, {
      defender, clamav, incremental, signal: job.controller.signal,
      onProgress: progress => { job.progress = { ...job.progress, ...progress }; operations.checkpoint(id, job.progress); },
    }).then(async result => {
      job.status = result.cancelled ? 'cancelled' : 'completed'; job.result = result;
      try { await threats.ingest(result, id); }
      catch (error) { result.alert_warning = 'O resultado foi obtido, mas os alertas não puderam ser preservados: ' + error.message; }

      await operations.update(id, { status: job.status, result, progress: job.progress });
    }).catch(async error => {
      job.status = job.controller.signal.aborted ? 'cancelled' : 'failed'; job.error = error.message;
      await operations.update(id, { status: job.status, error: job.error, progress: job.progress }).catch(() => {});
    }).finally(() => {
      signal?.removeEventListener('abort', abort); activeScans.delete(id);
      setTimeout(() => scanJobs.delete(id), 10 * 60 * 1000).unref?.();
    });
    return job;
  } finally { scanStarting = false; }
}


function send(res, status, body, contentType = 'application/json; charset=utf-8') {
  res.writeHead(status, {
    'content-type': contentType,
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'content-security-policy': "default-src 'self'; connect-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; base-uri 'none'; frame-ancestors 'none'",
    'referrer-policy': 'no-referrer',
    'x-frame-options': 'DENY',
  });
  res.end(body);
}

function authorized(req, url) {
  const host = req.headers.host ?? '';
  const origin = req.headers.origin;
  const supplied = req.headers['x-anticybervirus-token'] ?? url.searchParams.get('token');
  if (host !== `127.0.0.1:${port}` || supplied !== token) return false;
  if (origin && origin !== `http://127.0.0.1:${port}`) return false;
  return true;
}

async function readJson(req) {
  let text = '';
  for await (const chunk of req) {
    text += chunk;
    if (text.length > 262144) throw new Error('Corpo da requisição muito grande.');
  }
  if (shuttingDown) throw Object.assign(new Error('O serviço está encerrando.'), { statusCode: 503 });
  return JSON.parse(text || '{}');
}

async function assetText(name, filename) {
  return isSea() ? getAsset(name, 'utf8') : readFile(path.join(webRoot, filename), 'utf8');
}

async function runCleanup(id, selected, report, control) {
  const moved = [], failed = [];
  const progress = () => ({ total: selected.length, processed: moved.length + failed.length, moved: moved.length, failed: failed.length, bytes: moved.reduce((sum, item) => sum + (item.bytes || 0), 0) });
  try {
    for (let index = 0; index < selected.length && !control.cancelled; index += 10) {
      const batch = selected.slice(index, index + 10);
      // Write intent before asking Windows to move data, then commit its confirmed result.
      await operations.update(id, { inFlight: batch.map(item => ({ id: item.id, path: item.path })) });
      const result = await trashCleanupCandidates(batch);
      moved.push(...result.moved); failed.push(...result.failed);
      const processed = new Set([...result.moved, ...result.failed.filter(item => item.uncertain)].map(item => item.id));
      report.candidates = report.candidates.filter(item => !processed.has(item.id));
      await operations.update(id, { inFlight: [], outcome: { moved, failed }, progress: progress() });
    }
    const status = control.cancelled && moved.length + failed.length < selected.length ? 'cancelled' : 'completed';
    await operations.update(id, { status, outcome: { moved, failed }, progress: progress() });
    await updateOptimizationPreferences({ history: { id, at: new Date().toISOString(), moved: moved.length, bytes: progress().bytes, failed: failed.length } }).catch(() => {});
  } catch (error) {
    await operations.update(id, { status: 'failed', error: error.message, outcome: { moved, failed }, progress: progress() }).catch(() => { const record = operations.records.get(id); record.status = 'failed'; record.error = 'Não foi possível salvar o resultado. Confira a Lixeira antes de tentar novamente.'; });
  } finally { cleanupRuns.delete(id); cleanupBusy = false; }
}

async function handleRequest(req, res) {
  let url;
  try { url = new URL(req.url ?? '/', `http://${req.headers.host ?? '127.0.0.1'}`); }
  catch { return send(res, 400, JSON.stringify({ error: 'URL inválida.' })); }
  if (!authorized(req, url)) return send(res, 403, JSON.stringify({ error: 'Acesso local não autorizado.' }));

  if (req.method === 'GET' && allowedFiles.has(url.pathname)) {
    const [file, type] = allowedFiles.get(url.pathname);
    try {
      let body = await assetText(file, file);
      if (file === 'index.html') {
        body = body.replace('href="/style.css"', `href="/style.css?token=${token}"`)
          .replace('src="/app.js"', `src="/app.js?token=${token}"`)
          .replace('src="/dashboard.js"', `src="/dashboard.js?token=${token}"`);
      }
      return send(res, 200, body, type);
    } catch { return send(res, 404, 'Não encontrado.'); }
  }
  if (req.method === 'GET' && url.pathname === '/api/session') {
    return send(res, 200, JSON.stringify({ product: 'AntiCyberVirus', protocol: 1, session: runtimeSession.id, pid: process.pid, version: VERSION, resident }));
  }
  if (req.method === 'POST' && url.pathname === '/api/service/shutdown') {
    await readJson(req);
    if (activeScans.size || scanStarting || cleanupBusy || remediationBusy || reviewStarting || [...cleanupJobs.values()].some(job => job.status === 'running')) return send(res, 409, JSON.stringify({ error: 'Há uma operação em andamento. Aguarde ou cancele a análise; limpeza, quarentena e restauração precisam confirmar o resultado antes de encerrar.' }));
    send(res, 202, JSON.stringify({ status: 'stopping' }));
    setImmediate(() => { void shutdownService(); }); return;
  }
  if (shuttingDown && req.method === 'POST') return send(res, 503, JSON.stringify({ error: 'O serviço está encerrando.' }));
  if (req.method === 'GET' && url.pathname === '/api/protection') {
    return send(res, 200, JSON.stringify({ threats: threats.summary(), monitor: monitor.status(), clamav: await clamAVManager.status(), engine: residentEngine.status(), service: { resident, pid: process.pid, version: VERSION } }));
  }
  if (req.method === 'POST' && url.pathname === '/api/protection/monitor') {
    const body = await readJson(req);
    if (typeof body.enabled !== 'boolean') return send(res, 400, JSON.stringify({ error: 'Informe enabled como booleano.' }));
    if (monitorChanging) return send(res, 409, JSON.stringify({ error: 'Aguarde a preparação do monitoramento.' }));
    monitorChanging = true;
    try { return send(res, 200, JSON.stringify(await monitor.setEnabled(body.enabled))); }
    finally { monitorChanging = false; }
  }
  if (req.method === 'POST' && url.pathname === '/api/clamav/update') {
    if (!(await clamAVManager.status()).available) return send(res, 409, JSON.stringify({ error: 'ClamAV indisponível; confira a instalação.' }));
    void clamAVManager.update({ force: true }).catch(() => {});
    return send(res, 202, JSON.stringify({ status: 'updating' }));
  }
  if (req.method === 'GET' && url.pathname === '/api/threats') {
    const filter = url.searchParams.get('filter') || 'attention';
    const offset = Number(url.searchParams.get('offset') || 0);
    if (!['attention', 'all', 'reviewed', 'quarantined', 'restored'].includes(filter) || !Number.isInteger(offset) || offset < 0 || offset > 3000) return send(res, 400, JSON.stringify({ error: 'Filtro de alertas inválido.' }));
    return send(res, threats.available ? 200 : 503, JSON.stringify(threats.list({ filter, offset })));
  }
  if (req.method === 'POST' && url.pathname === '/api/threats/review') {
    const body = await readJson(req);
    if (typeof body.id !== 'string' || !/^[a-f0-9]{64}$/.test(body.id)) return send(res, 400, JSON.stringify({ error: 'Identificador de alerta inválido.' }));
    try { return send(res, 200, JSON.stringify(await threats.review(body.id))); }
    catch (error) { return send(res, 409, JSON.stringify({ error: error.message })); }
  }
  if (req.method === 'GET' && url.pathname === '/api/threats/export') {
    try {
      const report = await threats.exportRecords();
      res.setHeader('content-disposition', 'attachment; filename="AntiCyberVirus-alertas.json"');
      return send(res, 200, JSON.stringify({ ...report, productVersion: VERSION }));
    } catch (error) { return send(res, 503, JSON.stringify({ error: error.message })); }
  }
  if (req.method === 'POST' && url.pathname === '/api/threats/remove') {
    const body = await readJson(req);
    if (typeof body.id !== 'string' || !/^[a-f0-9]{64}$/.test(body.id) || !Number.isSafeInteger(body.revision) || body.revision < 0) return send(res, 400, JSON.stringify({ error: 'Identidade ou revisão do catálogo inválida.' }));
    try { return send(res, 200, JSON.stringify(await threats.removeReviewed(body.id, body.revision))); }
    catch (error) { return send(res, 409, JSON.stringify({ error: error.message })); }
  }
  if (req.method === 'GET' && url.pathname === '/api/dashboard') {
    const records = [...operations.records.values()].sort((a, b) => b.startedAt.localeCompare(a.startedAt));
    const review = records.find(record => record.result?.space);
    const scan = records.find(record => record.kind === 'scan' && record.result);
    return send(res, 200, JSON.stringify({ operations: operations.list(), space: review?.result?.space ? { ...review.result.space, examinedAt: review.result.createdAt, outdated: records.some(record => record.kind === 'cleanup' && record.startedAt > review.startedAt && (record.outcome?.moved?.length || 0) > 0) } : null, lastReviewId: review?.id || null, lastScan: scan?.result ? { files: scan.result.files_scanned, cacheHits: scan.result.static_cache?.hits || 0, result: scan.result.result } : null, warning: operations.warning }));
  }
  if (req.method === 'GET' && url.pathname === '/api/operations') {
    return send(res, 200, JSON.stringify({ operations: operations.list(), warning: operations.warning }));
  }
  if (req.method === 'GET' && ['/api/operations/item', '/api/operations/export'].includes(url.pathname)) {
    const operation = operations.get(url.searchParams.get('id'));
    if (!operation) return send(res, 404, JSON.stringify({ error: 'Operação não encontrada.' }));
    if (url.pathname.endsWith('/export')) res.setHeader('content-disposition', 'attachment; filename="AntiCyberVirus-' + operation.id + '.json"');
    return send(res, 200, JSON.stringify(operation));
  }
  if (req.method === 'POST' && url.pathname === '/api/operations/cancel') {
    const body = await readJson(req);
    const run = cleanupRuns.get(body.id);
    const job = scanJobs.get(body.id) || cleanupJobs.get(body.id);
    if (run) run.cancelled = true;
    else if (job?.status === 'running') job.controller.abort();
    else return send(res, 409, JSON.stringify({ error: 'Esta operação já foi encerrada.' }));
    return send(res, 202, JSON.stringify({ status: 'cancelling' }));
  }
  if (req.method === 'POST' && url.pathname === '/api/cleanup/start') {
    const body = await readJson(req);
    if (body.confirmed !== true || typeof body.scanId !== 'string' || !Array.isArray(body.ids) || !body.ids.length || body.ids.length > 3000 || body.ids.some(id => typeof id !== 'string')) return send(res, 400, JSON.stringify({ error: 'Seleção inválida. Confirme a limpeza.' }));
    const report = cleanupReports.get(body.scanId);
    if (!report) return send(res, 409, JSON.stringify({ error: 'Faça uma nova análise antes de limpar. O histórico preservado não autoriza uma nova exclusão.' }));
    if (cleanupBusy) return send(res, 409, JSON.stringify({ error: 'Uma limpeza já está em andamento.' }));
    const byId = new Map(report.candidates.map(item => [item.id, item]));
    const selected = [...new Set(body.ids)].map(id => byId.get(id));
    if (selected.some(item => !item)) return send(res, 400, JSON.stringify({ error: 'Há itens fora desta análise.' }));
    cleanupBusy = true;
    let operation;
    try { operation = await operations.create('cleanup', { title: 'Limpeza revisada', sourceId: body.scanId, progress: { total: selected.length, processed: 0, moved: 0, failed: 0, bytes: 0 } }); }
    catch (error) { cleanupBusy = false; throw error; }
    const control = { cancelled: shuttingDown }; cleanupRuns.set(operation.id, control);
    void runCleanup(operation.id, selected, report, control);
    return send(res, 202, JSON.stringify({ id: operation.id, status: 'running' }));
  }
  if (req.method === 'GET' && url.pathname === '/api/status') {
    return send(res, 200, JSON.stringify(await status()));
  }
  if (req.method === 'POST' && url.pathname === '/api/cleanup/scan') {
    if (!['application/json', 'application/json; charset=utf-8'].includes(req.headers['content-type'] ?? '')) return send(res, 415, JSON.stringify({ error: 'Use application/json.' }));
    try {
      const body = await readJson(req);
      if (!['all', 'temporary', 'files', 'programs'].includes(body.scope) || ![3, 6, 12].includes(body.months ?? 3) || ![7, 14, 30].includes(body.tempDays ?? 7)) return send(res, 400, JSON.stringify({ error: 'Critérios de otimização inválidos.' }));
      if (reviewStarting || [...cleanupJobs.values()].some(job => job.status === 'running')) return send(res, 409, JSON.stringify({ error: 'Já existe uma análise de otimização em andamento.' }));
      reviewStarting = true;
      let operation;
      try { operation = await operations.create('review', { title: body.scope === 'programs' ? 'Revisão de programas' : 'Análise de espaço e limpeza', criteria: { scope: body.scope, months: body.months ?? 3, tempDays: body.tempDays ?? 7 } }); }
      finally { reviewStarting = false; }
      const id = operation.id;
      const job = { id, status: 'running', progress: {}, result: null, controller: new AbortController() };
      if (shuttingDown) job.controller.abort();
      cleanupJobs.set(id, job);
      (async () => {
        try {
          const preferences = await optimizationPreferences();
          if (body.directory !== undefined && (typeof body.directory !== 'string' || body.directory.length > 4096)) throw new Error('Pasta inválida.');
          const options = { directory: body.directory, months: body.months ?? 3, tempDays: body.tempDays ?? 7, signal: job.controller.signal, onProgress: p => { job.progress = { ...job.progress, ...p }; operations.checkpoint(id, job.progress); } };
          const report = body.scope === 'programs' ? { candidates: [], programs: await scanInstalledPrograms(options) } : await scanCleanupCandidates({ ...options, scope: body.scope });
          if (body.scope === 'all') {
            try { report.programs = await scanInstalledPrograms(options); }
            catch (error) { if (job.controller.signal.aborted) throw error; report.programWarning = 'Inventário de programas indisponível; os arquivos foram analisados.'; }
          }
          job.controller.signal.throwIfAborted();
          report.candidates = report.candidates.map(item => ({ ...item, key: itemKey(item) })).filter(item => !preferences.ignored.includes(item.key));
          if (report.programs) report.programs.items = report.programs.items.map(item => ({ ...item, key: itemKey(item) })).filter(item => !preferences.ignored.includes(item.key));
          cleanupReports.set(id, report);
          job.status = 'completed'; job.result = { id, ...report };
          await operations.update(id, { status: 'completed', progress: job.progress, result: job.result });
        } catch (error) { job.status = job.controller.signal.aborted ? 'cancelled' : 'failed'; job.error = error.message; await operations.update(id, { status: job.status, error: job.error, progress: job.progress }).catch(() => {}); }
        finally {
          job.lastActivityAt = Date.now();
          const expire = () => {
            const remaining = 30 * 60 * 1000 - (Date.now() - job.lastActivityAt);
            if (cleanupBusy || remaining > 0) return setTimeout(expire, Math.max(1000, remaining)).unref?.();
            cleanupReports.delete(id); cleanupJobs.delete(id);
          };
          setTimeout(expire, 30 * 60 * 1000).unref?.();
        }
      })();
      return send(res, 202, JSON.stringify({ id, status: 'running' }));
    } catch (error) { return send(res, 400, JSON.stringify({ error: error.message })); }
  }
  if (req.method === 'GET' && url.pathname === '/api/cleanup/status') {
    const job = cleanupJobs.get(url.searchParams.get('id'));
    return job ? send(res, 200, JSON.stringify({ id: job.id, status: job.status, progress: job.progress, result: job.result ? { ...job.result, candidates: cleanupReports.get(job.id)?.candidates || [] } : null, error: job.error })) : send(res, 404, JSON.stringify({ error: 'Análise expirada.' }));
  }
  if (req.method === 'POST' && url.pathname === '/api/cleanup/cancel') {
    const body = await readJson(req).catch(() => null);
    const job = cleanupJobs.get(body?.id);
    if (!job || job.status !== 'running') return send(res, 404, JSON.stringify({ error: 'Análise ativa não encontrada.' }));
    job.controller.abort();
    return send(res, 202, JSON.stringify({ status: 'cancelling' }));
  }
  if (req.method === 'GET' && url.pathname === '/api/optimization/preferences') {
    try { return send(res, 200, JSON.stringify(await optimizationPreferences())); }
    catch (error) { return send(res, 500, JSON.stringify({ error: error.message })); }
  }
  if (req.method === 'POST' && url.pathname === '/api/optimization/preferences') {
    const body = await readJson(req).catch(() => null);
    if (!body || (body.reset !== true && body.clearObservation !== true && typeof body.observe !== 'boolean' && !/^[a-f0-9]{64}$/.test(body.ignore ?? ''))) return send(res, 400, JSON.stringify({ error: 'Preferência inválida.' }));
    try {
      const preferences = await updateOptimizationPreferences({ ignore: body.ignore, reset: body.reset === true, observe: body.observe, clearObservation: body.clearObservation === true });
      if (body.observe === true) void sampleProgramUsage();
      return send(res, 200, JSON.stringify(preferences));
    }
    catch (error) { return send(res, 500, JSON.stringify({ error: error.message })); }
  }
  if (req.method === 'POST' && url.pathname === '/api/cleanup/trash') {
    if (!['application/json', 'application/json; charset=utf-8'].includes(req.headers['content-type'] ?? '')) return send(res, 415, JSON.stringify({ error: 'Use application/json.' }));
    const body = await readJson(req).catch(() => null);
    if (body?.confirmed !== true || typeof body.scanId !== 'string' || !Array.isArray(body.ids) || !body.ids.length || body.ids.length > 100 || body.ids.some(id => typeof id !== 'string')) {
      return send(res, 400, JSON.stringify({ error: 'Confirme a ação e selecione de 1 a 100 itens válidos.' }));
    }
    const report = cleanupReports.get(body.scanId);
    if (!report) return send(res, 404, JSON.stringify({ error: 'A análise expirou. Faça uma nova análise.' }));
    if (cleanupBusy) return send(res, 409, JSON.stringify({ error: 'Uma limpeza está em andamento. Aguarde.' }));
    cleanupBusy = true;
    const cleanupJob = cleanupJobs.get(body.scanId);
    if (cleanupJob) cleanupJob.lastActivityAt = Date.now();
    const moved = [];
    const failed = [];
    try {
    const candidates = [];
    for (const id of [...new Set(body.ids)]) {
      const candidate = report.candidates.find(item => item.id === id);
      if (!candidate) failed.push({ id, error: 'Item não pertence a esta análise.' });
      else candidates.push(candidate);
    }
    const batch = await trashCleanupCandidates(candidates);
    moved.push(...batch.moved); failed.push(...batch.failed);
    const processed = new Set([...batch.moved, ...batch.failed.filter(item => item.uncertain)].map(item => item.id));
    report.candidates = report.candidates.filter(item => !processed.has(item.id));
    let historyError = null;
    try { await updateOptimizationPreferences({ history: { at: new Date().toISOString(), moved: moved.length, bytes: moved.reduce((n, item) => n + item.bytes, 0), failed: failed.length } }); }
    catch { historyError = 'Os itens foram processados, mas não foi possível salvar o histórico.'; }
    return send(res, 200, JSON.stringify({ moved, failed, historyError }));
    } finally { cleanupBusy = false; if (cleanupJob) cleanupJob.lastActivityAt = Date.now(); }
  }
  if (req.method === 'GET' && url.pathname === '/api/quarantine') {
    try { return send(res, 200, JSON.stringify({ items: await listQuarantined() })); }
    catch (error) { return send(res, 500, JSON.stringify({ error: error.message })); }
  }
  if (req.method === 'POST' && ['/api/quarantine', '/api/quarantine/restore'].includes(url.pathname)) {
    const body = await readJson(req).catch(() => null);
    if (!body) return send(res, 400, JSON.stringify({ error: 'Solicitação inválida.' }));
    if (remediationBusy) return send(res, 409, JSON.stringify({ error: 'Uma quarentena ou restauração está em andamento. Aguarde a confirmação.' }));
    remediationBusy = true;
    try {
      if (url.pathname.endsWith('/restore')) {
        const result = await restoreQuarantined(body.id, body.destination);
        try { await threats.restored(result, result.originalPath); } catch { result.warning = 'Arquivo restaurado; o catálogo não pôde registrar essa alteração. Faça uma nova análise.'; }
        return send(res, 200, JSON.stringify(result));
      }
      const alert = typeof body.threatId === 'string' ? threats.get(body.threatId) : null;
      const job = scanJobs.get(body.scanId) || (operations.get(body.scanId)?.kind === 'scan' ? operations.get(body.scanId) : null);
      const finding = alert ? { path: alert.path, sha256: alert.sha256, local_signature: { label: alert.labels[0] }, own_engine: { verdict: alert.verdict }, detections: alert.detectors }
        : job?.status === 'completed' ? job.result?.files?.find(item => item.path === body.path && item.sha256 === body.sha256) : null;
      if (!finding) return send(res, 404, JSON.stringify({ error: 'O alerta ou relatório não está disponível. Faça uma nova análise.' }));
      const trustedHit = finding && (['detected', 'test_signature', 'suspicious'].includes(finding.own_engine?.verdict)
        || (finding.detections?.length ?? 0) > 0);
      if (!trustedHit) return send(res, 403, JSON.stringify({ error: 'Este arquivo não corresponde a uma detecção confirmada no relatório.' }));
      const result = await quarantineFinding(finding.path, finding.sha256, finding.local_signature?.label || finding.own_engine?.verdict || 'AntiCyberVirus');
      try { await threats.quarantined(finding.path, finding.sha256, result.id); } catch { result.warning = (result.warning ? result.warning + ' ' : '') + 'O arquivo foi movido; o catálogo não pôde registrar essa alteração.'; }
      return send(res, 200, JSON.stringify(result));
    } catch (error) { return send(res, 409, JSON.stringify({ error: error.message })); }
    finally { remediationBusy = false; }
  }
  if (req.method === 'GET' && url.pathname === '/api/scan/status') {
    const job = scanJobs.get(url.searchParams.get('id'));
    if (!job) return send(res, 404, JSON.stringify({ error: 'Varredura não encontrada.' }));
    return send(res, 200, JSON.stringify({ id: job.id, status: job.status, progress: job.progress, result: job.result, error: job.error }));
  }
  if (req.method === 'POST' && url.pathname === '/api/scan/cancel') {
    const body = await readJson(req).catch(() => null);
    const job = body?.id ? scanJobs.get(body.id) : null;
    if (!job || job.status !== 'running') return send(res, 404, JSON.stringify({ error: 'Varredura ativa não encontrada.' }));
    job.controller.abort();
    return send(res, 202, JSON.stringify({ status: 'cancelling' }));
  }
  if (req.method === 'POST' && url.pathname === '/api/scan') {
    if (!['application/json', 'application/json; charset=utf-8'].includes(req.headers['content-type'] ?? '')) {
      return send(res, 415, JSON.stringify({ error: 'Use application/json.' }));
    }
    const body = await readJson(req).catch(error => null);
    const computerScope = body?.scope === 'computer';
    const quickScope = body?.scope === 'quick';
    if (!body || (!computerScope && !quickScope && (typeof body.target !== 'string' || body.target.length > 4096))) {
      return send(res, 400, JSON.stringify({ error: 'Caminho inválido.' }));
    }
    if (activeScans.size) {
      const activeJob = activeScans.values().next().value;
      return send(res, 409, JSON.stringify({ error: 'Já existe uma varredura em andamento.', id: activeJob.id, status: activeJob.status }));
    }
    const selected = Array.isArray(body.engines) ? body.engines.filter(x => ['defender', 'clamav'].includes(x)) : ['clamav'];
    try {
      const job = await beginScan(computerScope ? '@computer' : quickScope ? '@quick' : body.target, {
        title: quickScope ? 'Análise rápida' : computerScope ? 'Análise completa' : 'Análise de arquivo ou pasta',
        defender: selected.includes('defender'), clamav: selected.includes('clamav'), incremental: body.incremental !== false,
      });
      return send(res, 202, JSON.stringify({ id: job.id, status: job.status }));
    } catch (error) { return send(res, 409, JSON.stringify({ error: error.message })); }

  }
  send(res, 404, JSON.stringify({ error: 'Rota não encontrada.' }));
}
const server = createServer((req, res) => { void handleRequest(req, res).catch(error => { if (!res.headersSent && !res.destroyed) send(res, error.statusCode || 500, JSON.stringify({ error: error.message })); }); });

let port = 0;
server.on('listening', () => {
  port = server.address().port;
  void (async () => {
    if (resident) await runtimeSession.publish({ port, token, version: VERSION });
    void monitor.initialize().catch(() => {});
    const updateDefinitions = () => { if (!shuttingDown) void clamAVManager.update().catch(() => {}); };
    const firstUpdate = setTimeout(updateDefinitions, 15000); firstUpdate.unref();
    setInterval(updateDefinitions, 60 * 60 * 1000).unref();
    console.log(`AntiCyberVirus ${VERSION} disponível somente neste computador: http://127.0.0.1:${port}/?token=${token}`);
    console.log(resident ? 'Serviço residente ativo; a janela pode reconectar sem encerrar a proteção.' : 'Mantenha esta janela aberta durante o uso; Ctrl+C encerra o aplicativo.');
  })().catch(error => { console.error(error.message); void shutdownService(1); });
});
async function shutdownService(code = 0) {
  if (shuttingDown) return;
  shuttingDown = true;
  for (const job of activeScans.values()) job.controller.abort();
  for (const job of cleanupJobs.values()) if (job.status === 'running') job.controller.abort();
  for (const control of cleanupRuns.values()) control.cancelled = true;
  try {
    // Shutdown from the UI refuses active work. Signal handling only stops at confirmed batch boundaries.
    while (cleanupBusy || remediationBusy) await new Promise(resolve => setTimeout(resolve, 100));
    await monitor.close(); await residentEngine.close(); await clamAVManager.close();
    await Promise.allSettled([...activeScans.values()].map(job => job.completion));
    await threats.close(); await operations.close();
    if (resident) await runtimeSession.close();
    server.close(() => { process.exitCode = code; }); server.closeAllConnections();
  } catch (error) { console.error('Falha ao encerrar com confirmação: ' + error.message); process.exitCode = 1; }
}
process.once('SIGINT', () => { void shutdownService(); });
process.once('SIGTERM', () => { void shutdownService(); });
operationsReady.then(() => server.listen(0, '127.0.0.1')).catch(error => { console.error(error.message); process.exitCode = 1; });
setInterval(() => { void sampleProgramUsage(); }, 60000).unref();
void sampleProgramUsage();
