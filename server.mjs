import { randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { readFile } from 'node:fs/promises';
import { getAsset, isSea } from 'node:sea';
import { listQuarantined, quarantineFinding, restoreQuarantined, scanCleanupCandidates, scanTarget, status, trashCleanupCandidate, VERSION } from './scanner.mjs';

const root = path.dirname(fileURLToPath(import.meta.url));
const webRoot = path.join(root, 'public');
const token = randomBytes(24).toString('base64url');
const allowedFiles = new Map([
  ['/', ['index.html', 'text/html; charset=utf-8']],
  ['/app.js', ['app.js', 'text/javascript; charset=utf-8']],
  ['/style.css', ['style.css', 'text/css; charset=utf-8']],
]);
const activeScans = new Map();
const scanJobs = new Map();
const cleanupReports = new Map();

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
    if (text.length > 32768) throw new Error('Corpo da requisição muito grande.');
  }
  return JSON.parse(text || '{}');
}

async function assetText(name, filename) {
  return isSea() ? getAsset(name, 'utf8') : readFile(path.join(webRoot, filename), 'utf8');
}

const server = createServer(async (req, res) => {
  const url = new URL(req.url ?? '/', `http://${req.headers.host ?? '127.0.0.1'}`);
  if (!authorized(req, url)) return send(res, 403, JSON.stringify({ error: 'Acesso local não autorizado.' }));

  if (req.method === 'GET' && allowedFiles.has(url.pathname)) {
    const [file, type] = allowedFiles.get(url.pathname);
    try {
      let body = await assetText(file, file);
      if (file === 'index.html') {
        body = body.replace('href="/style.css"', `href="/style.css?token=${token}"`)
          .replace('src="/app.js"', `src="/app.js?token=${token}"`);
      }
      return send(res, 200, body, type);
    } catch { return send(res, 404, 'Não encontrado.'); }
  }
  if (req.method === 'GET' && url.pathname === '/api/status') {
    return send(res, 200, JSON.stringify(await status()));
  }
  if (req.method === 'POST' && url.pathname === '/api/cleanup/scan') {
    if (!['application/json', 'application/json; charset=utf-8'].includes(req.headers['content-type'] ?? '')) return send(res, 415, JSON.stringify({ error: 'Use application/json.' }));
    try {
      const body = await readJson(req);
      const report = await scanCleanupCandidates({ scope: body.scope === 'temporary' ? 'temporary' : 'all' });
      const id = randomBytes(12).toString('hex');
      cleanupReports.set(id, report);
      setTimeout(() => cleanupReports.delete(id), 15 * 60 * 1000).unref?.();
      return send(res, 200, JSON.stringify({ id, ...report }));
    } catch (error) { return send(res, 500, JSON.stringify({ error: error.message })); }
  }
  if (req.method === 'POST' && url.pathname === '/api/cleanup/trash') {
    if (!['application/json', 'application/json; charset=utf-8'].includes(req.headers['content-type'] ?? '')) return send(res, 415, JSON.stringify({ error: 'Use application/json.' }));
    const body = await readJson(req).catch(() => null);
    if (!body?.confirmed || typeof body.scanId !== 'string' || !Array.isArray(body.ids) || !body.ids.length || body.ids.length > 100 || body.ids.some(id => typeof id !== 'string')) {
      return send(res, 400, JSON.stringify({ error: 'Confirme a ação e selecione de 1 a 100 itens válidos.' }));
    }
    const report = cleanupReports.get(body.scanId);
    if (!report) return send(res, 404, JSON.stringify({ error: 'A análise expirou. Faça uma nova análise.' }));
    const moved = [];
    const failed = [];
    for (const id of [...new Set(body.ids)]) {
      const candidate = report.candidates.find(item => item.id === id);
      if (!candidate) { failed.push({ id, error: 'Item não pertence a esta análise.' }); continue; }
      try {
        moved.push(await trashCleanupCandidate(candidate));
        report.candidates = report.candidates.filter(item => item.id !== id);
      } catch (error) { failed.push({ id, path: candidate.path, error: error.message }); }
    }
    return send(res, 200, JSON.stringify({ moved, failed }));
  }
  if (req.method === 'GET' && url.pathname === '/api/quarantine') {
    try { return send(res, 200, JSON.stringify({ items: await listQuarantined() })); }
    catch (error) { return send(res, 500, JSON.stringify({ error: error.message })); }
  }
  if (req.method === 'POST' && ['/api/quarantine', '/api/quarantine/restore'].includes(url.pathname)) {
    const body = await readJson(req).catch(() => null);
    if (!body) return send(res, 400, JSON.stringify({ error: 'Solicitação inválida.' }));
    try {
      if (url.pathname.endsWith('/restore')) return send(res, 200, JSON.stringify(await restoreQuarantined(body.id)));
      const job = scanJobs.get(body.scanId);
      if (!job || job.status !== 'completed' || !Array.isArray(job.result?.files)) return send(res, 404, JSON.stringify({ error: 'O relatório desta análise não está mais disponível.' }));
      const finding = job.result.files.find(item => item.path === body.path && item.sha256 === body.sha256);
      const trustedHit = finding && (['detected', 'test_signature', 'suspicious'].includes(finding.own_engine?.verdict)
        || (finding.detections?.length ?? 0) > 0);
      if (!trustedHit) return send(res, 403, JSON.stringify({ error: 'Este arquivo não corresponde a uma detecção confirmada no relatório.' }));
      const result = await quarantineFinding(finding.path, finding.sha256, finding.local_signature?.label || finding.own_engine?.verdict || 'AntiCyberVirus');
      return send(res, 200, JSON.stringify(result));
    } catch (error) { return send(res, 409, JSON.stringify({ error: error.message })); }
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
    const id = randomBytes(8).toString('hex');
    const job = { id, status: 'running', progress: { files_scanned: 0, files_discovered: 0, errors_count: 0, current_path: '', roots: [] }, result: null, error: null, controller: new AbortController() };
    scanJobs.set(id, job);
    activeScans.set(id, job);
    const selected = Array.isArray(body.engines) ? body.engines.filter(x => ['defender', 'clamav'].includes(x)) : [];
    scanTarget(computerScope ? '@computer' : quickScope ? '@quick' : body.target, {
      defender: selected.includes('defender'),
      clamav: selected.includes('clamav'),
      signal: job.controller.signal,
      onProgress: progress => { job.progress = { ...job.progress, ...progress }; },
    }).then(result => {
      job.status = result.cancelled ? 'cancelled' : 'completed';
      job.result = result;
    }).catch(error => {
      job.status = 'failed';
      job.error = error.message;
    }).finally(() => {
      activeScans.delete(id);
      setTimeout(() => scanJobs.delete(id), 10 * 60 * 1000).unref?.();
    });
    return send(res, 202, JSON.stringify({ id, status: job.status }));
  }
  send(res, 404, JSON.stringify({ error: 'Rota não encontrada.' }));
});

let port = 0;
server.on('listening', () => {
  port = server.address().port;
  console.log(`AntiCyberVirus ${VERSION} disponível somente neste computador: http://127.0.0.1:${port}/?token=${token}`);
  console.log('Mantenha esta janela aberta durante o uso; Ctrl+C encerra o aplicativo.');
});
server.listen(0, '127.0.0.1');
