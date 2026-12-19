const { readFile, lstat } = require('node:fs/promises');
const { spawn } = require('node:child_process');
const path = require('node:path');

function sessionFile(directory) { return path.join(directory, 'runtime', 'session.json'); }
async function connect(directory, { timeout = 1500 } = {}) {
  try {
    const filename = sessionFile(directory), info = await lstat(filename);
    if (!info.isFile() || info.isSymbolicLink() || info.size > 16384) return null;
    const record = JSON.parse(await readFile(filename, 'utf8'));
    const url = new URL(record.url), token = url.searchParams.get('token');
    if (record.protocol !== 1 || record.product !== 'AntiCyberVirus' || !Number.isInteger(record.pid) || record.pid <= 0 || !/^[a-f0-9-]{36}$/.test(record.session) || url.protocol !== 'http:' || url.hostname !== '127.0.0.1' || !url.port || url.pathname !== '/' || !/^[A-Za-z0-9_-]{32,128}$/.test(token || '') || url.username || url.password || url.hash) return null;
    const response = await fetch(url.origin + '/api/session', { headers: { 'x-anticybervirus-token': token }, signal: AbortSignal.timeout(timeout), redirect: 'error' });
    if (!response.ok) return null;
    if (!response.headers.get('content-type')?.startsWith('application/json') || Number(response.headers.get('content-length') || 0) > 16384) return null;
    let body = '';
    for await (const chunk of response.body) { body += Buffer.from(chunk).toString('utf8'); if (Buffer.byteLength(body) > 16384) throw new Error('Resposta da sessão acima do limite.'); }
    const live = JSON.parse(body);
    if (live.session !== record.session || live.pid !== record.pid || live.product !== record.product || live.protocol !== 1 || live.version !== record.version) return null;
    return { ...record, token, origin: url.origin };
  } catch { return null; }
}
async function start({ directory, executable, args, env, timeout = 30000, launch = spawn, version }) {
  const existing = await connect(directory);
  if (existing && (!version || existing.version === version)) return { ...existing, reused: true };
  if (existing) {
    try { await shutdown(existing); }
    catch (error) { throw new Error('O serviço da versão anterior precisa concluir a operação antes da atualização. ' + error.message); }
    const deadline = Date.now() + 15000;
    for (;;) {
      const live = await connect(directory);
      if (!live) break;
      if (Date.now() >= deadline) throw new Error('A versão anterior ainda está encerrando. Aguarde e abra o aplicativo novamente.');
      await new Promise(resolve => setTimeout(resolve, 150));
    }
  }
  const child = launch(executable, args, { env: { ...env, ANTICYBERVIRUS_RESIDENT: '1' }, detached: true, windowsHide: true, stdio: 'ignore' });
  let failure;
  child.once('error', error => { failure = error; }); child.unref();
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    if (failure) throw failure;
    const live = await connect(directory);
    if (live) {
      if (version && live.version !== version) throw new Error('Outra versão do serviço voltou a iniciar. Encerre a versão anterior pela bandeja antes de abrir esta atualização.');
      return { ...live, reused: live.pid !== child.pid };
    }
    if (child.exitCode !== null || child.signalCode) throw new Error('O serviço de proteção encerrou antes de ficar pronto. Verifique se uma versão anterior ainda está em execução.');
    await new Promise(resolve => setTimeout(resolve, 150));
  }
  // Do not terminate another process or a scan merely because discovery timed out.
  throw new Error('O serviço não confirmou a inicialização. Aguarde e tente abrir novamente.');
}
async function shutdown(session) {
  const response = await fetch(session.origin + '/api/service/shutdown', { method: 'POST', headers: { 'content-type': 'application/json', 'x-anticybervirus-token': session.token }, body: '{}', signal: AbortSignal.timeout(15000) });
  if (!response.ok) { const value = await response.json(); throw new Error(value.error || 'Não foi possível encerrar o serviço.'); }
}
module.exports = { connect, start, shutdown, sessionFile };
