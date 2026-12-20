import { randomUUID, createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { mkdir, copyFile, lstat, realpath, rm, opendir, statfs } from 'node:fs/promises';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import path from 'node:path';
import manifest from './assets/clamav-runtime-manifest.json' with { type: 'json' };
import integrity from './runtime-integrity.cjs';
import { privateDirectory } from './private-directory.mjs';
import { writeAtomicJson, readBoundedJson } from './atomic-json.mjs';
import { processStartedAt } from './process-identity.mjs';
import { SnapshotStore } from './scan-snapshot.mjs';
const { verifyRuntime } = integrity;
const execute = promisify(execFile);
const SESSION = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;

async function hashFile(file, signal) {
  const hash = createHash('sha256'); for await (const data of createReadStream(file, { ...(signal ? { signal } : {}) })) hash.update(data); return hash.digest('hex');
}
async function copyStable(source, destination, signal, expectedBytes) {
  signal?.throwIfAborted(); const before = await lstat(source);
  if (!before.isFile() || before.isSymbolicLink() || before.size > 512 * 1024 * 1024) throw new Error('Componente de sandbox inválido ou acima do limite.');
  if (before.size !== expectedBytes) throw new Error('Um componente mudou após o planejamento da sandbox. Tente novamente.');
  const expected = await hashFile(source, signal); await mkdir(path.dirname(destination), { recursive: true }); await copyFile(source, destination);
  const after = await lstat(source);
  if (before.size !== after.size || before.mtimeMs !== after.mtimeMs || await hashFile(destination, signal) !== expected) throw new Error('Um componente mudou durante a preparação da sandbox.');
}
async function validateSession(root, parent) {
  if (!SESSION.test(path.basename(root)) || path.dirname(path.resolve(root)) !== path.resolve(parent) || path.basename(parent) !== 'Sessions') throw new Error('Caminho de sessão inválido; manutenção recusada.');
  const info = await lstat(root);
  if (!info.isDirectory() || info.isSymbolicLink() || path.dirname(await realpath(root)) !== await realpath(parent)) throw new Error('Sessão redirecionada; manutenção recusada.');
  const record = await readBoundedJson(path.join(root, 'session.json'), 16384);
  if (record.version !== 1 || record.product !== 'AntiCyberVirus' || record.session !== path.basename(root)) throw new Error('Descritor de sessão inválido; pasta preservada.');
  return record;
}
export async function cleanupSandboxSession(root, parent, worker) {
  await validateSession(root, parent);
  let marker = false; try { await lstat(path.join(root, 'profile.json')); marker = true; } catch (error) { if (error.code !== 'ENOENT') throw error; }
  if (marker) {
    let last;
    for (let attempt = 0; attempt < 4; attempt++) {
      try { await execute(worker, ['--cleanup-sandbox', root], { windowsHide: true, timeout: 5000, maxBuffer: 32768 }); last = null; break; }
      catch (error) { last = error; await new Promise(resolve => setTimeout(resolve, 150)); }
    }
    if (last) throw new Error('Não foi possível remover o perfil da sandbox. A pasta foi preservada.', { cause: last });
  }
  // Revalidate the resolved target immediately before the only recursive removal.
  await validateSession(root, parent); await rm(root, { recursive: true, force: false, maxRetries: 8, retryDelay: 150 });
}
async function discardStoppedSessions(parent, worker) {
  let inspected = 0, removed = 0, queried = 0; const warnings = [], births = new Map();
  for await (const entry of await opendir(parent)) {
    if (++inspected > 128 || removed >= 8) break;
    if (!entry.isDirectory() || entry.isSymbolicLink() || !SESSION.test(entry.name)) continue;
    const root = path.join(parent, entry.name);
    try {
      const owner = await validateSession(root, parent);
      if (!Number.isInteger(owner.pid) || owner.pid < 1 || !Number.isFinite(owner.startedAt)) continue;
      let alive = true; try { process.kill(owner.pid, 0); } catch (error) { if (error.code === 'ESRCH') alive = false; }
      if (alive) {
        if (owner.pid === process.pid) continue;
        if (!births.has(owner.pid)) { if (queried++ >= 4) continue; births.set(owner.pid, await processStartedAt(owner.pid)); }
        const birth = births.get(owner.pid); if (!Number.isFinite(birth) || Math.abs(birth - owner.startedAt) <= 10000) continue;
      }
      await cleanupSandboxSession(root, parent, worker); removed++;
    } catch { warnings.push('Uma sessão anterior não pôde ser removida e foi preservada.'); }
  }
  return { removed, warning: warnings.length ? [...new Set(warnings)].join(' ') : null };
}
export async function prepareSandboxSession({ temporary, worker, runtime, database, signal, verify = verifyRuntime, runtimeFiles = Object.keys(manifest.files), onProgress, space = statfs }) {
  const progress = { phase: 'planning', filesTotal: 0, filesCompleted: 0, bytesTotal: 0, bytesCompleted: 0, percent: null };
  const publish = phase => { progress.phase = phase; onProgress?.({ ...progress }); signal?.throwIfAborted(); };
  publish('planning');
  await privateDirectory(path.join(temporary, 'Sessions'));
  const parent = await realpath(path.join(temporary, 'Sessions'));
  const maintenance = await discardStoppedSessions(parent, worker); signal?.throwIfAborted();
  const id = randomUUID(), root = path.join(parent, id); await privateDirectory(root);
  await writeAtomicJson(path.join(root, 'session.json'), { version: 1, product: 'AntiCyberVirus', session: id, pid: process.pid, startedAt: Date.now() - process.uptime() * 1000 });
  const executable = path.join(root, 'run', 'AntiCyberVirusClamWorker.exe');
  const cleanup = () => cleanupSandboxSession(root, parent, worker);
  try {
    for (const name of ['run', 'Input', 'Database', 'Work']) await mkdir(path.join(root, name));
    const plan = [];
    const add = async (source, destination) => {
      const info = await lstat(source);
      if (!info.isFile() || info.isSymbolicLink() || info.size > 512 * 1024 * 1024) throw new Error('Componente de sandbox inválido ou acima do limite.');
      plan.push({ source, destination, bytes: info.size });
    };
    await add(worker, executable);
    const stagedRuntime = path.join(root, 'run', 'runtime'); await mkdir(stagedRuntime);
    for (const relative of runtimeFiles) {
      if (path.isAbsolute(relative) || relative.split(/[\\/]/).includes('..')) throw new Error('Caminho inválido no pacote da sandbox.');
      await add(path.join(runtime, relative), path.join(stagedRuntime, relative));
    }
    const databaseInfo = await lstat(database);
    if (!databaseInfo.isDirectory() || databaseInfo.isSymbolicLink()) throw new Error('Pasta de definições inválida.');
    let databaseBytes = 0;
    for (const base of ['main', 'daily', 'bytecode']) {
      let found = false;
      for (const extension of ['cvd', 'cld']) {
        const name = base + '.' + extension, source = path.join(database, name);
        let info; try { info = await lstat(source); } catch (error) { if (error.code === 'ENOENT') continue; throw error; }
        databaseBytes += info.size; if (databaseBytes > 1024 * 1024 * 1024) throw new Error('Definições excedem o limite de preparação de 1 GiB.');
        await add(source, path.join(root, 'Database', name)); found = true;
      }
      if (!found && base !== 'bytecode') throw new Error('As bases main e daily são necessárias para o motor isolado.');
    }
    progress.filesTotal = plan.length; progress.bytesTotal = plan.reduce((sum, file) => sum + file.bytes, 0);
    // Keep room for one maximum input, container expansion and a small filesystem reserve.
    progress.requiredBytes = progress.bytesTotal + (100 + 256 + 64) * 1024 * 1024;
    publish('checking-space');
    const volume = await space(parent, { bigint: true }), free = BigInt(volume.bavail) * BigInt(volume.bsize);
    progress.freeBytes = Number(free);
    if (free < BigInt(progress.requiredBytes)) throw Object.assign(new Error('Espaço insuficiente para preparar o motor isolado. Necessários aproximadamente ' + Math.ceil(progress.requiredBytes / 1024 / 1024) + ' MiB; disponíveis ' + Math.floor(progress.freeBytes / 1024 / 1024) + ' MiB. Libere espaço e tente novamente.'), { code: 'SANDBOX_SPACE' });
    progress.percent = 0; publish('copying');
    for (const file of plan) {
      await copyStable(file.source, file.destination, signal, file.bytes);
      progress.filesCompleted++; progress.bytesCompleted += file.bytes;
      progress.percent = progress.bytesTotal ? Math.floor(progress.bytesCompleted / progress.bytesTotal * 100) : Math.floor(progress.filesCompleted / progress.filesTotal * 100);
      publish('copying');
    }
    progress.percent = null; publish('verifying'); await verify(stagedRuntime, { signal });
    const snapshots = new SnapshotStore(path.join(root, 'Input')); await snapshots.prepare(); signal?.throwIfAborted();
    publish('loading');
    return { root, executable, args: ['--sandbox', root, String(process.pid)], snapshots, cleanup, maintenance };
  } catch (error) { await cleanup().catch(() => {}); throw error; }
}
