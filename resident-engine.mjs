import integrity from './runtime-integrity.cjs';
import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdir, stat } from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import { isSea } from 'node:sea';
import { randomUUID } from 'node:crypto';
import { privateDirectory } from './private-directory.mjs';
import { SnapshotStore } from './scan-snapshot.mjs';
import { prepareSandboxSession } from './sandbox-session.mjs';

export function nativeWorkerPath() {
  return process.env.ANTICYBERVIRUS_NATIVE_WORKER || (isSea()
    ? path.join(path.dirname(process.execPath), 'AntiCyberVirusClamWorker.exe')
    : fileURLToPath(new URL('./dist/AntiCyberVirusClamWorker.exe', import.meta.url)));
}
export class ResidentEngine {
  constructor({ worker = nativeWorkerPath(), launch = spawn, timeout = 180000, startupTimeout = 180000, verify = integrity.verifyRuntime, temporary = path.join(process.env.LOCALAPPDATA || os.tmpdir(), 'AntiCyberVirus', 'EngineTemp'), snapshots, prepareSession = launch === spawn ? prepareSandboxSession : null } = {}) {
    Object.assign(this, { worker, launch, timeout, startupTimeout, temporary, verify, prepareSession });
    this.state = 'stopped'; this.tail = Promise.resolve(); this.starts = 0; this.scanned = 0; this.failures = []; this.info = null; this.error = null;
    this.snapshotOverride = snapshots; this.snapshots = snapshots || new SnapshotStore(path.join(temporary, 'Input')); this.stopping = Promise.resolve(); this.generation = 0; this.preparation = null;
  }
  status() { return { available: process.platform === 'win32' && existsSync(this.worker), state: this.state, starts: this.starts, filesScanned: this.scanned, info: this.info, preparation: this.state === 'loading' ? this.preparation : null, error: this.error, cleanupWarning: this.cleanupWarning || null, transport: 'private-stdio', integrity: this.integrity || null, pid: this.child?.pid || null }; }
  async fingerprint(database) {
    return (await Promise.all(['main.cvd', 'main.cld', 'daily.cvd', 'daily.cld', 'bytecode.cvd', 'bytecode.cld'].map(async name => {
      try { const info = await stat(path.join(database, name)); return name + ':' + info.size + ':' + info.mtimeMs; } catch { return ''; }
    }))).join('|');
  }
  async ensure(runtime, database, signal) {
    signal?.throwIfAborted();
    const generation = this.generation;
    const fingerprint = runtime + '|' + database + '|' + await this.fingerprint(database);
    if (this.state === 'ready' && this.identity === fingerprint && this.child) return;
    if (this.starting) return this.starting;
    if (generation !== this.generation) throw new DOMException('Preparação encerrada.', 'AbortError');
    if (this.failures.filter(time => Date.now() - time < 60000).length >= 3) throw new Error('Motor persistente em espera após falhas repetidas.');
    this.starting = this.start(runtime, database, fingerprint, signal).catch(error => {
      if (this.state === 'loading') {
        this.state = error.name === 'AbortError' ? 'stopped' : 'failed'; this.error = error.name === 'AbortError' ? null : error.message;
        if (error.name !== 'AbortError') { this.failures.push(Date.now()); this.failures = this.failures.slice(-3); }
      }
      throw error;
    }).finally(() => { this.starting = null; });
    return this.starting;
  }
  async start(runtime, database, fingerprint, signal) {
    const stopped = this.close(), generation = this.generation;
    await stopped;
    if (generation !== this.generation) throw new DOMException('Preparação encerrada.', 'AbortError');
    this.startController = new AbortController();
    signal = signal ? AbortSignal.any([signal, this.startController.signal]) : this.startController.signal;
    this.state = 'loading'; this.error = null;
    const startedAt = new Date().toISOString();
    this.preparation = { phase: 'checking-runtime', startedAt, percent: null };
    this.integrity = await this.verify(runtime, { signal });
    await privateDirectory(this.temporary);
    signal?.throwIfAborted();
    const session = this.prepareSession ? await this.prepareSession({ temporary: this.temporary, worker: this.worker, runtime, database, signal, verify: this.verify, onProgress: progress => { this.preparation = { ...progress, startedAt }; } }) : null;
    if (session) { this.snapshots = this.snapshotOverride || session.snapshots; if (session.maintenance.warning) this.cleanupWarning = session.maintenance.warning; }
    let launched = false;
    try { signal?.throwIfAborted(); await new Promise((resolve, reject) => {
      let settled = false, buffer = '', stderr = '';
      const child = this.launch(session?.executable || this.worker, session?.args || [runtime, database, this.temporary], { windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });
      launched = true;
      if (session) this.stopping = new Promise(resolve => child.once('close', resolve)).then(() => session.cleanup()).catch(error => { this.cleanupWarning = error.message; });
      this.child = child; this.starts++;
      const abort = () => fail(signal.reason || new DOMException('Cancelado.', 'AbortError'));
      const timer = setTimeout(() => fail(new Error('O motor persistente não ficou pronto no limite de tempo.')), this.startupTimeout);
      const finish = error => {
        if (settled) return; settled = true; clearTimeout(timer); signal?.removeEventListener('abort', abort); this.rejectStart = null;
        if (error) reject(error); else resolve();
      };
      const fail = error => {
        if (this.child !== child) { finish(error); return; }
        this.child = null; this.state = error.name === 'AbortError' ? 'stopped' : 'failed'; this.error = error.name === 'AbortError' ? null : error.message;
        if (error.name !== 'AbortError') { this.failures.push(Date.now()); this.failures = this.failures.slice(-3); }
        if (this.pending) { const pending = this.pending; this.pending = null; pending.reject(error); }
        child.kill(); finish(error);
      };
      this.rejectStart = error => finish(error);
      child.once('error', fail);
      child.once('exit', (code, term) => { if (this.child === child) fail(new Error('O motor persistente encerrou (' + (code ?? term) + '). ' + stderr.slice(-1000))); else finish(new Error('Motor encerrado.')); });
      child.stdin.on('error', fail);
      child.stderr.on('data', data => { stderr = (stderr + data).slice(-4000); });
      child.stdout.setEncoding('utf8');
      child.stdout.on('data', data => {
        buffer += data;
        if (buffer.length > 131072) { fail(new Error('Resposta do motor excedeu o limite.')); return; }
        let end;
        while ((end = buffer.indexOf('\n')) >= 0) {
          const line = buffer.slice(0, end); buffer = buffer.slice(end + 1);
          try {
            const message = JSON.parse(line);
            if (message.type === 'fatal') throw new Error(message.error || 'Falha nativa.');
            if (message.type === 'ready' && !settled) {
              if (message.protocol !== 1 || message.engine !== 'ClamAV' || message.version !== '1.5.5' || !Number.isInteger(message.signatures) || message.signatures < 1) throw new Error('Inicialização do motor inválida.');
              if (message.isolation?.mode !== 'appcontainer' || message.isolation.appContainer !== true || message.isolation.capabilities !== 0 || message.isolation.networkIsolated !== true || message.isolation.activeProcesses !== 1 || !Number.isInteger(message.isolation.memoryMiB) || message.isolation.memoryMiB < 256 || message.isolation.memoryMiB > 2048 || !Number.isInteger(message.isolation.cpuPercent) || message.isolation.cpuPercent < 1 || message.isolation.cpuPercent > 25) throw new Error('O worker não confirmou AppContainer e os limites de recursos exigidos. Compile ou repare o componente.');
              this.info = message; this.identity = fingerprint; this.state = 'ready'; finish();
            } else if (message.type === 'result' && this.pending && message.id === this.pending.id) {
              if (!['no_detection', 'detection', 'partial', 'scan_error'].includes(message.status)) throw new Error('Veredito nativo inválido.');
              if (message.status !== 'scan_error' && message.sha256 !== this.pending.sha256) throw new Error('O motor respondeu com uma identidade de conteúdo diferente da cópia autorizada.');
              if (message.status === 'detection' && (typeof message.label !== 'string' || !message.label.trim() || message.label.length > 4096 || /[\r\n\0]/.test(message.label))) throw new Error('A detecção nativa não contém uma identificação válida.');
              const pending = this.pending; this.pending = null; this.scanned++; pending.resolve(message);
            } else throw new Error('Resposta inesperada do motor.');
          } catch (error) { fail(error); return; }
        }
      });
      signal?.addEventListener('abort', abort, { once: true });
      if (signal?.aborted) abort();
    }); } catch (error) {
      if (!launched && session) await session.cleanup().catch(failure => { this.cleanupWarning = failure.message; });
      await this.close(error); this.state = error.name === 'AbortError' ? 'stopped' : 'failed'; throw error;
    }
  }
  scan(file, { runtime, database, signal, expectedSha256 } = {}) {
    const operation = this.tail.then(async () => {
      await this.ensure(runtime, database, signal); signal?.throwIfAborted();
      const snapshot = await this.snapshots.create(file, { expectedSha256, signal });
      try {
        signal?.throwIfAborted();
        return await new Promise((resolve, reject) => {
        const id = randomUUID();
        const finish = action => value => { clearTimeout(timer); signal?.removeEventListener('abort', abort); action(value); };
        const abort = () => this.close(signal.reason || new DOMException('Cancelado.', 'AbortError'));
        const timer = setTimeout(() => this.close(new Error('O arquivo excedeu o tempo de resposta do motor persistente.')), this.timeout);
        this.pending = { id, sha256: snapshot.sha256 || expectedSha256, resolve: finish(resolve), reject: finish(reject) };
        signal?.addEventListener('abort', abort, { once: true });
        this.child.stdin.write(JSON.stringify({ id, path: snapshot.path, expectedSha256: snapshot.sha256 || expectedSha256 }) + '\n', error => { if (error) this.close(error); });
        if (signal?.aborted) abort();
        });
      } finally { await snapshot.release().catch(error => { this.cleanupWarning = 'Uma cópia privada ficou pendente de remoção: ' + error.message; }); }
    });
    this.tail = operation.catch(() => {}); return operation;
  }
  close(error = new Error('Motor persistente encerrado.')) {
    this.generation++;
    this.startController?.abort(error.name === 'AbortError' ? error : new DOMException('Preparação encerrada.', 'AbortError')); this.startController = null;
    const child = this.child; this.child = null; this.state = 'stopped';
    if (this.pending) { const pending = this.pending; this.pending = null; pending.reject(error); }
    this.rejectStart?.(error); this.rejectStart = null;
    if (child) { child.stdin.destroy(); child.kill(); }
    return this.stopping;
  }
}
export const residentEngine = new ResidentEngine();
