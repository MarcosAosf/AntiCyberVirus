import { existsSync, readdirSync } from 'node:fs';
import { mkdir, readFile, writeFile, rename } from 'node:fs/promises';
import { execFile } from 'node:child_process';
import path from 'node:path';
import os from 'node:os';
import integrity from './runtime-integrity.cjs';

const DAY = 24 * 60 * 60 * 1000;
export function findClamAV() {
  const name = process.platform === 'win32' ? 'clamscan.exe' : 'clamscan';
  const bundled = path.join(process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local'), 'AntiCyberVirus', 'Desktop', 'ClamAV');
  for (const root of [process.env.ANTICYBERVIRUS_CLAMAV_ROOT, bundled, ...(process.env.PATH || '').split(path.delimiter)].filter(Boolean)) {
    if (!path.isAbsolute(root)) continue;
    if (existsSync(path.join(root, name))) return path.join(root, name);
    if (root !== process.env.ANTICYBERVIRUS_CLAMAV_ROOT && root !== bundled) continue;
    try { for (const entry of readdirSync(root, { withFileTypes: true })) {
      if (entry.isDirectory() && !entry.isSymbolicLink() && existsSync(path.join(root, entry.name, name))) return path.join(root, entry.name, name);
    } } catch { /* Package not prepared. */ }
  }
  return null;
}
export function clamDatabaseDirectory() {
  if (process.env.ANTICYBERVIRUS_CLAMAV_DB) return process.env.ANTICYBERVIRUS_CLAMAV_DB;
  const root = path.join(process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local'), 'AntiCyberVirus');
  const desktop = path.join(root, 'Desktop', 'ClamAV', 'database');
  return existsSync(desktop) ? desktop : path.join(root, 'ClamAV', 'database');
}
function execute(executable, args, { signal } = {}) {
  return new Promise(resolve => execFile(executable, args, { windowsHide: true, timeout: 15 * 60 * 1000, encoding: 'utf8', maxBuffer: 4 * 1024 * 1024, ...(signal ? { signal } : {}) }, (error, stdout = '', stderr = '') => resolve({ code: error ? error.code || 1 : 0, output: (stderr + '\n' + stdout).slice(-1800) })));
}

export class ClamAVManager {
  constructor({ directory = clamDatabaseDirectory(), find = findClamAV, run = execute, now = Date.now, verify = process.platform === 'win32' ? integrity.verifyRuntime : async () => ({ state: 'external' }) } = {}) {
    Object.assign(this, { directory, find, run, now, verify }); this.flight = null; this.integrity = null;
  }
  async saved() { try { return JSON.parse(await readFile(path.join(this.directory, 'update-state.json'), 'utf8')); } catch { return {}; } }
  async status() {
    const saved = await this.saved();
    const available = Boolean(this.find());
    let names = []; try { names = readdirSync(this.directory); } catch { /* First use. */ }
    const databaseReady = ['main', 'daily'].every(base => names.some(name => new RegExp('^' + base + '\\.(cvd|cld)$', 'i').test(name)));
    const age = this.now() - Date.parse(saved.checkedAt || '');
    const fresh = databaseReady && Number.isFinite(age) && age >= 0 && age < DAY;
    const state = !available ? 'unavailable' : this.integrity?.state === 'failed' ? 'integrity_failed' : this.flight ? 'updating' : !databaseReady ? 'missing' : fresh ? 'ready' : 'stale';
    const note = { unavailable: 'ClamAV não foi localizado.', integrity_failed: 'Integridade do componente ClamAV inválida; a execução foi impedida. Repare o componente com o pacote oficial.', updating: 'Verificando componentes e definições oficiais…', missing: 'Definições main/daily ausentes; análise ClamAV indisponível.', ready: 'Definições oficiais verificadas pelo FreshClam nas últimas 24 horas.', stale: 'Atualização não confirmada nas últimas 24 horas; cobertura pode estar desatualizada.' }[state];
    return { available, databaseReady, fresh, state, integrity: this.integrity, checkedAt: saved.checkedAt || null, attemptedAt: saved.attemptedAt || null, nextAttemptAt: saved.nextAttemptAt || null, error: this.integrity?.error || saved.error || null, note, database: this.directory };
  }
  async update({ force = false } = {}) {
    if (this.flight) return this.flight;
    this.flight = this.perform(force).finally(() => { this.flight = null; });
    return this.flight;
  }
  async perform(force) {
    const executable = this.find();
    if (!executable) throw new Error('ClamAV não foi encontrado.');
    try { this.integrity = await this.verify(path.dirname(executable)); }
    catch (error) {
      this.integrity = { state: 'failed', error: error.message, checkedAt: new Date(this.now()).toISOString() };
      throw integrity.integrityError('O componente ClamAV não passou na verificação de integridade: ' + error.message);
    }
    const previous = await this.saved();
    const age = this.now() - Date.parse(previous.checkedAt || '');
    const current = await this.status();
    if (!force && current.databaseReady && Number.isFinite(age) && age >= 0 && age < DAY) return { database: this.directory, updated: false, fresh: true };
    // Respect retry delay even for repeated clicks (including FreshClam CDN cooldowns).
    if (Date.parse(previous.nextAttemptAt || '') > this.now()) throw new Error(previous.error || 'Aguarde o intervalo de nova tentativa das definições.');
    await mkdir(this.directory, { recursive: true });
    const config = path.join(this.directory, 'freshclam.conf');
    const databasePath = this.directory.replaceAll('\\', '/');
    if (/["\r\n]/.test(databasePath)) throw new Error('Caminho da base inválido.');
    await writeFile(config, `DatabaseDirectory "${databasePath}"\nDatabaseMirror database.clamav.net\nConnectTimeout 30\nReceiveTimeout 120\nChecks 24\nTestDatabases yes\n`, 'utf8');
    const freshclam = path.join(path.dirname(executable), process.platform === 'win32' ? 'freshclam.exe' : 'freshclam');
    const attemptedAt = new Date(this.now()).toISOString();
    let result;
    this.updateController = new AbortController();
    try { result = await this.run(freshclam, [`--config-file=${config}`], { signal: this.updateController.signal }); }
    catch (error) { result = { code: 1, output: error.message }; }
    if (this.updateController.signal.aborted) { this.updateController = null; throw new DOMException('Atualização encerrada com o serviço.', 'AbortError'); }
    this.updateController = null;
    let saved;
    const complete = (await this.status()).databaseReady;
    if (result.code === 0 && complete) saved = { checkedAt: new Date(this.now()).toISOString(), attemptedAt, error: null, nextAttemptAt: null };
    else saved = { ...previous, attemptedAt, error: 'Falha ao atualizar definições: ' + (result.output || 'base main/daily incompleta').slice(-1800), nextAttemptAt: new Date(this.now() + 6 * 60 * 60 * 1000).toISOString() };
    const filename = path.join(this.directory, 'update-state.json');
    await writeFile(filename + '.tmp', JSON.stringify(saved), 'utf8'); await rename(filename + '.tmp', filename);
    if (saved.error) throw new Error(saved.error);
    return { database: this.directory, updated: true, fresh: true };
  }
  async ensure(signal) {
    signal?.throwIfAborted();
    let abort;
    const cancellation = signal ? new Promise((_resolve, reject) => {
      abort = () => reject(signal.reason || new DOMException('Análise cancelada.', 'AbortError'));
      signal.addEventListener('abort', abort, { once: true });
    }) : null;
    try {
      // Updating is shared by scans; cancelling one scan does not cancel other consumers.
      const result = await (cancellation ? Promise.race([this.update(), cancellation]) : this.update());
      signal?.throwIfAborted(); return result;
    }
    catch (error) {
      signal?.throwIfAborted();
      if (error.code === 'RUNTIME_INTEGRITY') throw error;
      const state = await this.status();
      if (!state.databaseReady) throw error;
      return { database: this.directory, updated: false, fresh: false, warning: error.message };
    } finally { if (abort) signal.removeEventListener('abort', abort); }
  }
  async close() { this.updateController?.abort(); await this.flight?.catch(() => {}); }
}
export const clamAVManager = new ClamAVManager();
