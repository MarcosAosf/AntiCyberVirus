import { watch } from 'node:fs';
import { lstat, mkdir, readdir, readFile, rename, writeFile } from 'node:fs/promises';
import { execFile } from 'node:child_process';
import path from 'node:path';
import os from 'node:os';
import { assertSafePath } from './optimization.mjs';

const ignored = new Set(['node_modules', '.git', '$recycle.bin', 'system volume information']);
const identity = info => `${info.size}:${info.mtimeMs}:${info.birthtimeMs}`;
async function powershell(script) {
  return new Promise(resolve => execFile('powershell.exe', ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', script], { windowsHide: true, timeout: 12000, maxBuffer: 256 * 1024, encoding: 'utf8' }, (error, stdout) => {
    try { const value = error ? [] : JSON.parse(stdout.trim() || '[]'); resolve(Array.isArray(value) ? value : [value]); } catch { resolve([]); }
  }));
}
export async function monitoringRoots() {
  if (process.platform !== 'win32') return [];
  const folders = await powershell(String.raw`$p=Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'; @('Desktop','{374DE290-123F-4565-9164-39C4925E467B}') | ForEach-Object { $v=$p.$_; if($v) { [Environment]::ExpandEnvironmentVariables([string]$v) } } | ConvertTo-Json -Compress`);
  const removable = await powershell('@(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=2" | ForEach-Object { $_.DeviceID + "\\" }) | ConvertTo-Json -Compress');
  const startup = path.join(process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming'), 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup');
  const common = path.join(process.env.ProgramData || 'C:\\ProgramData', 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup');
  return [...folders, startup, common, ...removable].filter(value => typeof value === 'string' && path.isAbsolute(value) && !value.startsWith('\\\\'));
}

export class FileMonitor {
  constructor({ directory = path.join(process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local'), 'AntiCyberVirus'), roots = monitoringRoots, scan, busy = () => false, interval = 60000, settle = 2000, limit = 20000, queueLimit = 500 } = {}) {
    Object.assign(this, { directory, rootsProvider: roots, scan, busy, interval, settle, limit, queueLimit });
    this.enabled = false; this.initializing = false; this.queue = new Map(); this.baseline = new Map(); this.watchers = new Map(); this.roots = [];
    this.processed = 0; this.dropped = 0; this.warning = null; this.last = null; this.lastFinding = null; this.findings = 0; this.running = false; this.controller = null; this.epoch = 0;
  }
  async initialize() {
    try {
      const saved = JSON.parse(await readFile(path.join(this.directory, 'monitor.json'), 'utf8'));
      if (saved.enabled === true) await this.setEnabled(true, false);
    } catch (error) { if (error.code !== 'ENOENT') this.warning = 'Preferência de monitoramento indisponível; confira e ative novamente.'; }
    return this;
  }
  status() {
    return { enabled: this.enabled, initializing: this.initializing, running: this.running, queued: this.queue.size, processed: this.processed, dropped: this.dropped, roots: [...this.roots], watchedRoots: this.watchers.size, warning: this.warning, last: this.last, lastFinding: this.lastFinding, findings: this.findings, currentPath: this.currentPath || null, note: 'Enquanto o aplicativo estiver aberto. Analisa após mudanças; não bloqueia a execução. Arquivos existentes ao ativar/conectar e mudanças enquanto fechado exigem uma análise manual. Pastas de desenvolvimento são ignoradas; inventário limitado a ' + this.limit + ' arquivos e fila a ' + this.queueLimit + '.' };
  }
  async setEnabled(enabled, persist = true) {
    this.stop(); this.enabled = enabled; this.warning = null;
    if (persist) {
      await mkdir(this.directory, { recursive: true });
      const filename = path.join(this.directory, 'monitor.json');
      try { await writeFile(filename + '.tmp', JSON.stringify({ enabled }), 'utf8'); await rename(filename + '.tmp', filename); }
      catch (error) { this.enabled = false; throw error; }
    }
    if (!enabled) return this.status();
    const epoch = this.epoch; this.initializing = true;
    try { await this.reconcile(epoch); }
    catch (error) { this.warning = 'Não foi possível preparar o monitor: ' + error.message; }
    finally { if (this.epoch === epoch) this.initializing = false; }
    if (this.enabled && this.epoch === epoch) {
      this.timer = setInterval(() => { void this.reconcile(epoch).catch(error => { this.warning = error.message; }); }, this.interval); this.timer.unref();
      this.worker = setInterval(() => { void this.drain(); }, Math.max(50, Math.min(1000, this.settle))); this.worker.unref();
    }
    return this.status();
  }
  stop() {
    this.epoch++; this.enabled = false; this.initializing = false;
    clearInterval(this.timer); clearInterval(this.worker);
    for (const watcher of this.watchers.values()) watcher.close();
    this.watchers.clear(); this.roots = []; this.baseline.clear(); this.queue.clear(); this.controller?.abort();
  }
  enqueue(file, root, fingerprint) {
    if (!this.enabled) return;
    if (!this.queue.has(file) && this.queue.size >= this.queueLimit) { this.dropped++; this.warning = 'Fila cheia: há mudanças sem análise. Faça uma análise manual.'; return; }
    this.queue.set(file, { root, fingerprint, due: Date.now() + this.settle, attempts: 0 });
  }
  async event(root, filename, epoch) {
    if (!filename || epoch !== this.epoch || !this.enabled) return;
    const file = path.resolve(root, String(filename));
    if (path.relative(root, file).split(path.sep).some(part => ignored.has(part.toLowerCase()))) return;
    try {
      await assertSafePath(root, file);
      const info = await lstat(file);
      if (!info.isFile() || info.isSymbolicLink() || epoch !== this.epoch || !this.enabled) return;
      if (this.baseline.get(file) === identity(info)) return;
      if (this.baseline.size < this.limit) this.baseline.set(file, identity(info));
      this.enqueue(file, root, identity(info));
    } catch { /* Deletion, directory event or link. Reconciliation handles new directories. */ }
  }
  async reconcile(epoch = this.epoch) {
    if (this.reconciling || !this.enabled) return;
    this.reconciling = true;
    try {
      const roots = [...new Set((await this.rootsProvider()).map(value => path.resolve(value)))];
      if (epoch !== this.epoch || !this.enabled) return;
      const previousRoots = new Set(this.roots); const accepted = []; const seen = new Set();
      let visited = 0;
      for (const root of roots) {
        if (epoch !== this.epoch || !this.enabled) return;
        try { const info = await lstat(root); if (!info.isDirectory() || info.isSymbolicLink()) continue; }
        catch { continue; }
        accepted.push(root);
        const initial = !previousRoots.has(root);
        const stack = [{ folder: root, depth: 0 }];
        while (stack.length && visited < this.limit) {
          if (epoch !== this.epoch || !this.enabled) return;
          const { folder, depth } = stack.pop();
          let entries; try {
            if (folder !== root) await assertSafePath(root, folder);
            else { const info = await lstat(root); if (info.isSymbolicLink() || !info.isDirectory()) continue; }
            entries = await readdir(folder, { withFileTypes: true });
          }
          catch { this.warning = 'Há pastas sem acesso no monitoramento; faça uma análise manual para conferir a cobertura.'; continue; }
          for (const entry of entries) {
            if (++visited > this.limit) break;
            if (entry.isSymbolicLink() || ignored.has(entry.name.toLowerCase())) continue;
            const file = path.join(folder, entry.name);
            if (entry.isDirectory()) { if (depth < 32) stack.push({ folder: file, depth: depth + 1 }); else this.warning = 'Limite de profundidade atingido; faça uma análise manual.'; }
            else if (entry.isFile()) {
              try {
                const info = await lstat(file);
                if (epoch !== this.epoch || !this.enabled) return;
                if (!info.isFile() || info.isSymbolicLink()) continue;
                const fingerprint = identity(info); seen.add(file);
                if (!initial && this.baseline.get(file) !== fingerprint) this.enqueue(file, root, fingerprint);
                this.baseline.set(file, fingerprint);
              } catch { /* File disappeared. */ }
            }
          }
        }
        if (!this.watchers.has(root)) {
          try {
            const watcher = watch(root, { recursive: true, persistent: false }, (_event, file) => { void this.event(root, file, epoch); });
            watcher.on('error', () => { watcher.close(); this.watchers.delete(root); this.warning = 'Eventos de uma pasta indisponíveis; conferência periódica permanece ativa.'; });
            this.watchers.set(root, watcher);
          } catch { this.warning = 'Eventos indisponíveis; mudanças serão conferidas periodicamente.'; }
        }
      }
      if (epoch !== this.epoch || !this.enabled) return;
      this.roots = accepted;
      if (visited >= this.limit) this.warning = 'Inventário limitado: parte das pastas pode não estar coberta. Faça uma análise manual.';
      for (const file of this.baseline.keys()) if (!seen.has(file)) this.baseline.delete(file);
      for (const [root, watcher] of this.watchers) if (!accepted.includes(root)) { watcher.close(); this.watchers.delete(root); }
      if (!accepted.length) this.warning = 'Nenhuma pasta local disponível para monitorar.';
    } finally { this.reconciling = false; }
  }
  async drain() {
    if (!this.enabled || this.initializing || this.running || this.busy()) return;
    const item = [...this.queue].find(([, value]) => value.due <= Date.now());
    if (!item) return;
    const [file, pending] = item; const epoch = this.epoch;
    this.running = true; this.currentPath = file;
    this.controller = new AbortController();
    try {
      await assertSafePath(pending.root, file); const info = await lstat(file);
      if (!info.isFile() || info.isSymbolicLink()) { this.queue.delete(file); return; }
      if (identity(info) !== pending.fingerprint) { this.enqueue(file, pending.root, identity(info)); return; }
      const result = await this.scan(file, this.controller.signal);
      if (epoch !== this.epoch) return;
      // Preserve a later event queued while this file was being scanned.
      if (this.queue.get(file) === pending) this.queue.delete(file);
      this.processed++;
      this.last = { path: file, at: new Date().toISOString(), result: result.result, operationId: result.operationId, engines: result.coverage?.engines };
      if (['detection', 'suspicious', 'test_signature'].includes(result.result)) { this.lastFinding = this.last; this.findings++; }
      if (result.coverage?.partial_reasons?.length || result.coverage?.engines?.clamav === 'unavailable_or_error') this.warning = 'Última análise com cobertura limitada; abra o relatório.';
    } catch (error) {
      if (epoch !== this.epoch) return;
      if (error.code === 'ENOENT') this.queue.delete(file);
      else if (++pending.attempts >= 3) { this.queue.delete(file); this.dropped++; this.warning = 'Arquivo sem análise após três tentativas: ' + error.message; }
      else { pending.due = Date.now() + 10000; this.warning = error.message; }
    } finally { this.running = false; this.currentPath = null; this.controller = null; }
  }
}
