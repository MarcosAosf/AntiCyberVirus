import { createHash } from 'node:crypto';
import { readdir, unlink, lstat } from 'node:fs/promises';
import path from 'node:path';
import { privateDirectory } from './private-directory.mjs';
import { readBoundedJson, writeAtomicJson } from './atomic-json.mjs';

const HASH = /^[a-f0-9]{64}$/;
const STATES = new Set(['pending', 'reviewed', 'quarantined', 'restored']);
const VERDICTS = new Set(['detected', 'suspicious', 'test_signature', 'restored']);
const attention = entry => ['pending', 'restored'].includes(entry.state);
const identity = (file, hash) => createHash('sha256').update((process.platform === 'win32' ? path.resolve(file).toLowerCase() : path.resolve(file)) + '\0' + hash).digest('hex');
const strings = values => [...new Set((Array.isArray(values) ? values : []).filter(value => typeof value === 'string').map(value => value.slice(0, 512)))].slice(0, 12);

export class ThreatCatalog {
  constructor(directory, { limit = 3000 } = {}) {
    this.directory = directory; this.limit = limit; this.records = new Map(); this.queue = Promise.resolve(); this.available = false;
    this.state = { version: 1, revision: 0, processed: [], overflow: 0 }; this.warning = null; this.closing = false; this.invalidCount = 0;
  }
  async initialize() {
    await privateDirectory(this.directory);
    try {
      const saved = await readBoundedJson(path.join(this.directory, 'catalog-state.json'), 128 * 1024);
      if (saved.version !== 1 || !Array.isArray(saved.processed) || !Number.isSafeInteger(saved.revision) || saved.revision < 0 || !Number.isSafeInteger(saved.overflow) || saved.overflow < 0) throw new Error('Estado do catálogo inválido.');
      this.state = { ...saved, processed: saved.processed.filter(value => typeof value === 'string' && value.length <= 128).slice(-512) };
    } catch (error) { if (error.code !== 'ENOENT') throw error; }
    const names = (await readdir(this.directory)).filter(name => /^[a-f0-9]{64}\.json$/.test(name));
    if (names.length > this.limit) throw new Error('O catálogo excedeu o limite de registros. Preserve a pasta antes de reparar.');
    for (const name of names) {
      try {
        const record = await readBoundedJson(path.join(this.directory, name), 64 * 1024);
        if (record.version !== 1 || !HASH.test(record.id) || name !== record.id + '.json' || !HASH.test(record.sha256) || typeof record.path !== 'string' || !path.isAbsolute(record.path) || record.path.length > 32768 || record.id !== identity(record.path, record.sha256) || !STATES.has(record.state) || !VERDICTS.has(record.verdict) || !Number.isSafeInteger(record.occurrences) || record.occurrences < 1 || !Number.isFinite(Date.parse(record.lastSeen)) || !Array.isArray(record.labels) || !Array.isArray(record.detectors)) throw new Error('Registro inválido.');
        record.labels = strings(record.labels); record.detectors = strings(record.detectors);
        this.records.set(record.id, record);
      } catch { this.invalidCount++; this.warning = 'Há registros de alertas inválidos. Eles foram preservados no disco e não autorizam ações.'; }
    }
    this.available = true; return this;
  }
  unavailable(error) { this.available = false; this.warning = 'Catálogo indisponível: ' + error.message; }
  mutate(action) {
    if (!this.available || this.closing) return Promise.reject(new Error(this.warning || 'O catálogo não está disponível.'));
    const pending = this.queue.then(action);
    this.queue = pending.catch(error => { this.warning = 'Falha ao preservar alertas: ' + error.message; }); return pending;
  }
  async saveState() { await writeAtomicJson(path.join(this.directory, 'catalog-state.json'), this.state); }
  async put(record) { await writeAtomicJson(path.join(this.directory, record.id + '.json'), record); this.records.set(record.id, record); }
  async room() {
    if (this.records.size + this.invalidCount < this.limit) return true;
    const oldest = [...this.records.values()].filter(record => !attention(record)).sort((a, b) => a.lastSeen.localeCompare(b.lastSeen))[0];
    if (!oldest) return false;
    await unlink(path.join(this.directory, oldest.id + '.json')); this.records.delete(oldest.id); return true;
  }
  ingest(report, operationId) {
    return this.mutate(async () => {
      if (this.state.processed.includes(operationId)) return this.summary();
      if (typeof operationId !== 'string' || operationId.length > 128) throw new Error('Operação de origem inválida.');
      const now = new Date().toISOString(); let changed = false;
      const findings = Array.isArray(report?.files) ? report.files : [];
      for (const finding of findings) {
        if (!finding || typeof finding !== 'object') continue;
        if (typeof finding.path !== 'string' || !path.isAbsolute(finding.path) || finding.path.length > 32768 || !HASH.test(finding.sha256)) continue;
        const own = finding.own_engine?.verdict, detectors = strings(finding.detections);
        if (!['detected', 'suspicious', 'test_signature'].includes(own) && !detectors.length) continue;
        const id = identity(finding.path, finding.sha256), previous = this.records.get(id);
        if (previous?.lastOperationId === operationId) continue;
        if (!previous && !await this.room()) { this.state.overflow++; changed = true; continue; }
        const verdict = own === 'test_signature' ? own : detectors.some(value => value === 'ClamAV' || value === 'Microsoft Defender') || own === 'detected' ? 'detected' : 'suspicious';
        const nativeFindings = Array.isArray(report.clamav?.verified_findings) ? report.clamav.verified_findings : [];
        const nativeLabel = nativeFindings.find(item => item?.path === finding.path && item?.sha256 === finding.sha256)?.label;
        const reasons = Array.isArray(finding.own_engine?.findings) ? finding.own_engine.findings.map(item => item?.title) : [];
        const labels = strings([finding.local_signature?.label, nativeLabel, ...reasons, ...detectors]);
        let state = 'pending';
        if (previous?.state === 'quarantined') {
          // A scan finishing after remediation must not reopen an already moved file.
          try { await lstat(finding.path); } catch (error) { if (error.code === 'ENOENT') state = 'quarantined'; }
        }
        const record = { ...previous, version: 1, id, path: path.resolve(finding.path), sha256: finding.sha256, bytes: Number.isSafeInteger(finding.bytes) ? finding.bytes : null, verdict, labels, detectors, state, firstSeen: previous?.firstSeen || now, lastSeen: now, occurrences: (previous?.occurrences || 0) + 1, lastOperationId: operationId, reviewedAt: null };
        await this.put(record); changed = true;
      }
      this.state.processed = [...this.state.processed, operationId].slice(-512);
      if (changed) this.state.revision++;
      await this.saveState(); return this.summary();
    });
  }
  review(id) {
    return this.mutate(async () => {
      const record = this.records.get(id); if (!record) throw new Error('Alerta não encontrado.');
      if (!attention(record)) return structuredClone(record);
      const next = { ...record, state: 'reviewed', reviewedAt: new Date().toISOString() };
      await this.put(next); this.state.revision++; await this.saveState(); return structuredClone(next);
    });
  }
  removeReviewed(id, expectedRevision) {
    return this.mutate(async () => {
      if (expectedRevision !== this.state.revision) throw new Error('O catálogo mudou. Atualize a lista e confira o registro novamente.');
      const record = this.records.get(id);
      if (!record || record.state !== 'reviewed') throw new Error('Somente registros revisados podem ser removidos do catálogo.');
      await unlink(path.join(this.directory, record.id + '.json'));
      this.records.delete(id); this.state.revision++; await this.saveState();
      return { removed: id, sourceFilesModified: false, summary: this.summary() };
    });
  }
  async exportRecords() {
    await this.queue;
    if (!this.available || this.closing) throw new Error(this.warning || 'O catálogo não está disponível.');
    return { schema: 'anticybervirus.threat-catalog', version: 1, generatedAt: new Date().toISOString(), summary: this.summary(), items: this.list({ filter: 'all', limit: this.limit }).items };
  }
  quarantined(file, hash, quarantineId) {
    return this.mutate(async () => {
      const record = this.records.get(identity(file, hash)); if (!record) return null;
      if (record.state === 'quarantined' && record.quarantineId === quarantineId) return structuredClone(record);
      const next = { ...record, state: 'quarantined', quarantineId, quarantinedAt: new Date().toISOString() };
      await this.put(next); this.state.revision++; await this.saveState(); return structuredClone(next);
    });
  }
  restored(metadata, destination) {
    return this.mutate(async () => {
      if (!HASH.test(metadata.sha256) || !path.isAbsolute(destination)) throw new Error('Identidade de restauração inválida.');
      const id = identity(destination, metadata.sha256), previous = this.records.get(id);
      if (!previous && !await this.room()) { this.state.overflow++; this.state.revision++; await this.saveState(); return null; }
      const now = new Date().toISOString();
      const next = { ...previous, version: 1, id, path: path.resolve(destination), sha256: metadata.sha256, bytes: metadata.bytes, labels: previous?.labels || strings([metadata.source, 'Arquivo restaurado da quarentena']), detectors: previous?.detectors || [], verdict: previous?.verdict || 'restored', state: 'restored', occurrences: previous?.occurrences || 1, firstSeen: previous?.firstSeen || now, lastSeen: now, restoredAt: now, quarantineId: metadata.id };
      await this.put(next);
      if (typeof metadata.previousPath === 'string' && path.isAbsolute(metadata.previousPath)) {
        const original = this.records.get(identity(metadata.previousPath, metadata.sha256));
        if (original && original.id !== id && original.quarantineId === metadata.id) await this.put({ ...original, state: 'reviewed', restoredAt: now, restoredTo: destination });
      }
      this.state.revision++; await this.saveState(); return structuredClone(next);
    });
  }
  get(id) { const record = this.records.get(id); return record ? structuredClone(record) : null; }
  summary() {
    const counts = { pending: 0, reviewed: 0, quarantined: 0, restored: 0 };
    for (const record of this.records.values()) counts[record.state]++;
    return { available: this.available, ...counts, attention: counts.pending + counts.restored, total: this.records.size, capacity: { limit: this.limit, used: this.records.size + this.invalidCount, invalid: this.invalidCount, free: this.limit - this.records.size - this.invalidCount }, revision: this.state.revision, overflow: this.state.overflow, warning: [this.warning, this.state.overflow ? 'Houve achados sem registro próprio por falta de espaço; confira os relatórios das análises e faça nova análise após liberar espaço.' : null].filter(Boolean).join(' ') || null };
  }
  list({ filter = 'attention', offset = 0, limit = 50 } = {}) {
    const records = [...this.records.values()].filter(record => filter === 'all' || (filter === 'attention' ? attention(record) : record.state === filter)).sort((a, b) => b.lastSeen.localeCompare(a.lastSeen) || a.id.localeCompare(b.id));
    return { summary: this.summary(), items: records.slice(offset, offset + limit).map(record => structuredClone(record)), total: records.length, offset, hasMore: offset + limit < records.length };
  }
  async close() { this.closing = true; await this.queue; }
}
