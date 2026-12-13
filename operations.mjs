import { randomUUID } from 'node:crypto';
import { mkdir, readFile, readdir, writeFile, rename, unlink, open } from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';

const TERMINAL = new Set(['completed', 'cancelled', 'failed', 'interrupted']);
const ID = /^[a-f0-9-]{36}$/;
export const dataDirectory = () => path.join(process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local'), 'AntiCyberVirus');

// One service owns the journal. Recovery never resumes a destructive operation.
export class OperationStore {
  constructor(directory = path.join(dataDirectory(), 'operations')) {
    this.directory = directory;
    this.records = new Map();
    this.queue = Promise.resolve();
    this.warning = null;
    this.session = randomUUID();
  }
  async initialize() {
    await mkdir(this.directory, { recursive: true, mode: 0o700 });
    const lock = path.join(this.directory, 'service.lock');
    try { this.lock = await open(lock, 'wx', 0o600); }
    catch (error) {
      if (error.code !== 'EEXIST') throw error;
      const owner = JSON.parse(await readFile(lock, 'utf8'));
      let alive = true;
      try { process.kill(owner.pid, 0); } catch (failure) { if (failure.code === 'ESRCH') alive = false; }
      if (alive) throw new Error('Outro serviço do AntiCyberVirus está usando o histórico. Abra a janela já existente.');
      await unlink(lock);
      this.lock = await open(lock, 'wx', 0o600);
    }
    await this.lock.writeFile(JSON.stringify({ pid: process.pid, session: this.session }));
    for (const name of await readdir(this.directory)) {
      if (!ID.test(name.replace(/\.json$/, '')) || !name.endsWith('.json')) continue;
      try {
        const record = JSON.parse(await readFile(path.join(this.directory, name), 'utf8'));
        if (record.version !== 1 || `${record.id}.json` !== name || !['scan', 'review', 'cleanup'].includes(record.kind)) throw new Error('Formato inválido.');
        if (!TERMINAL.has(record.status)) {
          record.status = 'interrupted';
          record.finishedAt = new Date().toISOString();
          record.recoveryMessage = record.kind === 'cleanup'
            ? 'A execução foi interrompida. Confira os itens sem confirmação e faça uma nova análise antes de remover outros arquivos.'
            : 'A execução foi interrompida. O último progresso e os resultados confirmados foram preservados.';
          if (record.inFlight?.length) {
            record.unconfirmed = record.inFlight;
            record.inFlight = [];
          }
          await this.write(record);
        }
        this.records.set(record.id, record);
      } catch { this.warning = 'Há um registro de operação inválido. Ele foi preservado no disco e não será executado.'; }
    }
    await this.prune();
    return this;
  }
  async close() {
    await this.queue;
    if (this.lock) { await this.lock.close(); this.lock = null; await unlink(path.join(this.directory, 'service.lock')).catch(() => {}); }
  }
  async write(record) {
    const filename = path.join(this.directory, `${record.id}.json`);
    const temporary = `${filename}.${randomUUID()}.tmp`;
    const handle = await open(temporary, 'wx', 0o600);
    try { await handle.writeFile(JSON.stringify(record)); await handle.sync(); }
    finally { await handle.close(); }
    await rename(temporary, filename);
  }
  mutate(action) {
    const operation = this.queue.then(action);
    this.queue = operation.catch(() => {});
    return operation;
  }
  create(kind, fields = {}) {
    return this.mutate(async () => {
      const record = { ...fields, version: 1, id: randomUUID(), kind, status: 'running', startedAt: new Date().toISOString(), updatedAt: new Date().toISOString(), progress: fields.progress || {}, outcome: { moved: [], failed: [] } };
      await this.write(record); this.records.set(record.id, record);
      await this.prune();
      return structuredClone(record);
    });
  }
  update(id, fields) {
    return this.mutate(async () => {
      const previous = this.records.get(id);
      if (!previous) throw new Error('Operação não encontrada.');
      const next = { ...previous, ...fields, id, updatedAt: new Date().toISOString() };
      if (TERMINAL.has(next.status) && !next.finishedAt) next.finishedAt = next.updatedAt;
      await this.write(next); this.records.set(id, next);
      return structuredClone(next);
    });
  }
  checkpoint(id, progress) {
    const previous = this.records.get(id);
    if (!previous || previous.status !== 'running') return;
    previous.progress = structuredClone(progress);
    // Bound disk traffic during discovery; final state always gets a durable write.
    if (Date.now() - (previous.lastCheckpoint || 0) > 1000) {
      previous.lastCheckpoint = Date.now();
      void this.update(id, { progress: structuredClone(progress), lastCheckpoint: previous.lastCheckpoint }).catch(() => { this.warning = 'Não foi possível salvar um ponto de progresso.'; });
    }
  }
  get(id) { const record = this.records.get(id); return record ? structuredClone(record) : null; }
  list() {
    return [...this.records.values()].sort((a, b) => b.startedAt.localeCompare(a.startedAt)).map(record => {
      const { result, outcome, inFlight, unconfirmed, ...summary } = record;
      return { ...summary, moved: outcome?.moved?.length || 0, failed: outcome?.failed?.length || 0, unconfirmedCount: unconfirmed?.length || 0, bytes: outcome?.moved?.reduce((sum, item) => sum + (item.bytes || 0), 0) || 0 };
    });
  }
  async prune() {
    const completed = [...this.records.values()].filter(r => TERMINAL.has(r.status)).sort((a, b) => b.startedAt.localeCompare(a.startedAt));
    for (const record of completed.slice(60)) {
      await unlink(path.join(this.directory, `${record.id}.json`)).catch(() => {});
      this.records.delete(record.id);
    }
  }
}
