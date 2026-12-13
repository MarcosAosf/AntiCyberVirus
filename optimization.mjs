import { SpaceMap } from './space-map.mjs';
import { createHash, randomUUID } from 'node:crypto';
import { execFile } from 'node:child_process';
import { lstat, readdir, realpath, mkdir, readFile, writeFile, rename } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

const MAX_VISITED = 100000;
const MAX_CANDIDATES = 3000;
const MIN_DATE = new Date(1980, 0, 1).getTime();
const SKIP_DIRS = new Set(['node_modules', '.git', '.svn', '.hg', '.venv', 'venv', '.cache', 'vendor', 'coverage', '.gradle']);
const SKIP_FILES = new Set(['desktop.ini', 'thumbs.db', 'ehthumbs.db', 'iconcache.db']);
export const isInside = (root, target) => {
  const relative = path.relative(path.resolve(root), path.resolve(target));
  return relative !== '' && relative !== '..' && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative);
};

export function monthsAgo(now, months) {
  if (![3, 6, 12].includes(months)) throw new Error('Escolha 3, 6 ou 12 meses.');
  const result = new Date(now);
  const day = result.getDate();
  result.setDate(1);
  result.setMonth(result.getMonth() - months);
  const lastDay = new Date(result.getFullYear(), result.getMonth() + 1, 0).getDate();
  result.setDate(Math.min(day, lastDay));
  return result.getTime();
}

function abort(signal) { signal?.throwIfAborted(); }

function powerShell(script, { signal, timeout = 30000, input } = {}) {
  return new Promise((resolve, reject) => {
    const encoded = Buffer.from(`[Console]::OutputEncoding=[Text.UTF8Encoding]::new(); [Console]::InputEncoding=[Text.UTF8Encoding]::new(); $ErrorActionPreference='Stop'; ${script}`, 'utf16le').toString('base64');
    const child = execFile('powershell.exe', ['-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand', encoded],
      { encoding: 'utf8', windowsHide: true, timeout, maxBuffer: 8 * 1024 * 1024, signal },
      (error, stdout) => {
        if (error) return reject(error);
        try { resolve(JSON.parse(stdout.trim() || '[]')); } catch { reject(new Error('Resposta inválida do Windows.')); }
      });
    child.stdin.on('error', () => {});
    child.stdin.end(input ?? '', 'utf8');
  });
}

export async function cleanupRoots(scope = 'all', { signal } = {}) {
  if (process.platform !== 'win32') return [];
  const local = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
  const temp = path.resolve(process.env.TEMP || process.env.TMP || path.join(local, 'Temp'));
  const roots = [];
  if (scope !== 'files' && isInside(local, temp)) roots.push({ path: temp, temporary: true });
  if (scope !== 'temporary') {
    // Shell folders include OneDrive and manually redirected personal folders.
    const folders = await powerShell(String.raw`
      $p=Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
      $names=@('Desktop','Personal','My Pictures','My Video','My Music','{374DE290-123F-4565-9164-39C4925E467B}')
      @($names | ForEach-Object { $v=$p.$_; if($v) { [Environment]::ExpandEnvironmentVariables([string]$v) } }) | ConvertTo-Json -Compress
    `, { signal });
    for (const folder of Array.isArray(folders) ? folders : [folders]) {
      if (typeof folder === 'string' && path.isAbsolute(folder) && !folder.startsWith('\\\\')) roots.push({ path: path.resolve(folder), temporary: false });
    }
  }
  const unique = [];
  for (const root of roots) {
    if (unique.some(other => other.path.toLowerCase() === root.path.toLowerCase())) continue;
    try {
      const info = await lstat(root.path);
      if (info.isDirectory() && !info.isSymbolicLink()) unique.push(root);
    } catch (error) { if (error.name === 'AbortError') throw error; }
  }
  return unique;
}

export async function assertSafePath(root, target) {
  if (!isInside(root, target)) throw new Error('Item fora da pasta autorizada.');
  const relative = path.relative(root, target);
  let current = root;
  for (const part of ['', ...relative.split(path.sep)]) {
    if (part) current = path.join(current, part);
    const info = await lstat(current);
    if (info.isSymbolicLink()) throw new Error('Links e pastas redirecionadas durante a análise não podem ser removidos.');
  }
  const [realRoot, realTarget] = await Promise.all([realpath(root), realpath(target)]);
  if (!isInside(realRoot, realTarget)) throw new Error('O destino real está fora da pasta autorizada.');
}

export async function scanCleanupCandidates({ scope = 'all', months = 3, tempDays = 7, directory, signal, onProgress, roots: suppliedRoots, now = Date.now() } = {}) {
  if (!['all', 'files', 'temporary'].includes(scope)) throw new Error('Escopo inválido.');
  const fileCutoff = monthsAgo(now, months);
  if (![7, 14, 30].includes(tempDays)) throw new Error('Escolha 7, 14 ou 30 dias para temporários.');
  let roots = suppliedRoots ?? await cleanupRoots(scope, { signal });
  if (directory && scope !== 'temporary') {
    const selected = path.resolve(directory);
    const parent = roots.find(root => !root.temporary && (root.path.toLowerCase() === selected.toLowerCase() || isInside(root.path, selected)));
    if (!parent) throw new Error('Escolha uma pasta dentro das suas pastas pessoais.');
    if (parent.path.toLowerCase() !== selected.toLowerCase()) await assertSafePath(parent.path, selected);
    roots = roots.filter(root => root.temporary).concat({ ...parent, directory: selected, selected });
  }
  const candidates = [], errors = [], seen = new Set(), pending = [];
  const space = new SpaceMap();
  let visited = 0, omitted = 0, invalidDates = 0, accessErrors = 0;
  const report = () => ({ createdAt: new Date(now).toISOString(), scope, months, tempDays, roots: roots.map(r => r.path), visited, omitted, invalidDates, accessErrors, errors, limitReached: visited >= MAX_VISITED, candidates, space: space.result() });
  for (const root of roots) pending.push({ ...root, directory: root.selected || root.path });
  while (pending.length && visited < MAX_VISITED) {
    abort(signal);
    const current = pending.pop();
    const key = path.resolve(current.directory).toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    let entries;
    try {
      const info = await lstat(current.directory);
      if (!info.isDirectory() || info.isSymbolicLink()) continue;
      entries = await readdir(current.directory, { withFileTypes: true });
    } catch (error) { accessErrors++; if (errors.length < 10) errors.push({ path: current.directory, message: error.message }); continue; }
    for (const entry of entries) {
      abort(signal);
      if (visited >= MAX_VISITED) break;
      visited++;
      if (visited % 100 === 0) onProgress?.({ visited, candidates: candidates.length, currentPath: current.directory });
      if (entry.name.startsWith('.') || SKIP_FILES.has(entry.name.toLowerCase()) || entry.isSymbolicLink()) continue;
      const fullPath = path.join(current.directory, entry.name);
      let info;
      try { info = await lstat(fullPath); } catch { accessErrors++; continue; }
      if (info.isSymbolicLink()) continue;
      if (info.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name.toLowerCase())) pending.push({ ...current, directory: fullPath });
        continue;
      }
      if (!info.isFile()) continue;
      const contentCategory = space.add(fullPath, info.size, current.path, current.temporary);
      // Never open file content during optimization; offline cloud data is not downloaded.
      if (!Number.isFinite(info.mtimeMs) || info.mtimeMs < MIN_DATE || info.mtimeMs > now) { invalidDates++; continue; }
      const cutoff = current.temporary ? now - tempDays * 86400000 : fileCutoff;
      if (info.mtimeMs > cutoff) continue;
      if (candidates.length >= MAX_CANDIDATES) { omitted++; continue; }
      candidates.push({ contentCategory, id: randomUUID(), type: 'file', category: current.temporary ? 'Temporário' : 'Arquivo para revisar', temporary: Boolean(current.temporary), path: fullPath, root: current.path, bytes: info.size, mtimeMs: info.mtimeMs, birthtimeMs: info.birthtimeMs, modifiedAt: info.mtime.toISOString(), cutoff, ageDays: Math.floor((now - info.mtimeMs) / 86400000), usage: 'unknown', reason: current.temporary ? `Na pasta TEMP e sem alteração há pelo menos ${tempDays} dias.` : `Sem alteração há pelo menos ${months} meses. Último uso desconhecido.`, confidence: current.temporary ? 'localização conhecida' : 'somente data de modificação' });
    }
  }
  candidates.sort((a, b) => b.bytes - a.bytes || a.mtimeMs - b.mtimeMs);
  onProgress?.({ visited, candidates: candidates.length, done: true });
  return report();
}

export async function validateCleanupCandidate(candidate, { roots } = {}) {
  const allowed = roots ?? await cleanupRoots(candidate?.temporary ? 'temporary' : 'files');
  if (!candidate || candidate.type !== 'file' || !allowed.some(root => root.path.toLowerCase() === candidate.root?.toLowerCase())) throw new Error('Item fora das pastas autorizadas.');
  await assertSafePath(candidate.root, candidate.path);
  const info = await lstat(candidate.path);
  if (!info.isFile() || info.size !== candidate.bytes || info.mtimeMs !== candidate.mtimeMs || info.birthtimeMs !== candidate.birthtimeMs || info.mtimeMs < MIN_DATE || info.mtimeMs > candidate.cutoff) throw new Error('O arquivo mudou desde a análise. Analise novamente.');
}

export async function trashCleanupCandidates(candidates) {
  if (!Array.isArray(candidates) || candidates.length > 100) throw new Error('Lote inválido.');
  const moved = [], failed = [], valid = [];
  if (!candidates.length) return { moved, failed };
  let roots;
  try { roots = await cleanupRoots(candidates.every(item => item.temporary) ? 'temporary' : 'all'); }
  catch (error) { return { moved, failed: candidates.map(item => ({ id: item.id, path: item.path, error: error.message })) }; }
  for (const candidate of candidates) {
    try { await validateCleanupCandidate(candidate, { roots }); valid.push(candidate); }
    catch (error) { failed.push({ id: candidate.id, path: candidate.path, error: error.message }); }
  }
  // Ten files share one PowerShell startup. Every file is checked again by Windows.
  for (let index = 0; index < valid.length; index += 10) {
    const batch = valid.slice(index, index + 10);
    try {
      const payload = JSON.stringify(await Promise.all(batch.map(async item => ({ id: item.id, path: item.path, root: await realpath(item.root), bytes: item.bytes, mtime: item.mtimeMs }))));
      const results = await powerShell(String.raw`
        Add-Type -AssemblyName Microsoft.VisualBasic
        $items=[Console]::In.ReadToEnd() | ConvertFrom-Json
        $results=@(foreach($v in $items) {
          try {
            $f=Get-Item -LiteralPath $v.path -Force
            if($f.PSIsContainer -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $f.Length -ne $v.bytes -or [Math]::Abs(($f.LastWriteTimeUtc-[DateTime]'1970-01-01').TotalMilliseconds-$v.mtime) -gt 1) { throw 'O arquivo mudou. Analise novamente.' }
            $parent=$f.Directory
            $rootFound=$false
            while($parent) {
              $p=Get-Item -LiteralPath $parent.FullName -Force
              if($p.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'O caminho passou a conter um link. Analise novamente.' }
              if([string]::Equals($p.FullName,$v.root,[StringComparison]::OrdinalIgnoreCase)) { $rootFound=$true; break }
              $parent=$parent.Parent
            }
            if(-not $rootFound) { throw 'O arquivo ficou fora da raiz autorizada.' }
            [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile($v.path,[Microsoft.VisualBasic.FileIO.UIOption]::OnlyErrorDialogs,[Microsoft.VisualBasic.FileIO.RecycleOption]::SendToRecycleBin)
            @{id=$v.id; moved=$true}
          } catch { @{id=$v.id; moved=$false; error=$_.Exception.Message} }
        })
        ConvertTo-Json -InputObject $results -Compress -Depth 3
      `, { timeout: 60000, input: payload });
      if (!Array.isArray(results) || results.length !== batch.length) throw new Error('Resposta incompleta do Windows.');
      for (let n = 0; n < batch.length; n++) {
        const item = batch[n], result = results[n];
        if (result.id !== item.id || typeof result.moved !== 'boolean') throw new Error('Resposta inválida do Windows.');
        if (result.moved) moved.push({ moved: true, id: item.id, path: item.path, bytes: item.bytes });
        else failed.push({ id: item.id, path: item.path, error: result.error });
      }
    } catch {
      for (const item of batch) if (!moved.some(record => record.id === item.id) && !failed.some(record => record.id === item.id)) failed.push({ id: item.id, path: item.path, uncertain: true, error: 'O Windows não confirmou o resultado a tempo. Confira a Lixeira e faça uma nova análise antes de tentar novamente.' });
    }
  }
  return { moved, failed };
}

export async function trashCleanupCandidate(candidate) {
  const result = await trashCleanupCandidates([candidate]);
  if (result.failed.length) throw new Error(result.failed[0].error);
  return result.moved[0];
}

const stateDirectory = () => path.join(process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local'), 'AntiCyberVirus');
let state = null;
let stateQueue = Promise.resolve();
async function readState() {
  if (state) return state;
  try {
    const parsed = JSON.parse(await readFile(path.join(stateDirectory(), 'optimization.json'), 'utf8'));
    if (parsed.version !== 1 || !Array.isArray(parsed.ignored) || !Array.isArray(parsed.history)) throw new Error('Preferências inválidas.');
    state = { version: 1, ignored: parsed.ignored.filter(v => typeof v === 'string').slice(0, 10000), history: parsed.history.slice(0, 30), observation: parsed.observation?.apps && typeof parsed.observation.apps === 'object' ? parsed.observation : { enabled: false, since: null, apps: {} } };
  } catch (error) {
    if (error.code !== 'ENOENT') throw new Error('Não foi possível ler as preferências de otimização. Preserve optimization.json e verifique o arquivo antes de continuar.');
    state = { version: 1, ignored: [], history: [], observation: { enabled: false, since: null, apps: {} } };
  }
  return state;
}
export function itemKey(item) { return createHash('sha256').update(item.appId ? `app:${item.appId}` : `file:${path.resolve(item.path).toLowerCase()}`).digest('hex'); }
export async function optimizationPreferences() {
  const s = await readState(); return structuredClone(s);
}
export function updateOptimizationPreferences({ ignore, reset = false, history, observe, observations, observationError, clearObservation = false } = {}) {
  const operation = stateQueue.then(async () => {
    const previous = await readState();
    const next = structuredClone(previous);
    if (reset) next.ignored = [];
    if (ignore && /^[a-f0-9]{64}$/.test(ignore) && !next.ignored.includes(ignore)) {
      if (next.ignored.length >= 10000) throw new Error('Limite de exceções atingido.');
      next.ignored.push(ignore);
    }
    if (history) next.history = [history, ...next.history].slice(0, 30);
    if (typeof observe === 'boolean') next.observation = { ...next.observation, enabled: observe, since: next.observation.since || new Date().toISOString() };
    if (clearObservation) next.observation = { enabled: false, since: null, apps: {} };
    if (observations && next.observation.enabled) {
      const now = new Date().toISOString();
      next.observation.lastSampleAt = now;
      next.observation.error = null;
      for (const key of observations) next.observation.apps[key] = now;
      const retentionCutoff = monthsAgo(Date.now(), 12);
      next.observation.apps = Object.fromEntries(Object.entries(next.observation.apps).filter(([, value]) => Date.parse(value) >= retentionCutoff).sort((a, b) => String(b[1]).localeCompare(String(a[1]))).slice(0, 1000));
    }
    if (observationError && next.observation.enabled) next.observation.error = observationError;
    await mkdir(stateDirectory(), { recursive: true });
    const destination = path.join(stateDirectory(), 'optimization.json');
    const temporary = `${destination}.${randomUUID()}.tmp`;
    await writeFile(temporary, JSON.stringify(next, null, 2), { flag: 'wx' });
    await rename(temporary, destination);
    state = next;
    return structuredClone(next);
  });
  stateQueue = operation.catch(() => {});
  return operation;
}

export function normalizePrograms(records) {
  const seen = new Set();
  return records.filter(record => record && typeof record.name === 'string' && record.name.trim()).map(record => ({
    id: createHash('sha256').update(String(record.appId)).digest('hex'), appId: String(record.appId), name: record.name, publisher: record.publisher || 'Publicador desconhecido', version: record.version || '', bytes: Number.isFinite(Number(record.kilobytes)) && Number(record.kilobytes) > 0 ? Number(record.kilobytes) * 1024 : null,
    protected: Boolean(record.system) || /(?:driver|runtime|redistributable|visual c\+\+|\.net|framework|windows sdk|software development kit|defender|antivirus|anti.?malware|malwarebytes|clamav|anticybervirus|security update|chipset|kaspersky|eset|avast|avira|norton|bitdefender|mcafee|sophos|crowdstrike|sentinelone)/i.test(record.name) || /^(?:Microsoft\.(?:Windows|Win32|NET|VCLibs|UI\.Xaml|Services|SecHealthUI|AAD|AccountsControl|AsyncTextService|BioEnrollment|CredDialogHost|ECApp|LockApp)|windows\.|MicrosoftWindows\.)/i.test(record.name),
    usage: 'unknown', lastUsedAt: null, reason: 'Histórico de execução indisponível. A data de instalação não comprova desuso.', action: 'windows-apps', kind: record.kind || 'desktop', installLocation: typeof record.installLocation === 'string' ? record.installLocation : null,
  })).filter(record => { const key = `${record.name}\0${record.publisher}\0${record.version}`.toLowerCase(); if (seen.has(key)) return false; seen.add(key); return true; }).sort((a, b) => (b.bytes ?? -1) - (a.bytes ?? -1) || a.name.localeCompare(b.name));
}

export async function scanInstalledPrograms({ signal, onProgress } = {}) {
  if (process.platform !== 'win32') throw new Error('Inventário de programas disponível somente no Windows.');
  onProgress?.({ stage: 'programs', currentPath: 'Lendo aplicativos instalados…' });
  const result = await powerShell(String.raw`
    $warnings=@(); $items=@()
    $keys=@('HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*')
    foreach($key in $keys) {
      if(Test-Path ($key -replace '\\\*$','')) {
        $items+=@(Get-ItemProperty $key -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | ForEach-Object {
          @{appId=$_.PSPath; name=$_.DisplayName; publisher=$_.Publisher; version=$_.DisplayVersion; kilobytes=$_.EstimatedSize; system=([bool]$_.SystemComponent -or [bool]$_.ParentKeyName -or [bool]$_.ReleaseType); kind='desktop'; installLocation=$_.InstallLocation}
        })
      }
    }
    try {
      $items+=@(Get-AppxPackage -ErrorAction Stop | ForEach-Object { @{appId=$_.PackageFullName; name=$_.Name; publisher=$_.Publisher; version=[string]$_.Version; kilobytes=$null; system=([bool]$_.IsFramework -or [bool]$_.NonRemovable -or [bool]$_.IsResourcePackage -or $_.SignatureKind -eq 'System'); kind='store'; installLocation=$_.InstallLocation} })
    } catch { $warnings+= 'Aplicativos da Store não puderam ser listados.' }
    @{items=@($items); warnings=@($warnings)} | ConvertTo-Json -Depth 4 -Compress
  `, { signal, timeout: 60000 });
  abort(signal);
  const preferences = await optimizationPreferences();
  const items = normalizePrograms(result.items ?? []).map(item => {
    const last = preferences.observation.apps[item.id];
    if (!last || !Number.isFinite(Date.parse(last))) return item;
    return { ...item, usage: 'observed', lastUsedAt: last, reason: 'Processo observado na pasta de instalação. É um indício de execução, inclusive em segundo plano; não comprova uso humano nem ausência de execuções posteriores.' };
  });
  programCatalog = items;
  return { createdAt: new Date().toISOString(), items, warnings: result.warnings ?? [], observation: preferences.observation, usageCoverage: 'Amostras locais a cada minuto somente enquanto o AntiCyberVirus está aberto e a observação está ativada. Há lacunas; não reconstrói uso anterior e não observa outras contas sem permissão.', portableCoverage: 'Aplicativos portáteis não registrados podem não aparecer.' };
}

let programCatalog = [];
let observing = false;
export async function sampleProgramUsage() {
  if (observing || process.platform !== 'win32') return;
  observing = true;
  try {
    if (!(await optimizationPreferences()).observation.enabled) return;
    if (!programCatalog.length) await scanInstalledPrograms();
    const values = await powerShell("@(Get-Process | ForEach-Object { try { if($_.Path) { $_.Path } } catch {} } | Select-Object -Unique) | ConvertTo-Json -Compress");
    const executables = Array.isArray(values) ? values : [values];
    const observed = [];
    for (const executable of executables) {
      if (typeof executable !== 'string' || !path.isAbsolute(executable)) continue;
      const matches = programCatalog.filter(app => app.installLocation && path.isAbsolute(app.installLocation) && path.dirname(app.installLocation) !== path.parse(app.installLocation).root && !['Program Files', 'Program Files (x86)', 'Windows'].includes(path.basename(app.installLocation)) && isInside(app.installLocation, executable));
      // A shared install directory cannot identify a single program reliably.
      if (matches.length === 1) observed.push(matches[0].id);
    }
    // Recheck opt-in after asynchronous Windows queries (the user may have disabled it).
    if ((await optimizationPreferences()).observation.enabled) await updateOptimizationPreferences({ observations: [...new Set(observed)] });
  } catch {
    await updateOptimizationPreferences({ observationError: 'Não foi possível coletar a amostra de execução.' }).catch(() => {});
  } finally { observing = false; }
}
