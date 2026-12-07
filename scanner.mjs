import { createHash, randomUUID } from 'node:crypto';
import { constants as fsConstants, createReadStream, existsSync, lstatSync, readdirSync } from 'node:fs';
import { copyFile, lstat, mkdir, open, readFile, readdir, rename, stat, unlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { execFile, spawnSync } from 'node:child_process';
import { getAsset, isSea } from 'node:sea';

export const VERSION = '0.7.3';
export const ENGINE_VERSION = '0.2.0';
const SAMPLE_LIMIT = 16 * 1024 * 1024;
const MAX_FILES = 100000;
const COMPUTER_SCOPE = '@computer';
const QUICK_SCAN_SCOPE = '@quick';
const MAX_FINDINGS_IN_REPORT = 2000;
const SCAN_CONCURRENCY = 3;
const QUICK_SCAN_EXTENSIONS = new Set(['.exe', '.dll', '.sys', '.scr', '.com', '.msi', '.msp', '.mst', '.bat', '.cmd', '.ps1', '.psm1', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.hta', '.jar', '.lnk', '.reg', '.docm', '.xlsm', '.pptm', '.zip', '.7z', '.rar', '.cab', '.iso', '.img']);
const SCRIPT_LIKE_EXTENSIONS = new Set(['.ps1', '.psm1', '.bat', '.cmd', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.hta']);

async function assetText(key, relativePath) {
  if (isSea()) return getAsset(key, 'utf8');
  return readFile(new URL(relativePath, import.meta.url), 'utf8');
}

export function listLocalDrives() {
  if (process.platform !== 'win32') return [path.parse(process.cwd()).root || '/'];
  const script = '$ErrorActionPreference="Stop"; @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | Select-Object -ExpandProperty DeviceID) | ConvertTo-Json -Compress';
  const result = spawnSync('powershell.exe', ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', script], { encoding: 'utf8', windowsHide: true, timeout: 15000, maxBuffer: 256 * 1024 });
  if (result.status === 0 && result.stdout.trim()) {
    try {
      const parsed = JSON.parse(result.stdout.trim());
      const drives = (Array.isArray(parsed) ? parsed : [parsed]).filter(value => /^[A-Z]:$/i.test(value)).map(value => `${value}\\`);
      if (drives.length) return drives;
    } catch { /* Usa o disco do Windows como fallback. */ }
  }
  return [`${process.env.SystemDrive || 'C:'}\\`];
}

function quickScanRoots() {
  if (process.platform !== 'win32') return [path.parse(process.cwd()).root || '/'];
  const profile = path.resolve(os.homedir());
  const appData = process.env.APPDATA || path.join(profile, 'AppData', 'Roaming');
  const programData = process.env.ProgramData || 'C:\\ProgramData';
  const candidates = [
    path.join(profile, 'Downloads'),
    path.join(profile, 'Desktop'),
    process.env.TEMP || process.env.TMP || path.join(profile, 'AppData', 'Local', 'Temp'),
    path.join(appData, 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup'),
    path.join(programData, 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup'),
  ];
  return [...new Set(candidates.map(value => path.resolve(value)))].filter(value => {
    try { return lstatSync(value).isDirectory(); } catch { return false; }
  });
}

function scanPaths(target) {
  return target === COMPUTER_SCOPE ? listLocalDrives() : target === QUICK_SCAN_SCOPE ? quickScanRoots() : [path.resolve(target)];
}

const quarantineDirectory = () => path.join(process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local'), 'AntiCyberVirus', 'Quarantine');

export async function quarantineFinding(file, expectedSha256, source = 'AntiCyberVirus') {
  const originalPath = path.resolve(file);
  const before = await lstat(originalPath);
  if (!before.isFile() || before.isSymbolicLink()) throw new Error('O item não é um arquivo regular; a quarentena foi recusada.');
  const identity = await hashFile(originalPath);
  if (identity.sha256 !== expectedSha256) throw new Error('O arquivo mudou desde a análise. Execute uma nova varredura antes de colocá-lo em quarentena.');
  const directory = quarantineDirectory();
  await mkdir(directory, { recursive: true });
  const id = randomUUID();
  const quarantinedPath = path.join(directory, `${id}.acv-quarantine`);
  const metadataPath = path.join(directory, `${id}.json`);
  await moveVerified(originalPath, quarantinedPath, identity.sha256, identity.bytes, before.mtimeMs);
  const metadata = { id, originalPath, quarantinedPath, sha256: identity.sha256, bytes: identity.bytes, source, quarantinedAt: new Date().toISOString() };
  try { await writeFile(metadataPath, JSON.stringify(metadata, null, 2), { flag: 'wx' }); }
  catch (error) {
    await moveVerified(quarantinedPath, originalPath, identity.sha256, identity.bytes).catch(() => {});
    throw error;
  }
  return { id, originalPath, quarantined: true, quarantinedAt: metadata.quarantinedAt };
}

async function moveVerified(source, destination, expectedSha256, expectedBytes, expectedMtime) {
  const before = await lstat(source);
  if (!before.isFile() || before.isSymbolicLink() || before.size !== expectedBytes || (expectedMtime !== undefined && before.mtimeMs !== expectedMtime)) {
    throw new Error('O arquivo mudou durante a operação; a transferência foi recusada.');
  }
  try {
    await rename(source, destination);
    if ((await hashFile(destination)).sha256 !== expectedSha256) {
      await rename(destination, source).catch(() => {});
      throw new Error('O arquivo mudou durante a operação; a transferência foi desfeita.');
    }
    return;
  } catch (error) { if (error.code !== 'EXDEV') throw error; }
  await copyFile(source, destination, fsConstants.COPYFILE_EXCL);
  try {
    if ((await hashFile(destination)).sha256 !== expectedSha256) throw new Error('A cópia não corresponde ao arquivo analisado.');
    const after = await lstat(source);
    if (after.size !== before.size || after.mtimeMs !== before.mtimeMs || (await hashFile(source)).sha256 !== expectedSha256) {
      throw new Error('O arquivo mudou durante a operação; a transferência foi recusada.');
    }
    await unlink(source);
  } catch (error) {
    await unlink(destination).catch(() => {});
    throw error;
  }
}

export async function listQuarantined() {
  const directory = quarantineDirectory();
  let entries;
  try { entries = await readdir(directory, { withFileTypes: true }); }
  catch (error) { if (error.code === 'ENOENT') return []; throw error; }
  const records = [];
  for (const entry of entries) {
    if (!entry.isFile() || !/^[0-9a-f-]{36}\.json$/i.test(entry.name)) continue;
    try {
      const record = JSON.parse(await readFile(path.join(directory, entry.name), 'utf8'));
      records.push({ id: record.id, originalPath: record.originalPath, sha256: record.sha256, bytes: record.bytes, source: record.source, quarantinedAt: record.quarantinedAt, present: existsSync(record.quarantinedPath) });
    } catch { /* Ignora metadados incompletos sem remover arquivos. */ }
  }
  return records.sort((a, b) => b.quarantinedAt.localeCompare(a.quarantinedAt));
}

export async function restoreQuarantined(id) {
  if (!/^[0-9a-f-]{36}$/i.test(id ?? '')) throw new Error('Identificador de quarentena inválido.');
  const directory = quarantineDirectory();
  const metadataPath = path.join(directory, `${id}.json`);
  const metadata = JSON.parse(await readFile(metadataPath, 'utf8'));
  const item = await lstat(metadata.quarantinedPath);
  if (!item.isFile() || item.isSymbolicLink()) throw new Error('O item em quarentena não é um arquivo regular.');
  const identity = await hashFile(metadata.quarantinedPath);
  if (identity.sha256 !== metadata.sha256) throw new Error('A amostra em quarentena mudou; restauração cancelada.');
  if (existsSync(metadata.originalPath)) throw new Error('O caminho original já está ocupado. Escolha outro local manualmente após verificar o arquivo.');
  await mkdir(path.dirname(metadata.originalPath), { recursive: true });
  await moveVerified(metadata.quarantinedPath, metadata.originalPath, metadata.sha256, metadata.bytes);
  await unlink(metadataPath);
  return { restored: true, originalPath: metadata.originalPath };
}

const CLEANUP_AGE_DAYS = 180;
const TEMP_CLEANUP_AGE_DAYS = 7;
const CLEANUP_MAX_VISITED = 100000;
const CLEANUP_MAX_CANDIDATES = 3000;
const TEMP_EXTENSIONS = new Set(['.tmp', '.temp', '.bak', '.old', '.cache']);
const CLEANUP_SKIP_NAMES = new Set(['desktop.ini', 'thumbs.db', 'ehthumbs.db', 'iconcache.db', '$recycle.bin', 'system volume information']);
const CLEANUP_SKIP_DIR_NAMES = new Set(['node_modules', '.git', '.svn', '.hg', '.venv', 'venv', '.cache', 'vendor', 'coverage', '.gradle']);

export function cleanupRoots(scope = 'all') {
  if (process.platform !== 'win32') return [];
  const profile = path.resolve(os.homedir());
  const personalRoots = ['Desktop', 'Documents', 'Downloads', 'Pictures', 'Videos', 'Music']
    .map(name => path.join(profile, name));
  const localAppData = process.env.LOCALAPPDATA ? path.resolve(process.env.LOCALAPPDATA) : path.join(profile, 'AppData', 'Local');
  const temp = path.resolve(process.env.TEMP || process.env.TMP || path.join(localAppData, 'Temp'));
  const tempRelative = path.relative(localAppData, temp);
  const temporaryRoots = tempRelative && tempRelative !== '..' && !tempRelative.startsWith(`..${path.sep}`) && !path.isAbsolute(tempRelative) ? [temp] : [];
  const roots = scope === 'temporary' ? temporaryRoots : [...personalRoots, ...temporaryRoots];
  return [...new Set(roots.map(value => path.resolve(value)))].filter(existsSync);
}

function isCleanupPathAllowed(target) {
  const absolute = path.resolve(target);
  return cleanupRoots().some(root => {
    const relative = path.relative(root, absolute);
    return relative && relative !== '..' && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative);
  });
}

export async function scanCleanupCandidates({ scope = 'all' } = {}) {
  if (!['all', 'temporary'].includes(scope)) throw new Error('Escopo de limpeza inválido.');
  const roots = cleanupRoots(scope);
  const now = Date.now();
  const startOfYear = new Date(new Date(now).getFullYear(), 0, 1).getTime();
  const minimumAgeDays = scope === 'temporary' ? TEMP_CLEANUP_AGE_DAYS : CLEANUP_AGE_DAYS;
  const cutoff = now - minimumAgeDays * 24 * 60 * 60 * 1000;
  const candidates = [];
  const pending = [];
  let visited = 0;
  let omitted = 0;
  if (!roots.length) return { createdAt: new Date().toISOString(), scope, minimumAgeDays, startYear: new Date(now).getFullYear(), roots, visited, omitted, candidates };
  for (const root of roots) {
    try {
      const info = await lstat(root);
      if (info.isDirectory() && !info.isSymbolicLink()) pending.push({ directory: root, isRoot: true, temp: path.resolve(process.env.TEMP || process.env.TMP || '').toLowerCase() === root.toLowerCase() });
    } catch { /* Pastas pessoais ausentes ou sem acesso são ignoradas. */ }
  }
  while (pending.length && visited < CLEANUP_MAX_VISITED) {
    const current = pending.pop();
    let entries;
    let dirInfo;
    try {
      dirInfo = await lstat(current.directory);
      if (!dirInfo.isDirectory() || dirInfo.isSymbolicLink()) continue;
      entries = await readdir(current.directory, { withFileTypes: true });
    } catch { continue; }
    if (!entries.length && !current.isRoot && dirInfo.mtimeMs >= startOfYear && dirInfo.mtimeMs <= cutoff) {
      const item = { id: randomUUID(), type: 'directory', category: 'Pasta vazia', path: current.directory, bytes: 0, modifiedAt: dirInfo.mtime.toISOString(), mtimeMs: dirInfo.mtimeMs, ageDays: Math.floor((now - dirInfo.mtimeMs) / 86400000), minimumAgeDays };
      if (candidates.length < CLEANUP_MAX_CANDIDATES) candidates.push(item); else omitted++;
      continue;
    }
    for (const entry of entries) {
      if (visited >= CLEANUP_MAX_VISITED) break;
      if (entry.name.startsWith('.') || CLEANUP_SKIP_NAMES.has(entry.name.toLowerCase()) || entry.isSymbolicLink()) continue;
      visited++;
      const fullPath = path.join(current.directory, entry.name);
      let info;
      try { info = await lstat(fullPath); } catch { continue; }
      if (info.isSymbolicLink()) continue;
      if (info.isDirectory()) {
        if (CLEANUP_SKIP_DIR_NAMES.has(entry.name.toLowerCase())) continue;
        pending.push({ directory: fullPath, isRoot: false, temp: current.temp });
        continue;
      }
      if (!info.isFile() || info.mtimeMs < startOfYear || info.mtimeMs > cutoff || info.mtimeMs > now) continue;
      const extension = path.extname(entry.name).toLowerCase();
      const category = current.temp || TEMP_EXTENSIONS.has(extension) || entry.name.startsWith('~$') ? 'Arquivo temporário' : 'Arquivo antigo';
      const item = { id: randomUUID(), type: 'file', category, path: fullPath, bytes: info.size, modifiedAt: info.mtime.toISOString(), mtimeMs: info.mtimeMs, ageDays: Math.floor((now - info.mtimeMs) / 86400000), minimumAgeDays };
      if (candidates.length < CLEANUP_MAX_CANDIDATES) candidates.push(item); else omitted++;
    }
  }
  candidates.sort((a, b) => b.bytes - a.bytes || b.ageDays - a.ageDays || a.path.localeCompare(b.path));
  return { createdAt: new Date().toISOString(), scope, minimumAgeDays, startYear: new Date(now).getFullYear(), roots, visited, omitted, candidates };
}

async function validateCleanupCandidate(candidate) {
  if (!candidate || !isCleanupPathAllowed(candidate.path)) throw new Error('O item está fora das pastas pessoais permitidas.');
  const info = await lstat(candidate.path);
  if (info.isSymbolicLink() || info.mtimeMs !== candidate.mtimeMs) throw new Error('O item mudou desde a análise; faça uma nova análise.');
  const minimumAgeDays = Number.isInteger(candidate.minimumAgeDays) ? candidate.minimumAgeDays : CLEANUP_AGE_DAYS;
  const yearStart = new Date(new Date().getFullYear(), 0, 1).getTime();
  const cutoff = Date.now() - minimumAgeDays * 24 * 60 * 60 * 1000;
  if (candidate.type === 'file') {
    if (!info.isFile() || info.size !== candidate.bytes || info.mtimeMs < yearStart || info.mtimeMs > cutoff || info.mtimeMs > Date.now()) throw new Error('O arquivo foi modificado recentemente ou não atende ao período deste ano.');
  } else if (candidate.type === 'directory') {
    if (!info.isDirectory() || (await readdir(candidate.path)).length !== 0 || info.mtimeMs < yearStart || info.mtimeMs > cutoff) throw new Error('A pasta deixou de estar vazia ou mudou desde a análise.');
  } else throw new Error('Tipo de item inválido.');
}

export async function trashCleanupCandidate(candidate) {
  await validateCleanupCandidate(candidate);
  const payload = Buffer.from(JSON.stringify({ path: candidate.path, type: candidate.type }), 'utf8').toString('base64');
  const script = `$ErrorActionPreference='Stop'; Add-Type -AssemblyName Microsoft.VisualBasic; $item=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${payload}')) | ConvertFrom-Json; if ($item.type -eq 'directory') { [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory($item.path,[Microsoft.VisualBasic.FileIO.UIOption]::OnlyErrorDialogs,[Microsoft.VisualBasic.FileIO.RecycleOption]::SendToRecycleBin) } else { [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile($item.path,[Microsoft.VisualBasic.FileIO.UIOption]::OnlyErrorDialogs,[Microsoft.VisualBasic.FileIO.RecycleOption]::SendToRecycleBin) }; 'moved'`;
  const encodedScript = Buffer.from(script, 'utf16le').toString('base64');
  await new Promise((resolve, reject) => {
    execFile('powershell.exe', ['-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand', encodedScript], { encoding: 'utf8', windowsHide: true, timeout: 60000, maxBuffer: 512 * 1024 }, (error, stdout = '', stderr = '') => {
      if (error) reject(new Error((stderr || error.message || 'Não foi possível enviar o item à Lixeira.').trim().slice(0, 1000)));
      else resolve(stdout);
    });
  });
  return { moved: true, id: candidate.id, path: candidate.path };
}

function abortIfNeeded(signal) {
  if (signal?.aborted) {
    const error = new Error('A varredura foi cancelada.');
    error.name = 'AbortError';
    throw error;
  }
}

async function* walkFiles(target, progress, signal) {
  const quick = target === QUICK_SCAN_SCOPE;
  const roots = scanPaths(target);
  progress.roots = roots;
  const pending = [];
  for (const rootPath of roots) {
    abortIfNeeded(signal);
    try {
      const root = await lstat(rootPath);
      if (root.isSymbolicLink()) {
        progress.errors_count++;
        continue;
      }
      if (root.isFile()) {
        progress.files_discovered++;
        yield path.resolve(rootPath);
      } else if (root.isDirectory()) pending.push(path.resolve(rootPath));
      else progress.errors_count++;
    } catch (error) {
      if (target !== COMPUTER_SCOPE) throw error;
      progress.errors_count++;
      if (progress.errors.length < 100) progress.errors.push({ path: rootPath, message: error.message });
    }
  }

  while (pending.length) {
    abortIfNeeded(signal);
    const directory = pending.pop();
    let entries;
    try { entries = await readdir(directory, { withFileTypes: true }); }
    catch (error) {
      progress.errors_count++;
      if (progress.errors.length < 100) progress.errors.push({ path: directory, message: error.message });
      continue;
    }
    for (const entry of entries) {
      abortIfNeeded(signal);
      const full = path.join(directory, entry.name);
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) pending.push(full);
      else if (entry.isFile() && (!quick || QUICK_SCAN_EXTENSIONS.has(path.extname(entry.name).toLowerCase()))) {
        progress.files_discovered++;
        if (progress.files_discovered > MAX_FILES) {
          progress.limit_reached = true;
          return;
        }
        yield full;
      }
    }
  }
}

async function loadSignatures() {
  const parsed = JSON.parse(await assetText('signatures.json', './signatures.json'));
  if (parsed.version !== 1 || !Array.isArray(parsed.signatures)) throw new Error('Banco de assinaturas local inválido.');
  const signatures = new Map();
  for (const item of parsed.signatures) {
    if (!/^[a-f0-9]{64}$/i.test(item.sha256 ?? '') || typeof item.label !== 'string') continue;
    signatures.set(item.sha256.toLowerCase(), {
      label: item.label,
      classification: item.classification ?? 'unknown',
      note: item.note ?? null,
    });
  }
  return signatures;
}

async function hashFile(file, signal) {
  const hash = createHash('sha256');
  let bytes = 0;
  for await (const chunk of createReadStream(file, signal ? { signal } : {})) {
    abortIfNeeded(signal);
    hash.update(chunk);
    bytes += chunk.length;
  }
  return { sha256: hash.digest('hex'), bytes };
}

function entropy(buffer) {
  if (!buffer.length) return 0;
  const counts = new Uint32Array(256);
  for (const byte of buffer) counts[byte]++;
  let value = 0;
  for (const count of counts) {
    if (!count) continue;
    const p = count / buffer.length;
    value -= p * Math.log2(p);
  }
  return value;
}

function parsePe(sample, fileBytes) {
  if (sample.length < 64 || sample.toString('ascii', 0, 2) !== 'MZ') return null;
  const peOffset = sample.readUInt32LE(0x3c);
  if (peOffset + 24 > sample.length || sample.toString('ascii', peOffset, peOffset + 4) !== 'PE\0\0') return { malformed: true };
  const sectionCount = sample.readUInt16LE(peOffset + 6);
  const optionalSize = sample.readUInt16LE(peOffset + 20);
  const optionalOffset = peOffset + 24;
  const magic = optionalOffset + 2 <= sample.length ? sample.readUInt16LE(optionalOffset) : 0;
  const directoryOffset = optionalOffset + (magic === 0x20b ? 112 : magic === 0x10b ? 96 : optionalSize);
  const sectionOffset = optionalOffset + optionalSize;
  if (sectionCount > 96 || sectionOffset + sectionCount * 40 > sample.length) return { malformed: true, sectionCount };
  const sections = [];
  for (let i = 0; i < sectionCount; i++) {
    const at = sectionOffset + i * 40;
    const name = sample.subarray(at, at + 8).toString('ascii').replace(/\0.*$/, '');
    const rawSize = sample.readUInt32LE(at + 16);
    const rawOffset = sample.readUInt32LE(at + 20);
    const characteristics = sample.readUInt32LE(at + 36);
    if (rawSize && rawOffset < sample.length) {
      const end = Math.min(sample.length, rawOffset + rawSize);
      if (end > rawOffset) sections.push({ name, entropy: Number(entropy(sample.subarray(rawOffset, end)).toFixed(3)), raw_bytes: rawSize, sample_bytes: end - rawOffset, characteristics });
    }
  }
  const importDirectory = directoryOffset + 8;
  return {
    section_count: sectionCount,
    image_bits: magic === 0x20b ? 64 : magic === 0x10b ? 32 : null,
    file_bytes: fileBytes,
    sections,
    imports_directory_rva: importDirectory + 8 <= sample.length ? sample.readUInt32LE(importDirectory) : null,
    sampled: fileBytes > sample.length,
  };
}

function stringsFrom(sample) {
  const ascii = sample.toString('latin1');
  const utf16 = sample.toString('utf16le');
  return `${ascii}\n${utf16}`;
}

function analyzeContent(sample, bytes, signature, filePath) {
  const findings = [];
  const add = (rule_id, classification, severity, title, detail, evidence) => findings.push({ rule_id, classification, severity, title, detail, evidence });
  if (signature) {
    add(`sha256-${signature.classification}`, signature.classification, signature.classification === 'malicious' ? 'critical' : 'info', signature.label, signature.note, { match: 'exact_sha256' });
  }

  const pe = parsePe(sample, bytes);
  const extension = path.extname(filePath).toLowerCase();
  const scriptLike = SCRIPT_LIKE_EXTENSIONS.has(extension);
  const text = stringsFrom(sample);
  const has = pattern => pattern.test(text);
  if (pe?.malformed) {
    add('pe-malformed-header', 'suspicious', 'low', 'Cabeçalho PE inconsistente', 'A estrutura PE está incompleta ou excede os limites do trecho analisado; pode ser arquivo truncado ou formato especial.', { format: 'PE', section_count: pe.sectionCount ?? null });
  }
  if (pe?.sections?.some(section => section.entropy >= 7.35 && section.sample_bytes >= 32768)) {
    const sections = pe.sections.filter(section => section.entropy >= 7.35 && section.sample_bytes >= 32768).map(({ name, entropy: value, sample_bytes }) => ({ name, entropy: value, sample_bytes }));
    add('pe-high-entropy-section', 'info', 'info', 'Seção PE com alta entropia (informativo)', 'Este sinal isolado é comum em instaladores e binários compactados; não conta como suspeita sem outros indicadores independentes.', { sections });
  }

  const injection = [/\bVirtualAllocEx\b/i, /\bWriteProcessMemory\b/i, /\b(CreateRemoteThread|NtCreateThreadEx|QueueUserAPC)\b/i].filter(has).length;
  if (injection >= 3) add('process-injection-api-combination', 'suspicious', 'medium', 'Combinação de APIs de injeção de processo', 'O arquivo contém nomes de APIs associados a escrita e execução em outro processo; a presença textual não comprova uso.', { indicators: ['VirtualAllocEx', 'WriteProcessMemory', 'CreateRemoteThread/NtCreateThreadEx/QueueUserAPC'] });

  const encryption = /\b(BCryptEncrypt|CryptEncrypt)\b/i.test(text);
  const fileOps = [/\bDeleteFileW\b/i, /\bMoveFileExW\b/i, /\bSetFileAttributesW\b/i, /\bFindFirstFileW\b/i].filter(has).length;
  if (encryption && fileOps >= 2) add('bulk-file-encryption-api-combination', 'suspicious', 'medium', 'Combinação de criptografia e operações em lote de arquivos', 'A combinação pode aparecer em ransomware, ferramentas de backup ou software legítimo; exige triagem humana.', { crypto_api: true, file_operation_indicators: fileOps });

  const encodedPowerShell = scriptLike && /\b(powershell|pwsh)(\.exe)?\b[\s\S]{0,160}-(enc|encodedcommand)\b/i.test(text);
  const downloadExec = scriptLike && /\b(DownloadString|DownloadFile)\b/i.test(text) && /\b(IEX|Invoke-Expression|FromBase64String)\b/i.test(text);
  if (encodedPowerShell) add('encoded-powershell-command', 'suspicious', 'medium', 'Comando PowerShell codificado', 'Foi encontrado um padrão textual de PowerShell com argumento codificado; não foi executado nem decodificado.', { pattern: 'powershell -enc/encodedcommand' });
  if (downloadExec) add('script-download-and-execute-indicators', 'suspicious', 'medium', 'Indicadores de download e execução em script', 'Foram encontradas strings de download e execução dinâmica em conjunto; strings isoladas podem ser benignas.', { indicators: ['DownloadString/DownloadFile', 'IEX/Invoke-Expression/FromBase64String'] });

  const packedMarker = /\b(UPX0|UPX1|VMProtect|Themida)\b/i.exec(text)?.[0];
  if (packedMarker) add('known-packer-marker', 'info', 'info', 'Marcador de empacotador (informativo)', 'Instaladores e aplicativos legítimos também usam empacotadores; este marcador isolado não conta como suspeita.', { marker: packedMarker });

  const high = findings.some(item => item.classification === 'malicious');
  const suspicious = findings.some(item => item.classification === 'suspicious');
  const test = findings.some(item => item.classification === 'test');
  return {
    engine: { name: 'AntiCyberVirus Static Engine', version: ENGINE_VERSION, method: 'hash + regras estáticas locais', coverage: bytes > sample.length ? 'partial_sample' : 'full_file_static' },
    format: pe ? 'PE' : 'unknown',
    size_bytes: bytes,
    sampled_bytes: sample.length,
    findings,
    verdict: high ? 'detected' : suspicious ? 'suspicious' : test ? 'test_signature' : 'no_detection',
    pe: pe ? { section_count: pe.section_count ?? pe.sectionCount, image_bits: pe.image_bits ?? null, sections: pe.sections ?? [], sampled: pe.sampled ?? false } : null,
  };
}

async function inspectFile(file, signatures, signal) {
  abortIfNeeded(signal);
  const before = await lstat(file);
  if (!before.isFile() || before.isSymbolicLink()) throw new Error('O arquivo deixou de ser um arquivo regular durante a varredura.');
  const identity = await hashFile(file, signal);
  const handle = await open(file, 'r');
  let sample;
  try {
    const stat = await handle.stat();
    if (!stat.isFile()) throw new Error('Não é um arquivo regular.');
    const length = Math.min(stat.size, SAMPLE_LIMIT);
    sample = Buffer.alloc(length);
    if (length) await handle.read(sample, 0, length, 0);
  } finally { await handle.close(); }
  abortIfNeeded(signal);
  const signature = signatures.get(identity.sha256) ?? null;
  return {
    path: file,
    sha256: identity.sha256,
    bytes: identity.bytes,
    own_engine: analyzeContent(sample, identity.bytes, signature, file),
    local_signature: signature,
  };
}

function findDefender() {
  const roots = [
    process.env.ProgramData ? path.join(process.env.ProgramData, 'Microsoft', 'Windows Defender', 'Platform') : null,
    process.env.ProgramFiles ? path.join(process.env.ProgramFiles, 'Windows Defender') : null,
  ].filter(Boolean);
  for (const root of roots) {
    try {
      const entries = readdirSync(root, { withFileTypes: true }).filter(entry => entry.isDirectory()).sort((a, b) => b.name.localeCompare(a.name, undefined, { numeric: true }));
      for (const entry of entries) {
        const candidate = path.join(root, entry.name, 'MpCmdRun.exe');
        if (existsSync(candidate)) return candidate;
      }
      const fallback = path.join(root, 'MpCmdRun.exe');
      if (existsSync(fallback)) return fallback;
    } catch { /* Defender indisponível ou caminho inacessível. */ }
  }
  return null;
}

function runChild(executable, args, { timeout, maxBuffer, signal }) {
  return new Promise(resolve => {
    execFile(executable, args, { encoding: 'utf8', windowsHide: true, timeout, maxBuffer, ...(signal ? { signal } : {}) }, (error, stdout = '', stderr = '') => {
      resolve({ code: error ? (Number.isInteger(error.code) ? error.code : 1) : 0, error, stdout, stderr });
    });
  });
}

export async function runDefender(target, { signal, onProgress } = {}) {
  const executable = findDefender();
  if (!executable) return { status: 'unavailable', message: 'MpCmdRun.exe não encontrado.' };
  const scanStartedAt = new Date();
  const computer = target === COMPUTER_SCOPE;
  const targets = computer ? [null] : scanPaths(target);
  const outputs = [];
  let exitCode = 0;
  for (const scanPath of targets) {
    const args = computer ? ['-Scan', '-ScanType', '2', '-DisableRemediation'] : ['-Scan', '-ScanType', '3', '-File', scanPath, '-DisableRemediation'];
    onProgress?.({ stage: 'microsoft-defender', current_path: scanPath || 'Analisando os discos com o Microsoft Defender…' });
    const result = await runChild(executable, args, { timeout: 4 * 60 * 60 * 1000, maxBuffer: 16 * 1024 * 1024, signal });
    if (result.error?.name === 'AbortError') return { status: 'cancelled' };
    if (result.error?.killed || result.error?.code === 'ETIMEDOUT') return { status: 'scan_error', message: 'O Microsoft Defender atingiu o limite de tempo.' };
    outputs.push(`${result.stdout}${result.stderr}`.slice(0, 12000));
    if (result.code === 2) exitCode = 2;
    else if (result.code !== 0) return { status: 'scan_error', exit_code: result.code, output: outputs.join('\n').slice(0, 12000), remediation: 'disabled' };
  }
  const findings = exitCode === 2 ? getDefenderFindings(scanStartedAt) : [];
  return { status: exitCode === 0 ? 'completed' : findings.length ? 'detection' : 'possible_detection_or_error', exit_code: exitCode, findings, output: outputs.join('\n').slice(0, 12000), remediation: 'disabled' };
}

function getDefenderFindings(since) {
  if (process.platform !== 'win32') return [];
  const cutoff = since.toISOString();
  const script = String.raw`
$ErrorActionPreference = 'SilentlyContinue'
$cutoff = [DateTime]::Parse('${cutoff}').ToUniversalTime()
$items = foreach ($detection in (Get-MpThreatDetection | Where-Object { $_.InitialDetectionTime -and $_.InitialDetectionTime.ToUniversalTime() -ge $cutoff })) {
  foreach ($resource in $detection.Resources) {
    $value = [string]$resource
    if ($value -match '^file:_([^|]+)') { [pscustomobject]@{ path=$Matches[1]; threatId=[string]$detection.ThreatID; detectedAt=$detection.InitialDetectionTime.ToUniversalTime().ToString('o') } }
  }
}
$items | ConvertTo-Json -Compress -Depth 3
`;
  const result = spawnSync('powershell.exe', ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', script], { encoding: 'utf8', windowsHide: true, timeout: 20000, maxBuffer: 2 * 1024 * 1024 });
  if (result.status !== 0 || !result.stdout.trim()) return [];
  try { const parsed = JSON.parse(result.stdout.trim()); return (Array.isArray(parsed) ? parsed : [parsed]).filter(item => item.path && path.isAbsolute(item.path)); }
  catch { return []; }
}

function findClamAV() {
  const name = process.platform === 'win32' ? 'clamscan.exe' : 'clamscan';
  const roots = [process.env.ANTICYBERVIRUS_CLAMAV_ROOT, ...(process.env.PATH ?? '').split(path.delimiter)].filter(Boolean);
  for (const directory of roots) {
    if (!directory || !path.isAbsolute(directory)) continue;
    const candidate = path.join(directory, name);
    if (existsSync(candidate)) return candidate;
    if (directory === process.env.ANTICYBERVIRUS_CLAMAV_ROOT) {
      try {
        for (const entry of readdirSync(directory, { withFileTypes: true })) {
          if (!entry.isDirectory()) continue;
          const nested = path.join(directory, entry.name, name);
          if (existsSync(nested)) return nested;
        }
      } catch { /* ClamAV ainda não foi extraído para o perfil. */ }
    }
  }
  return null;
}

function clamDatabaseDirectory() {
  return process.env.ANTICYBERVIRUS_CLAMAV_DB
    || path.join(process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local'), 'AntiCyberVirus', 'ClamAV', 'database');
}

async function ensureClamAVDatabase(executable, signal) {
  const database = clamDatabaseDirectory();
  await mkdir(database, { recursive: true });
  const config = path.join(path.dirname(database), 'freshclam.conf');
  const databaseConfigPath = database.split(path.sep).join('/');
  await writeFile(config, `DatabaseDirectory "${databaseConfigPath}"\nDatabaseMirror database.clamav.net\nConnectTimeout 30\nReceiveTimeout 120\nChecks 24\n`, 'utf8');
  const files = (await readdir(database)).filter(name => /\.(?:cvd|cld)$/i.test(name));
  const stale = !files.length || await Promise.all(files.map(async name => {
    try { return Date.now() - (await stat(path.join(database, name))).mtimeMs > 24 * 60 * 60 * 1000; }
    catch { return true; }
  })).then(values => values.some(Boolean));
  if (!stale) return { database, updated: false };
  const freshclam = path.join(path.dirname(executable), 'freshclam.exe');
  if (!existsSync(freshclam)) throw new Error('freshclam.exe não foi encontrado no pacote ClamAV.');
  const update = await runChild(freshclam, [`--config-file=${config}`], { timeout: 15 * 60 * 1000, maxBuffer: 4 * 1024 * 1024, signal });
  if (update.error?.name === 'AbortError') throw update.error;
  if (update.code !== 0) throw new Error(`Não foi possível atualizar as definições do ClamAV: ${(update.stderr || update.stdout).slice(-1200) || `código ${update.code}`}`);
  return { database, updated: true };
}

export async function runClamAV(target, { signal, onProgress } = {}) {
  const executable = findClamAV();
  if (!executable) return { status: 'unavailable_or_error', message: 'ClamAV não foi encontrado.' };
  let databaseState;
  try { databaseState = await ensureClamAVDatabase(executable, signal); }
  catch (error) {
    if (error.name === 'AbortError') return { status: 'cancelled' };
    return { status: 'scan_error', message: error.message };
  }
  const targets = scanPaths(target);
  const outputs = [];
  let detected = false;
  for (const scanPath of targets) {
    onProgress?.({ stage: 'clamav', current_path: scanPath });
    const result = await runChild(executable, ['--database', databaseState.database, '--recursive', '--infected', '--no-summary', scanPath], { timeout: 4 * 60 * 60 * 1000, maxBuffer: 16 * 1024 * 1024, signal });
    if (result.error?.name === 'AbortError') return { status: 'cancelled' };
    if (result.error?.killed || result.error?.code === 'ETIMEDOUT') return { status: 'scan_error', message: 'O ClamAV atingiu o limite de tempo.' };
    outputs.push(...result.stdout.split(/\r?\n/).filter(Boolean).slice(0, 100 - outputs.length));
    if (result.code === 1) detected = true;
    else if (result.code !== 0) return { status: 'scan_error', exit_code: result.code, stderr: result.stderr.slice(0, 2000), output: outputs };
  }
  if (detected) return { status: 'detection', database_updated: databaseState.updated, findings: outputs.filter(line => /\bFOUND\s*$/.test(line)), output: outputs };
  return { status: 'no_detection', database_updated: databaseState.updated, findings: [], output: outputs };
}

export async function scanTarget(target, { defender = false, clamav = false, signal, onProgress } = {}) {
  const computer = target === COMPUTER_SCOPE;
  const quick = target === QUICK_SCAN_SCOPE;
  const resolved = computer ? 'Este computador' : quick ? 'Análise rápida · pastas e extensões prioritárias' : path.resolve(target);
  const signatures = await loadSignatures();
  const records = [];
  const progress = { files_scanned: 0, files_discovered: 0, errors_count: 0, errors: [], roots: [], current_path: '', limit_reached: false };
  const counts = { detected: 0, suspicious: 0, test_signature: 0, partial_sample: 0 };
  let lastProgressAt = 0;
  let cancelled = false;
  try {
    const files = [];
    progress.stage = 'discovery';
    for await (const file of walkFiles(target, progress, signal)) {
      files.push(file);
      if (files.length % 500 === 0) onProgress?.({ ...progress, files_scanned: 0, stage: 'discovery' });
    }
    progress.files_discovered = files.length;
    progress.stage = 'scan';
    onProgress?.({ ...progress, stage: 'scan' });
    let nextFileIndex = 0;
    const worker = async () => {
      while (nextFileIndex < files.length) {
        try { abortIfNeeded(signal); } catch (error) { if (error.name === 'AbortError') { cancelled = true; return; } throw error; }
        const file = files[nextFileIndex++];
        progress.current_path = file;
        try {
          const record = await inspectFile(file, signatures, signal);
          progress.files_scanned++;
          const verdict = record.own_engine.verdict;
          record.detections = verdict === 'detected' ? ['AntiCyberVirus · assinatura local']
            : verdict === 'test_signature' ? ['Assinatura de teste EICAR']
              : verdict === 'suspicious' ? ['AntiCyberVirus · heurística (suspeita)'] : [];
          if (record.own_engine.coverage !== 'full_file_static') counts.partial_sample++;
          if (verdict === 'detected') counts.detected++;
          if (verdict === 'suspicious') counts.suspicious++;
          if (verdict === 'test_signature') counts.test_signature++;
          const noteworthy = verdict !== 'no_detection' || records.length < (computer || quick ? 0 : 100);
          if (noteworthy && records.length < MAX_FINDINGS_IN_REPORT) records.push(record);
        } catch (error) {
          if (error.name === 'AbortError') { cancelled = true; return; }
          progress.errors_count++;
          if (progress.errors.length < 100) progress.errors.push({ path: file, message: error.message });
        }
        const now = Date.now();
        if (progress.files_scanned % 10 === 0 || now - lastProgressAt > 300) {
          onProgress?.({ ...progress, findings_reported: records.length });
          lastProgressAt = now;
        }
      }
    };
    await Promise.all(Array.from({ length: Math.min(SCAN_CONCURRENCY, files.length) }, () => worker()));
  } catch (error) {
    if (error.name !== 'AbortError') throw error;
    cancelled = true;
  }
  onProgress?.({ ...progress, findings_reported: records.length, done: true, cancelled });
  let externalDefender = null;
  let externalClamav = null;
  if (defender && !cancelled) externalDefender = await runDefender(computer ? COMPUTER_SCOPE : target, { signal, onProgress });
  if (clamav && !cancelled) externalClamav = await runClamAV(computer ? COMPUTER_SCOPE : target, { signal, onProgress });
  if (externalDefender?.status === 'cancelled' || externalClamav?.status === 'cancelled') cancelled = true;
  for (const item of externalDefender?.findings ?? []) {
    const absoluteFile = path.resolve(item.path);
    if (records.some(record => record.path === absoluteFile)) {
      const existing = records.find(record => record.path === absoluteFile);
      existing.detections = [...new Set([...(existing.detections ?? []), 'Microsoft Defender'])];
      continue;
    }
    try {
      const identity = await hashFile(absoluteFile);
      records.push({ path: absoluteFile, sha256: identity.sha256, bytes: identity.bytes, detections: ['Microsoft Defender'], local_signature: { label: 'Microsoft Defender · ameaça ' + item.threatId }, own_engine: { verdict: 'no_detection', coverage: 'full_file_static' } });
    } catch { /* A origem mudou ou não está acessível; não a ofereça para quarentena. */ }
  }
  for (const line of externalClamav?.findings ?? []) {
    const separator = line.lastIndexOf(': ');
    const file = separator > 0 ? line.slice(0, separator) : '';
    const label = separator > 0 ? line.slice(separator + 2) : '';
    if (!label.endsWith(' FOUND') || !path.isAbsolute(file)) continue;
    const absoluteFile = path.resolve(file);
    const existing = records.find(record => record.path === absoluteFile);
    if (existing) { existing.detections = [...new Set([...(existing.detections ?? []), 'ClamAV'])]; continue; }
    try {
      const identity = await hashFile(absoluteFile);
      records.push({ path: absoluteFile, sha256: identity.sha256, bytes: identity.bytes, detections: ['ClamAV'], local_signature: { label: label.slice(0, -6).trim() }, own_engine: { verdict: 'no_detection', coverage: 'full_file_static' } });
    } catch { /* A origem mudou ou não está acessível; não a ofereça para quarentena. */ }
  }
  const engineHits = counts.detected > 0;
  const suspicious = counts.suspicious > 0;
  const testSignature = counts.test_signature > 0;
  const clamHit = externalClamav?.status === 'detection';
  const defenderHit = externalDefender?.status === 'detection';
  const partial = cancelled || progress.errors_count > 0 || progress.limit_reached || counts.partial_sample > 0
    || ['unavailable_or_error', 'scan_error'].includes(externalClamav?.status)
    || ['unavailable', 'scan_error', 'possible_detection_or_error'].includes(externalDefender?.status);
  const result = engineHits || clamHit || defenderHit ? 'detection' : suspicious ? 'suspicious' : testSignature ? 'test_signature' : partial ? 'partial' : 'no_detection';
  return {
    product: 'AntiCyberVirus', version: VERSION, target: resolved, scope: computer ? 'fixed-local-drives' : quick ? 'quick-priority-locations' : 'selected-path', roots: progress.roots, files_scanned: progress.files_scanned, files_discovered: progress.files_discovered, files_omitted_from_details: Math.max(0, progress.files_scanned - records.length), access_errors: progress.errors_count, error_samples: progress.errors, cancelled, limit_reached: progress.limit_reached, findings_count: { ...counts, clamav: externalClamav?.findings?.length ?? 0, defender: externalDefender?.findings?.length ?? 0 }, result, files: records,
    own_engine: { name: 'AntiCyberVirus Static Engine', version: ENGINE_VERSION, signatures: signatures.size, behavior: 'somente leitura; não executa nem remedia arquivos', limitations: ['heurísticas podem gerar falsos positivos', 'sem telemetria ou proteção em tempo real', 'análise heurística limitada ao trecho inicial de 16 MiB por arquivo', 'banco de assinaturas de exemplo não é uma base de malware de produção'] },
    defender: externalDefender, clamav: externalClamav,
    privacy: { files_modified: false, file_content_uploaded: false },
  };
}

export async function status() {
  let defender = { available: false, reason: 'Disponível somente no Windows.' };
  if (process.platform === 'win32') {
    try {
      const { stdout } = await import('node:child_process').then(({ execFile }) => new Promise((resolve, reject) => execFile('powershell.exe', ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', 'Get-MpComputerStatus | Select-Object AMRunningMode,AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureVersion,AntivirusSignatureLastUpdated | ConvertTo-Json -Compress'], { windowsHide: true, timeout: 12000, maxBuffer: 256 * 1024 }, (error, stdout) => error ? reject(error) : resolve({ stdout }))));
      defender = { available: true, ...JSON.parse(stdout.trim()) };
    } catch { defender = { available: false, reason: 'Status do Microsoft Defender indisponível nesta sessão.' }; }
  }
  const clamav = Boolean(findClamAV());
  const database = clamDatabaseDirectory();
  const databaseReady = existsSync(database) && readdirSync(database).some(name => /\.(?:cvd|cld)$/i.test(name));
  return { product: 'AntiCyberVirus', version: VERSION, ownEngine: { name: 'AntiCyberVirus Static Engine', version: ENGINE_VERSION, active: true, mode: 'SHA-256 + assinaturas e heurísticas estáticas locais, leitura somente' }, defender, clamav: { available: clamav, databaseReady, note: clamav ? databaseReady ? 'ClamAV oficial incluído · definições locais disponíveis.' : 'ClamAV oficial incluído · definições serão baixadas na primeira análise.' : 'ClamAV indisponível.' } };
}
