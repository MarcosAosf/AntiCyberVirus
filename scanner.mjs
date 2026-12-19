import { residentEngine } from './resident-engine.mjs';
import { findClamAV, clamAVManager } from './clamav.mjs';
import { quarantinePaths, inheritQuarantinePermissions, prepareQuarantine, readQuarantineMetadata, writeQuarantineMetadata } from './quarantine-integrity.mjs';
import { StaticAnalysisCache } from './scan-cache.mjs';
import { createHash, randomUUID } from 'node:crypto';
import { constants as fsConstants, createReadStream, existsSync, lstatSync, readdirSync } from 'node:fs';
import { copyFile, lstat, mkdir, open, readFile, readdir, rename, stat, unlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { execFile, spawnSync } from 'node:child_process';
import { getAsset, isSea } from 'node:sea';

export const VERSION = '0.14.0';
export const ENGINE_VERSION = '0.3.0';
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

let quarantineQueue = Promise.resolve();
function serializeQuarantine(action) { const operation = quarantineQueue.then(action); quarantineQueue = operation.catch(() => {}); return operation; }
export function quarantineFinding(file, expectedSha256, source = 'AntiCyberVirus') {
  return serializeQuarantine(async () => {
    const originalPath = path.resolve(file);
    const before = await lstat(originalPath);
    if (!before.isFile() || before.isSymbolicLink()) throw new Error('O item não é um arquivo regular.');
    const identity = await hashFile(originalPath);
    if (identity.sha256 !== expectedSha256) throw new Error('O arquivo mudou desde a análise. Analise novamente.');
    const directory = quarantineDirectory();
    const relative = path.relative(directory, originalPath);
    if (!relative || (!relative.startsWith('..') && !path.isAbsolute(relative))) throw new Error('O arquivo já está dentro da quarentena.');
    await prepareQuarantine(directory);
    const id = randomUUID(); const paths = quarantinePaths(directory, id);
    const metadata = { version: 2, id, originalPath, sha256: identity.sha256, bytes: identity.bytes, source, quarantinedAt: new Date().toISOString(), state: 'prepared' };
    await writeQuarantineMetadata(directory, metadata, true);
    try { await moveVerified(originalPath, paths.blob, identity.sha256, identity.bytes, before.mtimeMs, () => inheritQuarantinePermissions(paths.blob)); }
    catch (error) { if (!existsSync(paths.blob)) await unlink(paths.metadata).catch(() => {}); throw error; }
    try { await writeQuarantineMetadata(directory, { ...metadata, state: 'quarantined' }); }
    catch { return { id, originalPath, quarantined: true, quarantinedAt: metadata.quarantinedAt, warning: 'Arquivo preservado com registro de recuperação pendente.' }; }
    return { id, originalPath, quarantined: true, quarantinedAt: metadata.quarantinedAt };
  });
}

async function moveVerified(source, destination, expectedSha256, expectedBytes, expectedMtime, afterCopy) {
  const before = await lstat(source);
  if (!before.isFile() || before.isSymbolicLink() || before.size !== expectedBytes || (expectedMtime !== undefined && before.mtimeMs !== expectedMtime)) {
    throw new Error('O arquivo mudou durante a operação; a transferência foi recusada.');
  }
  await copyFile(source, destination, fsConstants.COPYFILE_EXCL);
  try {
    if ((await hashFile(destination)).sha256 !== expectedSha256) throw new Error('A cópia não corresponde ao arquivo analisado.');
    const after = await lstat(source);
    if (after.size !== before.size || after.mtimeMs !== before.mtimeMs || (await hashFile(source)).sha256 !== expectedSha256) {
      throw new Error('O arquivo mudou durante a operação; a transferência foi recusada.');
    }
    if (afterCopy) await afterCopy();
    const durable = await open(destination, 'r+'); try { await durable.sync(); } finally { await durable.close(); }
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
    if (!entry.isFile() || !entry.name.endsWith('.json')) continue;
    const id = entry.name.slice(0, -5);
    try {
      const record = await readQuarantineMetadata(directory, id);
      records.push({ id, originalPath: record.originalPath, sha256: record.sha256, bytes: record.bytes, source: record.source, quarantinedAt: record.quarantinedAt, present: existsSync(record.quarantinedPath), state: record.state || 'legacy', legacy: Boolean(record.legacy) });
    } catch { records.push({ id, source: 'Registro requer revisão', originalPath: 'Metadados inválidos ou alterados. Os arquivos foram preservados.', quarantinedAt: '', present: false, integrityError: true }); }
  }
  return records.sort((a, b) => b.quarantinedAt.localeCompare(a.quarantinedAt));
}

export function restoreQuarantined(id, legacyDestination) {
  return serializeQuarantine(async () => {
    const directory = quarantineDirectory();
    const metadata = await readQuarantineMetadata(directory, id);
    if (metadata.legacy && (!legacyDestination || !path.isAbsolute(legacyDestination))) throw new Error('Item de formato antigo. Escolha explicitamente onde restaurar o arquivo.');
    const destination = metadata.legacy ? path.resolve(legacyDestination) : metadata.originalPath;
    if (path.relative(directory, destination) === '' || (!path.relative(directory, destination).startsWith('..') && !path.isAbsolute(path.relative(directory, destination)))) throw new Error('Escolha um destino fora da quarentena.');
    const paths = quarantinePaths(directory, id);
    const item = await lstat(paths.blob);
    if (!item.isFile() || item.isSymbolicLink()) throw new Error('A amostra não é um arquivo regular.');
    if ((await hashFile(paths.blob)).sha256 !== metadata.sha256) throw new Error('A amostra foi alterada. Restauração recusada.');
    if (existsSync(destination)) throw new Error('O destino já existe. Nenhum arquivo será sobrescrito.');
    await mkdir(path.dirname(destination), { recursive: true });
    let parent = path.dirname(destination);
    while (true) { if ((await lstat(parent)).isSymbolicLink()) throw new Error('O destino contém um link. Escolha outra pasta.'); const next = path.dirname(parent); if (next === parent) break; parent = next; }
    if (!metadata.legacy) await writeQuarantineMetadata(directory, { ...metadata, state: 'restoring' });
    await moveVerified(paths.blob, destination, metadata.sha256, metadata.bytes);
    await unlink(paths.metadata);
    return { restored: true, id, originalPath: destination, previousPath: metadata.originalPath, sha256: metadata.sha256, bytes: metadata.bytes, source: metadata.source };
  });
}

export { cleanupRoots, scanCleanupCandidates, trashCleanupCandidate } from './optimization.mjs';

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
  const raw = await assetText('signatures.json', './signatures.json');
  const parsed = JSON.parse(raw);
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
  signatures.fingerprint = createHash('sha256').update(raw).digest('hex');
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
  if (pe && !pe.malformed && injection >= 3) add('process-injection-api-combination', 'suspicious', 'medium', 'Combinação de APIs de injeção de processo', 'O arquivo contém nomes de APIs associados a escrita e execução em outro processo; a presença textual não comprova uso.', { indicators: ['VirtualAllocEx', 'WriteProcessMemory', 'CreateRemoteThread/NtCreateThreadEx/QueueUserAPC'] });

  const encryption = /\b(BCryptEncrypt|CryptEncrypt)\b/i.test(text);
  const fileOps = [/\bDeleteFileW\b/i, /\bMoveFileExW\b/i, /\bSetFileAttributesW\b/i, /\bFindFirstFileW\b/i].filter(has).length;
  if (pe && !pe.malformed && encryption && fileOps >= 2) add('bulk-file-encryption-api-combination', 'suspicious', 'medium', 'Combinação de criptografia e operações em lote de arquivos', 'A combinação pode aparecer em ransomware, ferramentas de backup ou software legítimo; exige triagem humana.', { crypto_api: true, file_operation_indicators: fileOps });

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

async function inspectFile(file, signatures, signal, cache) {
  abortIfNeeded(signal);
  const before = await lstat(file);
  if (!before.isFile() || before.isSymbolicLink()) throw new Error('O arquivo deixou de ser um arquivo regular durante a varredura.');
  const identity = await hashFile(file, signal);
  const afterHash = await lstat(file);
  if (before.size !== afterHash.size || before.mtimeMs !== afterHash.mtimeMs || before.ctimeMs !== afterHash.ctimeMs || before.ino !== afterHash.ino) throw new Error('O arquivo mudou durante a leitura.');
  const cacheKey = ENGINE_VERSION + ':' + signatures.fingerprint + ':' + path.extname(file).toLowerCase() + ':' + identity.sha256;
  const cached = cache?.get(cacheKey);
  if (cached) return { path: file, sha256: identity.sha256, bytes: identity.bytes, own_engine: cached, local_signature: signatures.get(identity.sha256) ?? null, static_cache_hit: true };
  const handle = await open(file, 'r');
  let sample;
  try {
    const stat = await handle.stat();
    if (!stat.isFile()) throw new Error('Não é um arquivo regular.');
    const length = Math.min(stat.size, SAMPLE_LIMIT);
    sample = Buffer.alloc(length);
    let offset = 0;
    while (offset < length) { const read = await handle.read(sample, offset, length - offset, offset); if (!read.bytesRead) throw new Error('Leitura incompleta.'); offset += read.bytesRead; }
  } finally { await handle.close(); }
  abortIfNeeded(signal);
  const after = await lstat(file);
  if (after.size !== before.size || after.mtimeMs !== before.mtimeMs || after.ctimeMs !== before.ctimeMs || after.ino !== before.ino) throw new Error('O arquivo mudou durante a análise.');
  const signature = signatures.get(identity.sha256) ?? null;
  const analysis = analyzeContent(sample, identity.bytes, signature, file);
  cache?.put(cacheKey, analysis);
  return {
    path: file,
    sha256: identity.sha256,
    bytes: identity.bytes,
    own_engine: analysis,
    static_cache_hit: false,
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

export async function runResidentClamAV(identities, executable, databaseState, { signal, onProgress, engine = residentEngine } = {}) {
  const runtime = path.dirname(executable), database = databaseState.database;
  onProgress?.({ stage: 'clamav-loading', current_path: 'Preparando motor persistente…' });
  if (identities.size) await engine.ensure(runtime, database, signal);
  const findings = [], verified = [], warnings = []; let processed = 0, scanned = 0, errors = 0, partial = 0, findingsTotal = 0, warningsTotal = 0, cancelled = false;
  const warn = text => { warningsTotal++; if (warnings.length < 100) warnings.push(text); };
  for (const [file, expectedSha256] of identities) {
    if (signal?.aborted) { cancelled = true; break; }
    onProgress?.({ stage: 'clamav', current_path: file, engine_files_total: identities.size, engine_files_scanned: processed });
    try {
      const result = await engine.scan(file, { runtime, database, signal, expectedSha256 });
      if (result.status === 'scan_error') { errors++; warn(file + ': ' + (result.error || 'Falha de leitura.')); }
      else if (result.status === 'partial') { partial++; warn(file + ': ' + result.label); }
      else {
        scanned++;
        if (result.status === 'detection') {
          findingsTotal++;
          if (findings.length < MAX_FINDINGS_IN_REPORT) { findings.push(file + ': ' + result.label + ' FOUND'); verified.push({ path: file, label: result.label, sha256: result.sha256, bytes: result.bytes }); }
        }
      }
    } catch (error) {
      if (error.name === 'AbortError') { cancelled = true; break; }
      if (error.code === 'SCAN_LIMIT' || error.code === 'SCAN_CHANGED') { warn(file + ': ' + error.message); if (error.code === 'SCAN_CHANGED') errors++; else partial++; processed++; continue; }
      errors++; processed++; warn('Motor persistente interrompido: ' + error.message); break;
    }
    processed++;
  }
  onProgress?.({ stage: 'clamav', engine_files_total: identities.size, engine_files_scanned: processed });
  return { status: findingsTotal ? 'detection' : cancelled ? 'cancelled' : errors ? 'scan_error' : partial ? 'partial' : 'no_detection', mode: 'resident-library', files_scanned: scanned, files_processed: processed, files_requested: identities.size, files_partial: partial, files_errors: errors, files_unprocessed: identities.size - processed, findings_total: findingsTotal, findings_omitted: findingsTotal - findings.length, findings, verified_findings: verified, coverage_warnings: warnings, coverage_warnings_total: warningsTotal, coverage_warnings_omitted: warningsTotal - warnings.length, definitions_fresh: databaseState.fresh, warning: databaseState.warning, database_updated: databaseState.updated, cancelled, engine: engine.status() };
}

export async function runClamAV(target, { signal, onProgress, identities } = {}) {
  const executable = findClamAV();
  if (!executable) return { status: 'unavailable_or_error', message: 'ClamAV não foi encontrado.' };
  const allowLegacy = process.platform !== 'win32' || process.env.ANTICYBERVIRUS_ALLOW_LEGACY_CLAMSCAN === '1';
  const useResident = identities && process.env.ANTICYBERVIRUS_DISABLE_NATIVE_ENGINE !== '1' && residentEngine.status().available;
  if (!useResident && !allowLegacy) return { status: 'unavailable_or_error', message: 'O worker protegido do ClamAV não está preparado. Execute npm run build:native no desenvolvimento ou repare o aplicativo instalado.' };
  let databaseState;
  try { onProgress?.({ stage: 'clamav-update', current_path: 'Verificando definições oficiais…' }); databaseState = await clamAVManager.ensure(signal); }
  catch (error) {
    if (error.name === 'AbortError') return { status: 'cancelled' };
    return { status: 'scan_error', message: error.message };
  }
  let residentFailure;
  if (useResident) {
    try { return await runResidentClamAV(identities, executable, databaseState, { signal, onProgress }); }
    catch (error) {
      if (error.name === 'AbortError') return { status: 'cancelled' };
      if (!allowLegacy) return { status: 'scan_error', message: 'O motor persistente não ficou disponível: ' + error.message, coverage_warnings: ['A análise não foi transferida automaticamente para um processo sem os limites exigidos.'] };
      residentFailure = 'Motor persistente indisponível; usando clamscan: ' + error.message;
    }
  }
  const targets = scanPaths(target);
  const outputs = [], findings = [], coverageWarnings = [];
  if (residentFailure) coverageWarnings.push(residentFailure);
  let filesScanned = 0, findingsTotal = 0, cancelled = false, hasErrors = false;
  for (const scanPath of targets) {
    onProgress?.({ stage: 'clamav', current_path: scanPath });
    const result = await runChild(executable, ['--database', databaseState.database, '--recursive', '--infected', '--follow-dir-symlinks=0', '--follow-file-symlinks=0', '--alert-exceeds-max=yes', '--max-scantime=120000', '--max-scansize=256M', '--max-filesize=100M', '--max-recursion=16', '--max-files=10000', scanPath], { timeout: 4 * 60 * 60 * 1000, maxBuffer: 16 * 1024 * 1024, signal });
    if (result.error?.name === 'AbortError') { cancelled = true; break; }
    const lines = result.stdout.split(/\r?\n/).filter(Boolean);
    for (const line of lines) {
      const count = line.match(/^Scanned files:\s*(\d+)/); if (count) filesScanned += Number(count[1]);
      if (/\bFOUND\s*$/.test(line)) {
        if (/Heuristics\.Limits\.Exceeded/.test(line)) { if (coverageWarnings.length < 100) coverageWarnings.push(line); }
        else { findingsTotal++; if (findings.length < MAX_FINDINGS_IN_REPORT) findings.push(line); }
      }
    }
    outputs.push(...lines.slice(0, Math.max(0, 100 - outputs.length)));
    if (![0, 1].includes(result.code) || (result.error && typeof result.error.code !== 'number')) {
      hasErrors = true;
      if (coverageWarnings.length < 100) coverageWarnings.push('Erro na análise ClamAV: ' + (result.error?.killed ? 'limite de tempo' : result.stderr || result.error?.message || 'código ' + result.code).slice(-1200));
    }
  }
  if (findingsTotal > findings.length) coverageWarnings.push('Relatório de achados limitado a ' + MAX_FINDINGS_IN_REPORT + ' entradas.');
  const state = { mode: 'command-line', files_scanned: filesScanned, findings_total: findingsTotal, findings, output: outputs, coverage_warnings: coverageWarnings, definitions_fresh: databaseState.fresh, warning: databaseState.warning, database_updated: databaseState.updated, limits: { fileMiB: 100, containerMiB: 256, recursion: 16, containerFiles: 10000, fileTimeMs: 120000 }, cancelled };
  return { ...state, status: findingsTotal ? 'detection' : cancelled ? 'cancelled' : hasErrors ? 'scan_error' : 'no_detection' };

}

export async function scanTarget(target, { defender = false, clamav = false, signal, onProgress, incremental = true, cacheDirectory } = {}) {
  const computer = target === COMPUTER_SCOPE;
  const quick = target === QUICK_SCAN_SCOPE;
  const resolved = computer ? 'Este computador' : quick ? 'Análise rápida · pastas e extensões prioritárias' : path.resolve(target);
  const signatures = await loadSignatures();
  const cache = incremental ? await new StaticAnalysisCache(cacheDirectory).load() : null;
  let cacheHits = 0;
  const records = [];
  const identities = new Map();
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
          const record = await inspectFile(file, signatures, signal, cache);
          progress.files_scanned++;
          identities.set(file, record.sha256);
          if (record.static_cache_hit) cacheHits++;
          const verdict = record.own_engine.verdict;
          record.detections = verdict === 'detected' ? ['AntiCyberVirus · assinatura local']
            : verdict === 'test_signature' ? ['Assinatura de teste EICAR']
              : verdict === 'suspicious' ? ['AntiCyberVirus · heurística (suspeita)'] : [];
          if (record.own_engine.engine.coverage !== 'full_file_static') counts.partial_sample++;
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
  onProgress?.({ ...progress, findings_reported: records.length, done: false, cancelled });
  let externalDefender = null;
  let externalClamav = null;
  if (defender && !cancelled) externalDefender = await runDefender(computer ? COMPUTER_SCOPE : target, { signal, onProgress });
  if (clamav && !cancelled) externalClamav = await runClamAV(computer ? COMPUTER_SCOPE : target, { signal, onProgress, identities });
  if (externalDefender?.status === 'cancelled' || externalClamav?.status === 'cancelled' || externalClamav?.cancelled) cancelled = true;
  for (const item of externalDefender?.findings ?? []) {
    const absoluteFile = path.resolve(item.path);
    if (records.some(record => record.path === absoluteFile)) {
      const existing = records.find(record => record.path === absoluteFile);
      existing.detections = [...new Set([...(existing.detections ?? []), 'Microsoft Defender'])];
      continue;
    }
    try {
      const identity = await hashFile(absoluteFile);
      records.push({ path: absoluteFile, sha256: identity.sha256, bytes: identity.bytes, detections: ['Microsoft Defender'], local_signature: { label: 'Microsoft Defender · ameaça ' + item.threatId }, own_engine: { verdict: 'no_detection', findings: [], engine: { coverage: 'external_detection' } } });
    } catch { /* A origem mudou ou não está acessível; não a ofereça para quarentena. */ }
  }
  for (const line of externalClamav?.findings ?? []) {
    const separator = line.lastIndexOf(': ');
    const file = separator > 0 ? line.slice(0, separator) : '';
    const label = separator > 0 ? line.slice(separator + 2) : '';
    if (!label.endsWith(' FOUND') || !path.isAbsolute(file)) continue;
    const absoluteFile = path.resolve(file);
    const confirmed = externalClamav.verified_findings?.find(item => item.path === absoluteFile);
    const actual = confirmed || await hashFile(absoluteFile).catch(() => null);
    if (!actual || !identities.has(absoluteFile) || actual.sha256 !== identities.get(absoluteFile)) {
      externalClamav.coverage_warnings ||= [];
      externalClamav.coverage_warnings.push('Achado sem identidade estável para quarentena: ' + absoluteFile);
      continue;
    }
    const existing = records.find(record => record.path === absoluteFile);
    if (existing) { existing.detections = [...new Set([...(existing.detections ?? []), 'ClamAV'])]; continue; }
    try {
      const identity = actual;
      records.push({ path: absoluteFile, sha256: identity.sha256, bytes: identity.bytes, detections: ['ClamAV'], local_signature: { label: label.slice(0, -6).trim() }, own_engine: { verdict: 'no_detection', findings: [], engine: { coverage: 'external_detection' } } });
    } catch { /* A origem mudou ou não está acessível; não a ofereça para quarentena. */ }
  }
  onProgress?.({ ...progress, done: true, cancelled });
  if (cache) await cache.save().catch(() => {});
  const engineHits = counts.detected > 0;
  const suspicious = counts.suspicious > 0;
  const testSignature = counts.test_signature > 0;
  const clamHit = externalClamav?.status === 'detection';
  const defenderHit = externalDefender?.status === 'detection';
  const partialReasons = [];
  if (cancelled) partialReasons.push('Análise cancelada.');
  if (progress.errors_count) partialReasons.push(progress.errors_count + ' arquivo(s) sem acesso ou alterados durante a leitura.');
  if (progress.limit_reached) partialReasons.push('Limite de arquivos atingido.');
  if (counts.partial_sample) partialReasons.push(counts.partial_sample + ' arquivo(s) com heurística limitada aos primeiros 16 MiB; SHA-256 calculado sobre o conteúdo inteiro.');
  for (const [name, engine] of [['ClamAV', externalClamav], ['Microsoft Defender', externalDefender]]) {
    if (engine && !['no_detection', 'completed', 'detection'].includes(engine.status)) partialReasons.push(name + ': ' + (engine.message || engine.status));
    for (const warning of engine?.coverage_warnings || []) partialReasons.push(name + ': ' + warning);
    if (engine?.coverage_warnings_omitted) partialReasons.push(name + ': mais ' + engine.coverage_warnings_omitted + ' aviso(s) de cobertura omitido(s) dos detalhes.');
    if (engine?.findings_omitted) partialReasons.push(name + ': ' + engine.findings_omitted + ' detecção(ões) além do limite de detalhes; faça análises menores para revisar os arquivos restantes.');
    if (engine?.definitions_fresh === false) partialReasons.push(name + ': definições sem atualização confirmada.');
  }
  const coverage = { full_file_static: Math.max(0, progress.files_scanned - counts.partial_sample), partial_sample: counts.partial_sample, access_errors: progress.errors_count, partial_reasons: partialReasons, engines: { own: 'executed', defender: externalDefender?.status || 'not_executed', clamav: externalClamav?.status || 'not_executed' }, external_files_scanned: { clamav: externalClamav?.files_scanned ?? null, defender: null }, note: 'Sem detecção não comprova ausência de malware. Os motores externos percorrem o alvo separadamente; a contagem principal é do motor estático.' };
  const partial = partialReasons.length > 0 || cancelled || progress.errors_count > 0 || progress.limit_reached || counts.partial_sample > 0
    || ['unavailable_or_error', 'scan_error'].includes(externalClamav?.status)
    || ['unavailable', 'scan_error', 'possible_detection_or_error'].includes(externalDefender?.status);
  const result = engineHits || clamHit || defenderHit ? 'detection' : suspicious ? 'suspicious' : testSignature ? 'test_signature' : partial ? 'partial' : 'no_detection';
  return {
    coverage,
    static_cache: { hits: cacheHits, enabled: incremental, note: 'SHA-256 do arquivo inteiro conferido antes de reutilizar a análise estática.' },
    product: 'AntiCyberVirus', version: VERSION, target: resolved, scope: computer ? 'fixed-local-drives' : quick ? 'quick-priority-locations' : 'selected-path', roots: progress.roots, files_scanned: progress.files_scanned, files_discovered: progress.files_discovered, files_omitted_from_details: Math.max(0, progress.files_scanned - records.length), access_errors: progress.errors_count, error_samples: progress.errors, cancelled, limit_reached: progress.limit_reached, findings_count: { ...counts, clamav: externalClamav?.findings_total ?? externalClamav?.findings?.length ?? 0, defender: externalDefender?.findings?.length ?? 0 }, result, files: records,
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
  const clamav = await clamAVManager.status();
  return { product: 'AntiCyberVirus', version: VERSION, ownEngine: { name: 'AntiCyberVirus Static Engine', version: ENGINE_VERSION, active: true, mode: 'Experimental · SHA-256 e heurísticas · base EICAR de teste' }, defender, clamav };
}
