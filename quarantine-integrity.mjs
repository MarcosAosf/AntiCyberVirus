import { createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { execFile } from 'node:child_process';
import { mkdir, lstat, readFile, writeFile, rename } from 'node:fs/promises';
import path from 'node:path';

const keys = new Map();
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export function quarantinePaths(directory, id) {
  if (typeof id !== 'string' || !uuid.test(id)) throw new Error('Identificador de quarentena inválido.');
  return { blob: path.join(directory, id + '.acv-quarantine'), metadata: path.join(directory, id + '.json') };
}
function child(executable, args, input = '') {
  return new Promise((resolve, reject) => {
    const process = execFile(executable, args, { windowsHide: true, encoding: 'utf8', timeout: 15000, maxBuffer: 256 * 1024 }, (error, stdout) => error ? reject(error) : resolve(stdout.trim()));
    process.stdin.on('error', () => {}); process.stdin.end(input);
  });
}
async function dpapi(value, protect) {
  const script = `[Console]::InputEncoding=[Text.UTF8Encoding]::new(); Add-Type -AssemblyName System.Security; $v=[Convert]::FromBase64String([Console]::In.ReadToEnd()); [Convert]::ToBase64String([Security.Cryptography.ProtectedData]::${protect ? 'Protect' : 'Unprotect'}($v,$null,[Security.Cryptography.DataProtectionScope]::CurrentUser))`;
  const result = await child('powershell.exe', ['-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(script, 'utf16le').toString('base64')], value.toString('base64'));
  return Buffer.from(result, 'base64');
}
async function loadKey(directory) {
  const filename = path.join(directory, process.platform === 'win32' ? 'integrity-key.dpapi' : 'integrity-key');
  try {
    const stored = await readFile(filename);
    const key = process.platform === 'win32' ? await dpapi(stored, false) : stored;
    if (key.length !== 32) throw new Error('Chave inválida.');
    return key;
  } catch (error) {
    if (error.code !== 'ENOENT') throw new Error('Não foi possível abrir a chave da quarentena. Preserve os arquivos e verifique a conta do Windows.');
    const key = randomBytes(32);
    const stored = process.platform === 'win32' ? await dpapi(key, true) : key;
    await writeFile(filename, stored, { flag: 'wx', mode: 0o600 });
    return key;
  }
}
export async function prepareQuarantine(directory) {
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const info = await lstat(directory);
  if (!info.isDirectory() || info.isSymbolicLink()) throw new Error('A quarentena não pode ser um link.');
  if (!keys.has(directory)) {
    const pending = (async () => {
      if (process.platform === 'win32') {
        const identity = await child('whoami.exe', ['/user', '/fo', 'csv', '/nh']);
        const sid = identity.match(/S-\d-(?:\d+-)+\d+/)?.[0];
        if (!sid) throw new Error('Não foi possível identificar a conta para proteger a quarentena.');
        await child('icacls.exe', [directory, '/inheritance:r', '/grant:r', '*' + sid + ':(OI)(CI)F', '*S-1-5-18:(OI)(CI)F']);
      }
      return loadKey(directory);
    })();
    keys.set(directory, pending); pending.catch(() => keys.delete(directory));
  }
  return keys.get(directory);
}
export async function inheritQuarantinePermissions(file) {
  if (process.platform === 'win32') await child('icacls.exe', [file, '/reset']);
}
function signedFields(record) {
  return JSON.stringify({ version: 2, id: record.id, originalPath: record.originalPath, sha256: record.sha256, bytes: record.bytes, source: record.source, quarantinedAt: record.quarantinedAt, state: record.state });
}
export async function writeQuarantineMetadata(directory, record, exclusive = false) {
  const key = await prepareQuarantine(directory);
  const paths = quarantinePaths(directory, record.id);
  const value = { ...record, version: 2, authentication: createHmac('sha256', key).update(signedFields(record)).digest('hex') };
  if (exclusive) return writeFile(paths.metadata, JSON.stringify(value), { flag: 'wx', mode: 0o600 });
  const temporary = paths.metadata + '.' + randomUUID() + '.tmp';
  await writeFile(temporary, JSON.stringify(value), { flag: 'wx', mode: 0o600 });
  await rename(temporary, paths.metadata);
}
export async function readQuarantineMetadata(directory, id) {
  const paths = quarantinePaths(directory, id);
  const record = JSON.parse(await readFile(paths.metadata, 'utf8'));
  if (record.id !== id || !path.isAbsolute(record.originalPath || '') || !/^[a-f0-9]{64}$/.test(record.sha256 || '') || !Number.isSafeInteger(record.bytes) || record.bytes < 0 || !Number.isFinite(Date.parse(record.quarantinedAt))) throw new Error('Metadados da quarentena inválidos.');
  if (record.version === 2) {
    const key = await prepareQuarantine(directory);
    const expected = createHmac('sha256', key).update(signedFields(record)).digest();
    const supplied = Buffer.from(record.authentication || '', 'hex');
    if (supplied.length !== expected.length || !timingSafeEqual(supplied, expected)) throw new Error('Os metadados da quarentena foram alterados. Restauração recusada.');
  } else record.legacy = true;
  return { ...record, quarantinedPath: paths.blob };
}
