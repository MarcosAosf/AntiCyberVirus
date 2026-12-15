import metadata from '../assets/clamav-package.json' with { type: 'json' };
import { createHash } from 'node:crypto';
import { createReadStream, createWriteStream } from 'node:fs';
import { mkdir, rename, rm, stat } from 'node:fs/promises';
import { pipeline } from 'node:stream/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.dirname(fileURLToPath(import.meta.url));
const destination = path.join(root, '..', 'vendor', metadata.archive);
const temporary = `${destination}.download`;
const expected = metadata.sha256;
const url = metadata.url;

await mkdir(path.dirname(destination), { recursive: true });
try {
  await stat(destination);
} catch {
  console.log('Baixando o pacote oficial ClamAV 1.5.5 para Windows x64 (aprox. 215 MB)…');
  const response = await fetch(url, { redirect: 'follow' });
  if (!response.ok || !response.body) throw new Error(`Download do ClamAV falhou (HTTP ${response.status}).`);
  try {
    await pipeline(response.body, createWriteStream(temporary, { flags: 'wx' }));
    await rename(temporary, destination);
  } catch (error) {
    await rm(temporary, { force: true });
    throw error;
  }
}

const digestHash = createHash('sha256');
for await (const chunk of createReadStream(destination)) digestHash.update(chunk);
const digest = digestHash.digest('hex');
if (digest !== expected) {
  await rm(destination, { force: true });
  throw new Error(`SHA-256 inesperado para o pacote ClamAV: ${digest}. O arquivo foi removido.`);
}
console.log('ClamAV oficial verificado por SHA-256.');
