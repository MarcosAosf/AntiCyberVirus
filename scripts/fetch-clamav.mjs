import { createHash } from 'node:crypto';
import { createReadStream, createWriteStream } from 'node:fs';
import { mkdir, rename, rm, stat } from 'node:fs/promises';
import { pipeline } from 'node:stream/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.dirname(fileURLToPath(import.meta.url));
const destination = path.join(root, '..', 'vendor', 'clamav-1.5.5.win.x64.zip');
const temporary = `${destination}.download`;
const expected = '90169f5e551010bfbd0208b50d9b2fa8988ef396cccbd46b0cc8cae03e22a4a4';
const url = 'https://github.com/Cisco-Talos/clamav/releases/download/clamav-1.5.5/clamav-1.5.5.win.x64.zip';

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
