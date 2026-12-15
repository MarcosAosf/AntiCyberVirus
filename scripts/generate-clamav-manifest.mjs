import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { mkdtemp, readdir, readFile, writeFile, rm } from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import metadata from '../assets/clamav-package.json' with { type: 'json' };

const root = fileURLToPath(new URL('..', import.meta.url));
async function hash(file) { const sha = createHash('sha256'); for await (const chunk of createReadStream(file)) sha.update(chunk); return sha.digest('hex'); }
const archive = path.join(root, 'vendor', metadata.archive);
if (await hash(archive) !== metadata.sha256) throw new Error('O ZIP oficial não corresponde ao SHA-256 fixado.');
const temporary = await mkdtemp(path.join(os.tmpdir(), 'acv-runtime-manifest-'));
try {
  execFileSync('tar.exe', ['-xf', archive, '-C', temporary], { windowsHide: true });
  const packageRoot = path.join(temporary, 'clamav-' + metadata.version + '.win.x64');
  const files = {};
  async function walk(folder) {
    for (const entry of await readdir(folder, { withFileTypes: true })) {
      const file = path.join(folder, entry.name);
      if (entry.isSymbolicLink()) throw new Error('Link inesperado no pacote oficial.');
      if (entry.isDirectory()) await walk(file);
      else if (/\.(?:exe|dll|crt|pem)$/i.test(entry.name)) files[path.relative(packageRoot, file).split(path.sep).join('/')] = await hash(file);
    }
  }
  await walk(packageRoot);
  const manifest = { version: 1, engine: 'ClamAV', engineVersion: metadata.version, archiveSha256: metadata.sha256, files: Object.fromEntries(Object.entries(files).sort(([a], [b]) => a.localeCompare(b))) };
  if (!manifest.files['libclamav.dll'] || !manifest.files['freshclam.exe'] || !manifest.files['clamscan.exe']) throw new Error('Manifesto incompleto.');
  await writeFile(path.join(root, 'assets', 'clamav-runtime-manifest.json'), JSON.stringify(manifest, null, 2) + '\n');
  console.log('Manifesto de integridade: ' + Object.keys(files).length + ' componentes oficiais.');
} finally {
  if (path.dirname(temporary) !== path.resolve(os.tmpdir()) || !path.basename(temporary).startsWith('acv-runtime-manifest-')) throw new Error('Pasta de preparação inválida.');
  await rm(temporary, { recursive: true, force: true });
}
