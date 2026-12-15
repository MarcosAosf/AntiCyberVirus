const { createHash } = require('node:crypto');
const { createReadStream } = require('node:fs');
const { lstat, realpath, readdir } = require('node:fs/promises');
const path = require('node:path');
const manifest = require('./assets/clamav-runtime-manifest.json');

function integrityError(message) { const error = new Error(message); error.code = 'RUNTIME_INTEGRITY'; return error; }
function inside(root, file) { const relative = path.relative(root, file); return relative !== '..' && !relative.startsWith('..' + path.sep) && !path.isAbsolute(relative); }
async function verifyRuntime(directory, { signal, expected = manifest } = {}) {
  signal?.throwIfAborted();
  const root = path.resolve(directory), rootInfo = await lstat(root);
  if (!rootInfo.isDirectory() || rootInfo.isSymbolicLink()) throw integrityError('O componente ClamAV não pode estar em uma pasta redirecionada.');
  const canonical = await realpath(root);
  const entries = Object.entries(expected.files || {});
  if (expected.version !== 1 || !entries.length || entries.length > 1000) throw integrityError('Manifesto de componentes inválido.');
  for (const [relative, digest] of entries) {
    if (path.isAbsolute(relative) || !inside(root, path.resolve(root, relative)) || typeof digest !== 'string' || !/^[a-f0-9]{64}$/.test(digest)) throw integrityError('Caminho inválido no manifesto.');
  }
  const expectedNames = new Set(entries.map(([name]) => name.toLowerCase()));
  const folders = [root]; let inspected = 0;
  while (folders.length) {
    signal?.throwIfAborted();
    const folder = folders.pop();
    if (!inside(canonical, await realpath(folder))) throw integrityError('Pasta de componente fora do pacote.');
    for (const entry of await readdir(folder, { withFileTypes: true })) {
      if (++inspected > 3000) throw integrityError('Quantidade inesperada de arquivos no componente.');
      if (entry.isSymbolicLink()) throw integrityError('Link inesperado no componente ClamAV.');
      const file = path.join(folder, entry.name);
      if (entry.isDirectory()) folders.push(file);
      else if (/\.(?:dll|exe|crt|pem|cnf)$/i.test(entry.name) && !expectedNames.has(path.relative(root, file).split(path.sep).join('/').toLowerCase())) throw integrityError('Componente executável ou certificado não reconhecido: ' + entry.name);
    }
  }
  for (const [relative, digest] of entries) {
    signal?.throwIfAborted();
    const file = path.resolve(root, relative);
    let info;
    try { info = await lstat(file); } catch { throw integrityError('Componente oficial ausente: ' + relative); }
    if (!info.isFile() || info.isSymbolicLink() || !inside(canonical, await realpath(file))) throw integrityError('Componente oficial redirecionado: ' + relative);
    const sha = createHash('sha256');
    for await (const chunk of createReadStream(file, { ...(signal ? { signal } : {}) })) sha.update(chunk);
    if (sha.digest('hex') !== digest) throw integrityError('Integridade inválida no componente oficial: ' + relative);
  }
  return { state: 'verified', version: expected.engineVersion, files: entries.length, archiveSha256: expected.archiveSha256, checkedAt: new Date().toISOString() };
}
module.exports = { verifyRuntime, integrityError };
