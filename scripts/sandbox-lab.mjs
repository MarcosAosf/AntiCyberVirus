import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, mkdir, copyFile, writeFile, readFile, rm, lstat } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import os from 'node:os';
import { privateDirectory } from '../private-directory.mjs';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const { verifyRuntime } = require('../runtime-integrity.cjs');
const manifest = require('../assets/clamav-runtime-manifest.json');
const exec = promisify(execFile);
const project = fileURLToPath(new URL('..', import.meta.url));

export async function runSandboxLab({ withClamAV = false } = {}) {
  if (process.platform !== 'win32') throw new Error('O laboratório AppContainer requer Windows.');
  const binary = path.join(project, 'dist', 'test-runtime', 'AntiCyberVirusSandboxLab.exe');
  await mkdir(path.dirname(binary), { recursive: true });
  const compiler = path.join(process.env.WINDIR || 'C:\\Windows', 'Microsoft.NET', 'Framework64', 'v4.0.30319', 'csc.exe');
  await exec(compiler, ['/nologo', '/optimize+', '/platform:x64', '/target:exe', '/reference:System.Web.Extensions.dll', '/out:' + binary, path.join(project, 'native', 'SandboxLab.cs'), path.join(project, 'native', 'EngineIsolation.cs')], { windowsHide: true, timeout: 30000 });
  const root = await mkdtemp(path.join(os.tmpdir(), 'acv-appcontainer-lab-'));
  try {
    await privateDirectory(root);
    for (const name of ['run', 'readonly', 'writable', 'private']) await mkdir(path.join(root, name));
    await copyFile(binary, path.join(root, 'run', 'Probe.exe'));
    await writeFile(path.join(root, 'readonly', 'fixture.txt'), 'benign-read-fixture');
    await writeFile(path.join(root, 'private', 'fixture.txt'), 'host-only-fixture');
    if (withClamAV) {
      const runtime = process.env.ANTICYBERVIRUS_CLAMAV_ROOT, database = process.env.ANTICYBERVIRUS_CLAMAV_DB;
      if (!runtime || !database) throw new Error('Informe runtime e definições oficiais preparados. O laboratório não baixa nem atualiza definições.');
      await verifyRuntime(runtime);
      const stagedRuntime = path.join(root, 'run', 'runtime'), stagedDatabase = path.join(root, 'readonly', 'database');
      await mkdir(stagedDatabase); await mkdir(stagedRuntime);
      for (const relative of Object.keys(manifest.files)) { const destination = path.join(stagedRuntime, relative); await mkdir(path.dirname(destination), { recursive: true }); await copyFile(path.join(runtime, relative), destination); }
      await verifyRuntime(stagedRuntime);
      if (!(await lstat(database)).isDirectory() || (await lstat(database)).isSymbolicLink()) throw new Error('Pasta de definições redirecionada ou inválida.');
      for (const base of ['main', 'daily', 'bytecode']) {
        let copied = false;
        for (const extension of ['cld', 'cvd']) {
          const source = path.join(database, base + '.' + extension);
          let info; try { info = await lstat(source); } catch (error) { if (error.code === 'ENOENT') continue; throw error; }
          if (!info.isFile() || info.isSymbolicLink() || info.size > 512 * 1024 * 1024) throw new Error('Definição inválida para laboratório.');
          await copyFile(source, path.join(stagedDatabase, base + '.' + extension)); copied = true; break;
        }
        if (!copied && base !== 'bytecode') throw new Error('Definições main e daily são necessárias para a prova real.');
      }
      await exec(compiler, ['/nologo', '/optimize+', '/platform:x64', '/target:exe', '/define:SANDBOX_LAB', '/reference:System.Web.Extensions.dll', '/out:' + path.join(root, 'run', 'LabClamWorker.exe'), path.join(project, 'native', 'ClamWorker.cs'), path.join(project, 'native', 'EngineIsolation.cs'), path.join(project, 'native', 'SandboxLauncher.cs')], { windowsHide: true, timeout: 30000 });
    }
    const { stdout } = await exec(binary, [withClamAV ? '--launch-clamav' : '--launch', root], { windowsHide: true, timeout: withClamAV ? 225000 : 45000, maxBuffer: 128 * 1024 });
    const result = JSON.parse(stdout.trim());
    if (!result.profileRemoved || !result.result?.passed) throw new Error('O laboratório não confirmou isolamento e remoção do perfil.');
    if (withClamAV) {
      const engine = result.result.clamav, ready = engine?.messages?.find(message => message.type === 'ready'), scanned = engine?.messages?.find(message => message.type === 'result');
      if (engine?.exitCode !== 0 || ready?.version !== '1.5.5' || !ready.isolation?.appContainer || !ready.signatures || scanned?.status !== 'no_detection' || scanned.sha256 !== engine.expectedSha256) throw new Error('O ClamAV não confirmou análise benigna dentro do AppContainer: ' + JSON.stringify(engine));
    }
    if (await readFile(path.join(root, 'readonly', 'fixture.txt'), 'utf8') !== 'benign-read-fixture' || await readFile(path.join(root, 'private', 'fixture.txt'), 'utf8') !== 'host-only-fixture') throw new Error('O laboratório alterou uma fixture protegida.');
    return result;
  } finally {
    if (path.dirname(root) !== path.resolve(os.tmpdir()) || !/^acv-appcontainer-lab-[A-Za-z0-9]+$/.test(path.basename(root)) || (await lstat(root)).isSymbolicLink()) throw new Error('Pasta de laboratório inválida; limpeza recusada.');
    try { await lstat(path.join(root, 'profile-name.txt')); await exec(binary, ['--cleanup', root], { windowsHide: true, timeout: 15000 }); }
    catch (error) { if (error.code !== 'ENOENT') throw new Error('Perfil de laboratório precisa de revisão antes de remover a pasta: ' + root, { cause: error }); }
    await rm(root, { recursive: true, force: true, maxRetries: 8, retryDelay: 250 });
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) console.log(JSON.stringify(await runSandboxLab({ withClamAV: process.argv.includes('--with-clamav') })));
