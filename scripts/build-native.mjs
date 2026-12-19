import { execFileSync } from 'node:child_process';
import { mkdir } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

if (process.platform !== 'win32') throw new Error('O worker nativo requer Windows x64.');
const root = fileURLToPath(new URL('..', import.meta.url));
const compiler = path.join(process.env.WINDIR || 'C:\\Windows', 'Microsoft.NET', 'Framework64', 'v4.0.30319', 'csc.exe');
const output = process.env.ANTICYBERVIRUS_NATIVE_OUTPUT || path.join(root, 'dist', 'AntiCyberVirusClamWorker.exe');
await mkdir(path.dirname(output), { recursive: true });
execFileSync(compiler, ['/nologo', '/optimize+', '/platform:x64', '/target:exe', '/reference:System.Web.Extensions.dll', '/out:' + output, path.join(root, 'native', 'ClamWorker.cs'), path.join(root, 'native', 'EngineIsolation.cs'), path.join(root, 'native', 'SandboxLauncher.cs')], { stdio: 'inherit', windowsHide: true });
console.log('Worker privado do ClamAV compilado.');
