import { build } from 'esbuild';
import { mkdir, writeFile } from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.dirname(fileURLToPath(import.meta.url));
const out = path.join(root, 'dist');
const main = path.join(out, 'main.mjs');
const executable = path.join(out, 'AntiCyberVirusService.exe');
const configPath = path.join(out, 'sea-config.json');

await mkdir(out, { recursive: true });
await import('./scripts/build-native.mjs');
await build({
  entryPoints: [path.join(root, 'server.mjs')],
  outfile: main,
  bundle: true,
  platform: 'node',
  format: 'esm',
  banner: { js: "import { createRequire as __acvCreateRequire } from 'node:module'; const require = __acvCreateRequire(import.meta.url);" },
  target: 'node26',
  packages: 'external',
  legalComments: 'none',
});

const assets = Object.fromEntries([
  ['index.html', path.join(root, 'public', 'index.html')],
  ['app.js', path.join(root, 'public', 'app.js')],
  ['dashboard.js', path.join(root, 'public', 'dashboard.js')],
  ['style.css', path.join(root, 'public', 'style.css')],
  ['signatures.json', path.join(root, 'signatures.json')],
]);
await writeFile(configPath, JSON.stringify({
  main,
  mainFormat: 'module',
  output: executable,
  disableExperimentalSEAWarning: true,
  useCodeCache: true,
  assets,
}, null, 2));
execFileSync(process.execPath, ['--build-sea', configPath], { cwd: root, stdio: 'inherit', windowsHide: true });
console.log(`Executável criado: ${executable}`);
