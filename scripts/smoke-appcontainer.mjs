import { mkdtemp, rm, readdir } from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import { ResidentEngine } from '../resident-engine.mjs';
const root = await mkdtemp(path.join(os.tmpdir(), 'acv-engine-smoke-'));
const engine = new ResidentEngine({ temporary: root });
let removable = false;
try {
  const runtime = process.env.ANTICYBERVIRUS_CLAMAV_ROOT, database = process.env.ANTICYBERVIRUS_CLAMAV_DB;
  if (!runtime || !database) throw new Error('Informe runtime e definições oficiais já preparados.');
  const result = await engine.scan(fileURLToPath(new URL('../LICENSE', import.meta.url)), { runtime, database });
  if (result.status !== 'no_detection' || engine.status().info?.isolation?.mode !== 'appcontainer') throw new Error('O motor real não confirmou a análise isolada: ' + JSON.stringify(result));
  console.log(JSON.stringify({ result, engine: engine.status() }));
  await engine.close();
  if ((await readdir(path.join(root, 'Sessions'))).length) throw new Error('Uma sessão não foi removida: ' + (engine.cleanupWarning || root));
  removable = true;
} finally {
  await engine.close();
  if (path.dirname(root) !== path.resolve(os.tmpdir()) || !path.basename(root).startsWith('acv-engine-smoke-')) throw new Error('Pasta de teste inválida.');
  if (removable) await rm(root, { recursive: true, force: true });
  else console.error('Pasta de diagnóstico preservada: ' + root);
}
