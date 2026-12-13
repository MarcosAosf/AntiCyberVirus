import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, readFile, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

test('preferências persistem exceções; observação exige opt-in e pode ser apagada', async t => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'acv-prefs-test-'));
  const previous = process.env.LOCALAPPDATA;
  process.env.LOCALAPPDATA = directory;
  t.after(async () => {
    if (previous === undefined) delete process.env.LOCALAPPDATA; else process.env.LOCALAPPDATA = previous;
    assert.equal(path.dirname(directory), path.resolve(os.tmpdir()));
    assert.ok(path.basename(directory).startsWith('acv-prefs-test-'));
    await rm(directory, { recursive: true, force: true });
  });
  const api = await import('../optimization.mjs?preferences-test');
  const key = 'a'.repeat(64), other = 'b'.repeat(64);
  assert.equal((await api.optimizationPreferences()).observation.enabled, false);
  await api.updateOptimizationPreferences({ observations: [key] });
  assert.deepEqual((await api.optimizationPreferences()).observation.apps, {});
  await Promise.all([api.updateOptimizationPreferences({ ignore: key }), api.updateOptimizationPreferences({ ignore: other })]);
  const reloaded = await import('../optimization.mjs?preferences-reload');
  assert.equal((await reloaded.optimizationPreferences()).ignored.length, 2);
  await api.updateOptimizationPreferences({ observe: true });
  await api.updateOptimizationPreferences({ observations: [key] });
  assert.ok((await api.optimizationPreferences()).observation.apps[key]);
  await api.updateOptimizationPreferences({ clearObservation: true });
  const final = await api.optimizationPreferences();
  assert.equal(final.observation.enabled, false);
  assert.deepEqual(final.observation.apps, {});
  const filename = path.join(directory, 'AntiCyberVirus', 'optimization.json');
  await writeFile(filename, '{invalido');
  const corrupt = await import('../optimization.mjs?preferences-corrupt');
  await assert.rejects(corrupt.optimizationPreferences(), /preferências/);
  assert.equal(await readFile(filename, 'utf8'), '{invalido');
});
