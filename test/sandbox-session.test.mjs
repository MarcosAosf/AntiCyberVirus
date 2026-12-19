import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdtemp, mkdir, writeFile, readFile, lstat, symlink, rm } from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { cleanupSandboxSession } from '../sandbox-session.mjs';
async function fixture(t) {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'acv-sandbox-clean-')), parent = path.join(directory, 'Sessions'); await mkdir(parent);
  t.after(async () => { assert.equal(path.dirname(directory), path.resolve(os.tmpdir())); assert.ok(path.basename(directory).startsWith('acv-sandbox-clean-')); await rm(directory, { recursive: true, force: true }); });
  return { directory, parent };
}
test('limpeza da sessão remove junction como link e preserva o destino fora da sessão', async t => {
  const { directory, parent } = await fixture(t), id = randomUUID(), root = path.join(parent, id), outside = path.join(directory, 'outside');
  await mkdir(root); await mkdir(outside); await writeFile(path.join(outside, 'keep.txt'), 'preserved');
  await writeFile(path.join(root, 'session.json'), JSON.stringify({ version: 1, product: 'AntiCyberVirus', session: id }));
  await symlink(outside, path.join(root, 'work-link'), process.platform === 'win32' ? 'junction' : 'dir');
  await cleanupSandboxSession(root, parent, 'not-executed');
  assert.equal(await readFile(path.join(outside, 'keep.txt'), 'utf8'), 'preserved'); await assert.rejects(lstat(root), { code: 'ENOENT' });
});
test('limpeza recusa sessão redirecionada, identidade inválida e caminho fora da pasta Sessions', async t => {
  const { directory, parent } = await fixture(t), outside = path.join(directory, 'outside'); await mkdir(outside); await writeFile(path.join(outside, 'keep.txt'), 'preserved');
  const root = path.join(parent, randomUUID()); await symlink(outside, root, process.platform === 'win32' ? 'junction' : 'dir');
  await assert.rejects(cleanupSandboxSession(root, parent, 'not-executed'), /redirecionada/);
  await assert.rejects(cleanupSandboxSession(outside, parent, 'not-executed'), /Caminho/);
  const id = randomUUID(), invalid = path.join(parent, id); await mkdir(invalid); await writeFile(path.join(invalid, 'session.json'), JSON.stringify({ version: 1, product: 'Other', session: id }));
  await assert.rejects(cleanupSandboxSession(invalid, parent, 'not-executed'), /Descritor/);
  assert.equal(await readFile(path.join(outside, 'keep.txt'), 'utf8'), 'preserved'); assert.ok((await lstat(invalid)).isDirectory());
});
