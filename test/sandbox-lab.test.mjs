import test from 'node:test';
import assert from 'node:assert/strict';
import { runSandboxLab } from '../scripts/sandbox-lab.mjs';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

test('AppContainer de laboratório confirma token, permissões, egress negado e remove o perfil descartável', { skip: process.platform !== 'win32', timeout: 60000 }, async () => {
  const result = await runSandboxLab();
  assert.equal(result.laboratory, true); assert.equal(result.profileRemoved, true);
  const policy = result.result;
  for (const name of ['passed', 'appContainer', 'allowedRead', 'allowedWrite', 'privateReadDenied', 'readOnlyWriteDenied', 'egressDenied', 'childProcessBlocked']) assert.equal(policy[name], true, name);
  assert.equal(policy.capabilities, 0); assert.equal(policy.egressError, 10013); assert.equal(policy.egressTimeout, false);
  assert.ok(policy.loopbackError === 10013 || policy.loopbackTimeout);
  assert.equal(policy.limits.appContainer, true); assert.equal(policy.limits.networkIsolated, false);
});

test('launcher do laboratório recusa projeto e pastas externas antes de criar perfil ou alterar permissões', { skip: process.platform !== 'win32' }, async () => {
  const binary = fileURLToPath(new URL('../dist/test-runtime/AntiCyberVirusSandboxLab.exe', import.meta.url));
  const project = fileURLToPath(new URL('..', import.meta.url));
  await assert.rejects(promisify(execFile)(binary, ['--launch', project], { windowsHide: true, timeout: 10000 }), error => error.code === 1 && /Only a disposable lab directory/.test(error.stderr));
});
