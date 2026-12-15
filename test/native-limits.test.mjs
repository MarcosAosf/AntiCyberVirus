import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';

test('worker Windows confirma orçamento e Windows impede criar processo filho', { skip: process.platform !== 'win32' }, async () => {
  const executable = fileURLToPath(new URL('../dist/test-runtime/AntiCyberVirusClamWorker.exe', import.meta.url));
  const result = await new Promise((resolve, reject) => execFile(executable, ['--probe-limits'], { windowsHide: true, timeout: 10000, encoding: 'utf8', maxBuffer: 16384 }, (error, stdout) => error ? reject(error) : resolve(JSON.parse(stdout.trim()))));
  assert.equal(result.type, 'probe'); assert.equal(result.childProcessBlocked, true);
  assert.equal(result.policy.memoryMiB, 2048); assert.equal(result.policy.cpuPercent, 25); assert.equal(result.policy.activeProcesses, 1);
  assert.equal(result.policy.networkIsolated, false); // Resource limits must never be reported as complete sandboxing.
});
