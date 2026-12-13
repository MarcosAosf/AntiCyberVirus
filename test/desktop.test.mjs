import test from 'node:test';
import assert from 'node:assert/strict';
import { writeFile, utimes, stat, readFile } from 'node:fs/promises';
import path from 'node:path';
import { launchFixture, openView, confirmAction } from '../test-support/ui.mjs';

test('painel: revisão, relatório agrupado, recarga durante limpeza e exportação', { skip: process.platform !== 'win32', timeout: 90000 }, async t => {
  const { page, temp, directory, errors, root } = await launchFixture(t);
  const file = path.join(temp, 'fixture-antigo.tmp'); const date = new Date(Date.now() - 10 * 86400000);
  await writeFile(file, 'temporário de teste'); await utimes(file, date, date);
  assert.equal(await page.locator('#workspace-dialog').evaluate(el => el.open), false);
  await page.locator('#dashboard-temp-button').click();
  await page.locator('#cleanup-list article').waitFor();
  assert.equal(await page.locator('.cleanup-item-check:checked').count(), 0);
  await page.locator('#cleanup-list button', { hasText: 'Manter' }).click();
  await page.waitForFunction(() => document.querySelectorAll('#cleanup-list article').length === 0);
  await page.locator('#optimization-view .preferences-card > summary').click();
  await confirmAction(page, () => page.locator('#reset-kept').click());
  await page.waitForFunction(() => document.querySelector('#cleanup-status').textContent.includes('Exceções removidas'));
  await page.locator('#cleanup-temp-button').click(); await page.locator('#cleanup-list article').waitFor();
  await writeFile(file, 'arquivo alterado depois da revisão');
  await page.locator('.cleanup-item-check').check();
  await confirmAction(page, () => page.locator('#cleanup-trash-button').click());
  await page.waitForFunction(() => document.querySelector('#cleanup-status').textContent.includes('0 itens enviados à Lixeira; 1 falhas.'));
  assert.equal(await readFile(file, 'utf8'), 'arquivo alterado depois da revisão');
  assert.equal(await page.locator('#cleanup-progress-ring').getAttribute('aria-valuenow'), '100');
  // A full operation has two batches, but is preserved as one record even after reload.
  const files = [];
  for (let n = 0; n < 12; n++) { const entry = path.join(temp, 'descartavel-' + n + '.tmp'); await writeFile(entry, 'arquivo descartável criado pelo teste'); await utimes(entry, date, date); files.push(entry); }
  await page.locator('#cleanup-temp-button').click();
  await page.waitForFunction(() => document.querySelectorAll('#cleanup-list article').length === 12);
  await page.locator('#cleanup-select-all').check();
  const startResponse = page.waitForResponse(response => response.url().includes('/api/cleanup/start') && response.request().method() === 'POST');
  await confirmAction(page, () => page.locator('#cleanup-trash-button').click());
  const started = await (await startResponse).json(); assert.ok(started.id);
  await page.reload(); await page.locator('#connection.connected').waitFor({ timeout: 25000 });
  let inspected;
  for (let attempt = 0; attempt < 100; attempt++) {
    inspected = await page.evaluate(async id => (await (await fetch('/api/operations/item?id=' + id, { headers })).json()), started.id);
    if (inspected.status !== 'running') break;
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  assert.equal(inspected.status, 'completed'); assert.equal(inspected.outcome.moved.length, 12);
  const remaining = []; for (const entry of files) { try { await stat(entry); remaining.push(entry); } catch (error) { if (error.code !== 'ENOENT') throw error; } }
  assert.deepEqual(remaining, [], JSON.stringify(inspected));
  await page.waitForFunction(() => document.querySelector('#metric-moved').textContent === '12');
  await page.locator('#recent-operations .recent-operation').first().click();
  await page.locator('#operation-detail:not(.hidden)').waitFor();
  assert.match(await page.locator('#operation-summary').innerText(), /12 na Lixeira/);
  const downloadPromise = page.waitForEvent('download'); await page.locator('#operation-export').click();
  const download = await downloadPromise; const report = path.join(directory, 'export.json'); await download.saveAs(report);
  const saved = JSON.parse(await readFile(report, 'utf8')); assert.equal(saved.id, started.id); assert.equal(saved.outcome.moved.length, 12);
  await page.locator('#workspace-close').click();
  await page.locator('#space-legend .legend-button').first().click();
  await page.locator('#space-largest-list article').first().waitFor();
  assert.equal(await page.locator('#workspace-dialog').evaluate(el => el.open), true);
  await page.locator('#workspace-close').click();
  await page.screenshot({ path: path.join(root, 'artifacts', 'dashboard.png'), fullPage: true });
  assert.deepEqual(errors, []);
});
