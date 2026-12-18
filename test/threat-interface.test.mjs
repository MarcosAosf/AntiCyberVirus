import test from 'node:test';
import assert from 'node:assert/strict';
import { launchFixture } from '../test-support/ui.mjs';

test('catálogo na interface: revisão, paginação, conteúdo como texto e layout compacto', { skip: process.platform !== 'win32', timeout: 90000 }, async t => {
  const { page, errors } = await launchFixture(t);
  let reviewed = false, reviewRequests = 0;
  const summary = () => ({ available: true, total: 51, attention: reviewed ? 50 : 51, quarantined: 0, reviewed: reviewed ? 1 : 0, restored: 0, revision: reviewed ? 2 : 1 });
  const entry = { id: 'a'.repeat(64), sha256: 'b'.repeat(64), path: 'C:\\Exemplo\\' + 'diretorio-longo-'.repeat(18) + '\\arquivo.txt', labels: ['<img src=x onerror=alert(1)> Fixture textual'], verdict: 'suspicious', state: 'pending', occurrences: 1, lastSeen: new Date().toISOString() };
  await page.route('**/api/threats?*', route => {
    const offset = Number(new URL(route.request().url()).searchParams.get('offset') || 0);
    return route.fulfill({ json: { summary: summary(), items: offset ? [{ ...entry, id: 'c'.repeat(64), labels: ['Segunda página'] }] : [{ ...entry, state: reviewed ? 'reviewed' : 'pending' }], total: 51, offset, hasMore: !offset } });
  });
  await page.route('**/api/threats/review', async route => { reviewed = true; reviewRequests++; await route.fulfill({ json: { state: 'reviewed' } }); });
  await page.locator('#open-threats').click();
  await page.locator('#threat-catalog-list .catalog-item').waitFor();
  assert.equal(await page.locator('#threat-catalog-list img').count(), 0);
  assert.match(await page.locator('#threat-catalog-list').textContent(), /<img src=x/);
  await page.locator('#threat-catalog-list button').filter({ hasText: 'Marcar revisado' }).click();
  await page.locator('#app-dialog[open]').waitFor(); await page.locator('#app-dialog-accept').click();
  await page.waitForFunction(() => document.querySelector('#threat-catalog-list').textContent.includes('Revisado'));
  assert.equal(reviewRequests, 1);
  await page.locator('#threat-next').click(); await page.waitForFunction(() => document.querySelector('#threat-catalog-list').textContent.includes('Segunda página'));
  assert.equal(await page.locator('#threat-previous').isEnabled(), true);
  await page.locator('#threat-previous').click();
  await page.waitForFunction(() => document.querySelector('#threat-catalog-list').textContent.includes('Fixture textual'));
  await page.setViewportSize({ width: 390, height: 720 });
  const layout = await page.evaluate(() => { const panel = document.querySelector('.workspace-content'); return { width: panel.clientWidth, scroll: panel.scrollWidth }; });
  assert.ok(layout.scroll <= layout.width + 1);
  assert.deepEqual(errors, []);
});
