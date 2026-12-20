import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { launchFixture, openView } from '../test-support/ui.mjs';

test('interface compacta: gráficos, painel de detalhes, diálogos e atalhos', { skip: process.platform !== 'win32', timeout: 90000 }, async t => {
  const { app, page, root, directory, errors } = await launchFixture(t);
  assert.equal(await page.locator('#use-clam').isChecked(), true);
  await page.evaluate(() => displayResult({ result: 'partial', files_scanned: 1, findings_count: { detected: 0, suspicious: 0, defender: 0, clamav: 0 }, defender: null, clamav: null, coverage: { full_file_static: 0, partial_sample: 1, access_errors: 0, partial_reasons: ['Amostra de teste limitada aos primeiros 16 MiB.'], note: 'Sem detecção não comprova ausência de malware.' } }));
  assert.match(await page.locator('#result-summary').textContent(), /Microsoft Defender: Não executado/);
  assert.match(await page.locator('#result-summary').textContent(), /ClamAV: Não executado/);
  assert.match(await page.locator('#result-coverage').textContent(), /16 MiB/);
  await page.evaluate(() => displayResult({ result: 'partial', files_scanned: 10, findings_count: { clamav: 0 }, clamav: { status: 'partial', files_requested: 10, files_scanned: 6, files_partial: 2, files_errors: 1, files_unprocessed: 1 }, coverage: { full_file_static: 10, partial_sample: 0, access_errors: 0, partial_reasons: ['Limite um', 'Limite dois', 'Limite três', 'Limite quatro', 'Limite cinco'], note: 'Fixture de cobertura.' } }));
  assert.match(await page.locator('#result-summary').textContent(), /ClamAV: Cobertura parcial/);
  await openView(page, 'protection');
  await page.locator('.engine-coverage > summary').click();
  assert.match(await page.locator('.engine-coverage-legend').textContent(), /Não processados · 1/);
  assert.match(await page.locator('.engine-coverage-track').getAttribute('aria-label'), /Erros: 1/);
  assert.equal(await page.locator('#result-coverage p').filter({ hasText: 'Limite cinco' }).isVisible(), false);
  await page.locator('#result-coverage summary').filter({ hasText: 'Ver outros 2 motivos' }).click();
  assert.equal(await page.locator('#result-coverage p').filter({ hasText: 'Limite cinco' }).isVisible(), true);
  await page.locator('#workspace-close').click();
  let monitorEnabled = false, engineState = null, preparationPhase = 'copying';
  await page.route('**/api/protection', route => route.fulfill({ json: { monitor: { enabled: monitorEnabled, queued: 4, processed: 2, dropped: 1, roots: ['C:\\Exemplo\\Downloads'], warning: 'Fila de teste', note: 'Não bloqueia execução.', findings: 1, lastFinding: { operationId: 'fixture', result: 'test_signature', path: 'C:\\Exemplo\\teste.txt' } }, clamav: { available: true, state: engineState ? 'ready' : 'stale', fresh: !!engineState, note: 'Definições de teste.', error: 'Falha de teste' }, engine: engineState ? { state: engineState, error: engineState === 'failed' ? 'Isolamento indisponível na fixture' : null, filesScanned: 1, preparation: engineState === 'loading' ? { phase: preparationPhase, percent: preparationPhase === 'copying' ? 50 : null, filesCompleted: 2, filesTotal: 4, bytesCompleted: 1024, bytesTotal: 2048 } : null, info: { signatures: 1, isolation: { mode: 'appcontainer', memoryMiB: 2048, cpuPercent: 25 } } } : undefined } }));
  await page.route('**/api/protection/monitor', async route => { monitorEnabled = route.request().postDataJSON().enabled; await route.fulfill({ json: { enabled: monitorEnabled } }); });
  await page.evaluate(() => refreshProtection());
  await page.locator('#monitor-enabled').check();
  await page.waitForFunction(() => !document.querySelector('#monitor-enabled').disabled);
  assert.equal(monitorEnabled, true);
  assert.equal(await page.locator('#monitor-queued').textContent(), '4');
  assert.equal(await page.locator('#monitor-finding').isVisible(), true);
  assert.match(await page.locator('#monitor-warning').textContent(), /Assinatura de teste/);
  await page.locator('#monitor-enabled').uncheck();
  await page.waitForFunction(() => !document.querySelector('#monitor-enabled').disabled);
  assert.equal(monitorEnabled, false);
  engineState = 'ready'; await page.evaluate(() => refreshProtection());
  await page.waitForFunction(() => document.querySelector('#definitions-state').textContent.includes('Parser em AppContainer'));
  assert.match(await page.locator('#clam-dot').getAttribute('class'), /good/);
  engineState = 'loading'; await page.evaluate(() => refreshProtection());
  await page.waitForFunction(() => document.querySelector('#engine-preparation-percent').textContent === '50%');
  assert.equal(await page.locator('#engine-preparation-progress').getAttribute('value'), '50');
  assert.match(await page.locator('#engine-preparation-detail').textContent(), /2 de 4/);
  assert.doesNotMatch(await page.locator('#clam-dot').getAttribute('class'), /good/);
  preparationPhase = 'loading'; await page.evaluate(() => refreshProtection());
  await page.waitForFunction(() => document.querySelector('#engine-preparation-phase').textContent.includes('Carregando motor'));
  assert.equal(await page.locator('#engine-preparation-progress').getAttribute('value'), null);
  engineState = 'failed'; await page.evaluate(() => refreshProtection());
  await page.waitForFunction(() => document.querySelector('#clam-state').textContent.includes('indisponível'));
  assert.match(await page.locator('#definitions-error').textContent(), /Isolamento indisponível/); assert.doesNotMatch(await page.locator('#clam-dot').getAttribute('class'), /good/);
  assert.equal(await page.locator('#engine-preparation').isVisible(), false);
  engineState = null;
  const bounds = await app.evaluate(({ BrowserWindow, screen }) => ({ window: BrowserWindow.getAllWindows()[0].getBounds(), area: screen.getPrimaryDisplay().workArea }));
  assert.ok(bounds.window.height <= bounds.area.height && bounds.window.width <= bounds.area.width);
  for (const width of [1280, 960, 720, 390]) {
    await page.setViewportSize({ width, height: 800 });
    if (await page.locator('#workspace-dialog').evaluate(el => el.open)) await page.locator('#workspace-close').click();
    const home = await page.evaluate(() => ({ width: innerWidth, scroll: document.documentElement.scrollWidth }));
    assert.ok(home.scroll <= home.width + 1, 'Painel transbordou em ' + width);
    for (const view of ['protection', 'optimization', 'quarantine', 'history', 'tools']) {
      await openView(page, view);
      const metrics = await page.evaluate(() => ({ width: innerWidth, scroll: document.documentElement.scrollWidth, detailWidth: document.querySelector('.workspace-content').clientWidth, detailScroll: document.querySelector('.workspace-content').scrollWidth }));
      assert.ok(metrics.scroll <= metrics.width + 1 && metrics.detailScroll <= metrics.detailWidth + 1, view + ' transbordou em ' + width + ': ' + JSON.stringify(metrics));
    }
  }
  await page.evaluate(() => { void askConfirmation('Confira os arquivos.\n\n' + ('C:\\Demonstração\\' + 'arquivo-longo-'.repeat(15) + '.tmp\n').repeat(24), { title: 'Revisar limpeza', acceptLabel: 'Enviar à Lixeira', danger: true }); });
  await page.locator('#app-dialog[open]').waitFor();
  assert.equal(await page.locator('#app-dialog-cancel').evaluate(el => el === document.activeElement), true);
  for (const size of [{ width: 390, height: 640 }, { width: 720, height: 540 }, { width: 1280, height: 800 }]) {
    await page.setViewportSize(size);
    const accept = await page.locator('#app-dialog-accept').boundingBox();
    assert.ok(accept.y + accept.height <= size.height);
  }
  await page.keyboard.press('Escape');
  await app.evaluate(({ dialog, shell }, folder) => {
    globalThis.testDialogs = []; globalThis.testSettings = [];
    dialog.showOpenDialog = async (_window, options) => { globalThis.testDialogs.push(options); return { canceled: false, filePaths: [options.properties.includes('openDirectory') ? folder : folder + '\\fixture.txt'] }; };
    shell.openExternal = async uri => { globalThis.testSettings.push(uri); };
  }, directory);
  await openView(page, 'protection'); await page.locator('#select-target-button').click(); await page.locator('#select-scan-file-button').click();
  await page.waitForFunction(() => document.querySelector('#target').value.endsWith('fixture.txt'));
  assert.deepEqual((await app.evaluate(() => globalThis.testDialogs)).map(item => item.properties), [['openDirectory'], ['openFile']]);
  await openView(page, 'tools'); for (const button of await page.locator('[data-setting]').all()) await button.click();
  assert.equal((await app.evaluate(() => globalThis.testSettings)).length, 8);
  assert.equal(await page.evaluate(() => window.antiCyberVirus.openWindowsSettings('invalid').then(() => false, () => true)), true);
  await page.setViewportSize({ width: 390, height: 700 });
  await page.evaluate(() => showThreatPrompt('fixture', { files: Array.from({ length: 30 }, (_, index) => ({ path: 'C:\\Demonstração\\' + 'nome-longo-'.repeat(20) + index + '.txt', sha256: 'a'.repeat(64), own_engine: { verdict: 'suspicious', findings: [] } })) }));
  const action = await page.locator('#threat-quarantine-button').boundingBox(); assert.ok(action.y + action.height <= 700);
  await page.locator('#threat-items input').first().check(); await page.route('**/api/quarantine', route => route.abort()); await page.locator('#threat-quarantine-button').click();
  await page.waitForFunction(() => document.querySelector('#threat-summary').textContent.includes('conexão foi interrompida'));
  assert.equal(await page.locator('#threat-quarantine-button').isEnabled(), true);
  await page.keyboard.press('Escape'); await page.locator('#workspace-close').click();
  await page.screenshot({ path: path.join(root, 'artifacts', 'dashboard-narrow.png'), fullPage: true });
  assert.deepEqual(errors, []);
});
