let spaceCategoryFilter = null;
let spaceFolderFilter = null;
let dashboardSpace = null;
let dashboardReviewId = null;
let dashboardOperations = [];
let dashboardLoading = false;
let selectedOperationId = null;
let currentDashboardOperation = null;
const dashboardPalette = ['#9de8c7', '#79baf1', '#b9a1ed', '#edbd7c', '#e18f9e', '#68cbc6', '#829aa6'];
const operationState = value => ({ running: 'Em andamento', completed: 'Concluída', cancelled: 'Interrompida', interrupted: 'Interrompida ao fechar', failed: 'Falhou' })[value] || 'Preservada';
const operationKind = value => ({ scan: 'Análise de arquivos', review: 'Espaço e revisão', cleanup: 'Limpeza' })[value] || 'Operação';
function operationCount(operation) { const p = operation.progress || {}; return p.processed ?? p.files_scanned ?? p.visited ?? 0; }
function operationDescription(operation) {
  const count = operationCount(operation);
  if (operation.kind === 'cleanup') return (operation.moved ?? operation.outcome?.moved?.length ?? 0) + ' na Lixeira · ' + (operation.failed ?? operation.outcome?.failed?.length ?? 0) + ' falhas';
  return count.toLocaleString('pt-BR') + ' itens processados · ' + operationState(operation.status);
}

function renderSpaceMap(space) {
  dashboardSpace = space;
  if (!space) return;
  const total = space.logicalBytes || 0;
  renderSpaceFolders(space);
  $('space-total').textContent = formatBytes(total);
  $('space-ring').setAttribute('aria-label', formatBytes(total) + ' em ' + (space.files || 0) + ' arquivos examinados. Clique nas categorias para explorar.');
  let accumulated = 0;
  const segments = [];
  const legend = $('space-legend'); legend.replaceChildren();
  for (const [index, item] of (space.categories || []).entries()) {
    const start = accumulated; accumulated += total ? item.bytes / total * 360 : 0;
    const color = dashboardPalette[index % dashboardPalette.length];
    segments.push(color + ' ' + start + 'deg ' + accumulated + 'deg');
    const button = document.createElement('button'); button.className = 'legend-button'; button.style.setProperty('--category-color', color);
    button.title = item.name + ' · ' + formatBytes(item.bytes) + ' · abrir arquivos maiores';
    button.append(document.createElement('i')); appendText(button, 'span', item.name); appendText(button, 'b', formatBytes(item.bytes));
    button.addEventListener('click', () => { void exploreSpaceCategory(item.name).catch(error => showNotice(error.message)); }); legend.append(button);
  }
  $('space-ring').style.background = total ? 'conic-gradient(' + segments.join(',') + ')' : '#273940';
  $('space-note').textContent = (space.files || 0).toLocaleString('pt-BR') + ' arquivos examinados' + (space.examinedAt ? ' · ' + new Date(space.examinedAt).toLocaleString('pt-BR') : '') + '. ' + (space.outdated ? 'Mapa anterior à última limpeza; atualize para rever os tamanhos. ' : '') + space.note;
  if (!space.categories?.length) appendText(legend, 'p', 'Nenhum arquivo foi encontrado nesta análise.');
}

async function exploreSpaceCategory(category) {
  spaceCategoryFilter = category; spaceFolderFilter = null;
  setView('optimization');
  $('space-drilldown').classList.remove('hidden');
  $('space-category-title').textContent = category + ' · maiores arquivos';
  const list = $('space-largest-list'); list.replaceChildren();
  const entries = dashboardSpace?.largestByCategory?.[category] || (dashboardSpace?.largest || []).filter(item => item.category === category);
  for (const item of entries) {
    const card = document.createElement('article'); card.className = 'program-item';
    const info = document.createElement('div'); appendText(info, 'strong', formatBytes(item.bytes)); appendText(info, 'code', item.path); card.append(info);
    if (window.antiCyberVirus?.showItem) addItemButton(card, 'Abrir localização', () => window.antiCyberVirus.showItem(item.path));
    list.append(card);
  }
  if (!entries.length) appendText(list, 'p', 'Não há itens detalhados disponíveis nesta categoria.', 'empty-state');
  if (!cleanupReportId && dashboardReviewId) await restoreReview(dashboardReviewId);
  renderCleanupCandidates();
}

async function restoreReview(id) {
  const operation = await optimizationRequest('/api/operations/item?id=' + encodeURIComponent(id));
  let report = operation.result;
  if (!report) return;
  cleanupReportId = null;
  try {
    const live = await optimizationRequest('/api/cleanup/status?id=' + encodeURIComponent(id));
    if (live.status === 'completed') { report = live.result; cleanupReportId = id; }
  } catch { /* Archived results are for review and never authorize a new deletion. */ }
  cleanupCandidates = report.candidates || []; cleanupPrograms = report.programs || null;
  $('cleanup-status').textContent = cleanupReportId ? 'Análise desta sessão recuperada. Confira a seleção antes de limpar.' : 'Relatório preservado. Faça uma nova análise para selecionar arquivos para limpeza.';
  renderCleanupCandidates(); renderPrograms();
}

function renderDashboardOperation(operation, lastScan) {
  currentDashboardOperation = operation;
  const p = operation?.progress || {};
  const active = operation?.status === 'running';
  const nativeProgress = p.stage === 'clamav' && p.engine_files_total > 0;
  let total = nativeProgress ? p.engine_files_total : p.total || p.files_discovered || 0;
  const count = nativeProgress ? p.engine_files_scanned || 0 : operation ? operationCount(operation) : 0;
  const unknown = active && (operation.kind === 'review' || !total || ['discovery', 'clamav-update', 'clamav-loading', 'microsoft-defender'].includes(p.stage) || (p.stage === 'clamav' && !nativeProgress));
  const percent = operation?.status === 'completed' ? 100 : total ? Math.min(active ? 99.9 : 100, Math.floor(count / total * 1000) / 10) : 0;
  const ring = $('dashboard-ring'); ring.classList.toggle('working', Boolean(unknown)); ring.style.setProperty('--dashboard-angle', percent * 3.6 + 'deg');
  $('dashboard-percent').textContent = !operation ? 'Pronto' : unknown ? '…' : percent.toLocaleString('pt-BR') + '%';
  $('dashboard-ring-label').textContent = !operation ? 'PARA COMEÇAR' : unknown ? 'EM ANDAMENTO' : 'PROCESSADOS';
  if (operation && !unknown) ring.setAttribute('aria-valuenow', String(percent)); else ring.removeAttribute('aria-valuenow');
  ring.setAttribute('aria-valuetext', operation ? operationState(operation.status) + ' · ' + count + ' itens processados' : 'Nenhuma operação ativa');
  $('dashboard-operation-kind').textContent = operation ? operationKind(operation.kind).toUpperCase() : 'SEM OPERAÇÃO ATIVA';
  $('dashboard-scan-state').textContent = nativeProgress && active ? 'ClamAV · ' + count.toLocaleString('pt-BR') + ' de ' + total.toLocaleString('pt-BR') : operation ? operationState(operation.status) : 'Seu próximo passo';
  $('dashboard-scan-detail').textContent = operation ? operationDescription(operation) : 'Verifique arquivos ou descubra o que ocupa espaço.';
  $('dashboard-operation-action').classList.toggle('hidden', !operation);
  $('dashboard-operation-action').textContent = active ? 'Acompanhar' : 'Ver resultado';
  $('dashboard-headline').textContent = active ? 'Seu computador está trabalhando. O progresso fica salvo aqui.' : 'Arquivos, espaço e resultados em uma visão.';
  $('metric-files').textContent = (operation ? count : lastScan?.files ?? 0).toLocaleString('pt-BR');
  $('metric-moved').textContent = dashboardOperations.filter(item => item.kind === 'cleanup').reduce((sum, item) => sum + item.moved, 0).toLocaleString('pt-BR');
  $('metric-moved').title = 'Envios confirmados nas últimas 60 operações preservadas.';
  $('metric-cache').textContent = (lastScan?.cacheHits || 0).toLocaleString('pt-BR');
}

function operationButton(operation) {
  const button = document.createElement('button'); button.className = 'recent-operation';
  button.append(document.createElement('i'));
  const label = document.createElement('span'); appendText(label, 'strong', operation.title || operationKind(operation.kind)); appendText(label, 'small', operationDescription(operation)); button.append(label);
  appendText(button, 'b', new Date(operation.startedAt).toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' }));
  button.addEventListener('click', () => void openOperation(operation.id)); return button;
}

function renderOperationHistory() {
  const recent = $('recent-operations'); recent.replaceChildren();
  const history = $('operation-history'); history.replaceChildren();
  for (const operation of dashboardOperations.slice(0, 3)) recent.append(operationButton(operation));
  for (const operation of dashboardOperations) history.append(operationButton(operation));
  if (!dashboardOperations.length) {
    appendText(recent, 'p', 'Suas análises e limpezas aparecerão aqui.', 'empty-state');
    appendText(history, 'p', 'Nenhuma operação registrada nesta versão. As próximas serão preservadas automaticamente.', 'empty-state');
  }
  const chart = $('history-chart'); chart.replaceChildren();
  const entries = dashboardOperations.slice(0, 7).reverse();
  const maximum = Math.max(1, ...entries.map(operationCount));
  for (const operation of entries) {
    const count = operationCount(operation);
    const button = document.createElement('button'); button.className = 'history-column' + (['failed', 'interrupted'].includes(operation.status) ? ' failed' : '');
    button.title = operationKind(operation.kind) + ' · ' + count + ' itens · ' + operationState(operation.status);
    button.setAttribute('aria-label', button.title + '. Abrir relatório.');
    appendText(button, 'b', count.toLocaleString('pt-BR'));
    const track = document.createElement('span'); track.className = 'column-track'; const fill = document.createElement('span'); fill.className = 'column-fill'; fill.style.height = count / maximum * 100 + '%'; track.append(fill); button.append(track);
    appendText(button, 'small', new Date(operation.startedAt).toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' }));
    button.addEventListener('click', () => void openOperation(operation.id)); chart.append(button);
  }
  if (!entries.length) appendText(chart, 'p', 'O gráfico será preenchido com as próximas operações.', 'empty-state');
}

function renderOperationDetail(operation) {
  $('operation-detail').classList.remove('hidden');
  $('operation-export').disabled = false;
  $('operation-title').textContent = operation.title || operationKind(operation.kind);
  const end = Date.parse(operation.finishedAt || new Date().toISOString());
  const duration = cleanupDuration(Math.max(0, Math.floor((end - Date.parse(operation.startedAt)) / 1000)));
  $('operation-summary').textContent = operationState(operation.status) + ' · ' + operationDescription(operation) + ' · duração: ' + duration + ' · ' + new Date(operation.startedAt).toLocaleString('pt-BR');
  $('operation-recovery').classList.toggle('hidden', !operation.recoveryMessage && !operation.unconfirmed?.length);
  $('operation-recovery').textContent = (operation.recoveryMessage || '') + (operation.unconfirmed?.length ? ' ' + operation.unconfirmed.length + ' itens ficaram sem confirmação do Windows.' : '');
  $('operation-json').textContent = JSON.stringify(operation, null, 2);
  $('operation-export').dataset.id = operation.id;
  const list = $('operation-results'); list.replaceChildren();
  for (const item of (operation.outcome?.moved || [])) appendText(list, 'p', 'Enviado à Lixeira · ' + item.path);
  for (const item of (operation.outcome?.failed || [])) appendText(list, 'p', (item.uncertain ? 'Sem confirmação' : 'Falha') + ' · ' + (item.path || '') + ' · ' + item.error);
  if (operation.error) appendText(list, 'p', operation.error);
  const toolbar = document.createElement('div'); toolbar.className = 'operation-toolbar';
  if (operation.status === 'running') addItemButton(toolbar, operation.kind === 'cleanup' ? 'Parar após o lote atual' : 'Cancelar operação', async () => { await optimizationRequest('/api/operations/cancel', { id: operation.id }); });
  if (operation.kind === 'review' && operation.result) addItemButton(toolbar, 'Explorar arquivos', async () => { setView('optimization'); await restoreReview(operation.id); $('file-review-group').open = true; });
  if (operation.kind === 'scan' && operation.result) addItemButton(toolbar, 'Ver análise', async () => { setView('protection'); displayResult(operation.result); });
  list.append(toolbar);
}

async function openOperation(id) {
  selectedOperationId = id; setView('history');
  try { renderOperationDetail(await optimizationRequest('/api/operations/item?id=' + encodeURIComponent(id))); $('operation-detail').scrollIntoView({ block: 'start' }); }
  catch (error) { $('operation-detail').classList.remove('hidden'); $('operation-title').textContent = 'Relatório indisponível'; $('operation-summary').textContent = error.message; $('operation-export').disabled = true; }
}

async function loadDashboard() {
  if (dashboardLoading) return;
  dashboardLoading = true;
  try {
    const data = await optimizationRequest('/api/dashboard');
    dashboardOperations = data.operations || []; dashboardReviewId = data.lastReviewId;
    const active = dashboardOperations.find(operation => operation.status === 'running');
    renderDashboardOperation(active || dashboardOperations[0], data.lastScan);
    if (data.space) renderSpaceMap(data.space);
    renderOperationHistory();
    $('dashboard-warning').classList.toggle('hidden', !data.warning); $('dashboard-warning').textContent = data.warning || '';
    if (selectedOperationId && $('history-view').classList.contains('hidden') === false && $('workspace-dialog').open) renderOperationDetail(await optimizationRequest('/api/operations/item?id=' + selectedOperationId));
    if (active?.kind === 'cleanup' && !observingCleanupId) void followCleanupOperation(active.id);
  } catch (error) { $('dashboard-warning').classList.remove('hidden'); $('dashboard-warning').textContent = 'Não foi possível atualizar o painel: ' + error.message; }
  finally { dashboardLoading = false; }
}

window.addEventListener('DOMContentLoaded', () => {
  for (const button of document.querySelectorAll('[data-open-view]')) button.addEventListener('click', () => setView(button.dataset.openView));
  $('dashboard-space-refresh').addEventListener('click', () => { setView('optimization'); void loadCleanupCandidates('all'); });
  $('dashboard-space-button').addEventListener('click', () => { setView('optimization'); void loadCleanupCandidates('all'); });
  $('dashboard-operation-action').addEventListener('click', () => {
    if (currentDashboardOperation?.kind === 'cleanup' && currentDashboardOperation.status === 'running') { setView('optimization'); void followCleanupOperation(currentDashboardOperation.id); }
    else if (currentDashboardOperation) void openOperation(currentDashboardOperation.id);
  });
  $('clear-space-filter').addEventListener('click', () => { spaceCategoryFilter = null; spaceFolderFilter = null; $('space-drilldown').classList.add('hidden'); renderCleanupCandidates(); });
  $('operation-export').addEventListener('click', async () => {
    try {
      const record = await optimizationRequest('/api/operations/export?id=' + encodeURIComponent($('operation-export').dataset.id));
      const url = URL.createObjectURL(new Blob([JSON.stringify(record, null, 2)], { type: 'application/json' }));
      const link = document.createElement('a'); link.href = url; link.download = 'AntiCyberVirus-' + record.id + '.json'; link.click(); setTimeout(() => URL.revokeObjectURL(url), 10000);
    } catch (error) { await showNotice(error.message); }
  });
  void loadDashboard(); setInterval(() => { void loadDashboard(); }, 2000);
  setInterval(() => { void refreshStatus(); }, 60000);
});

function insideSpaceFolder(file, folder) {
  const normal = value => value.split('\\').join('/').toLowerCase().replace(/\/+$/, '');
  return normal(file).startsWith(normal(folder) + '/');
}
function renderSpaceFolders(space) {
  const list = $('space-folders'); list.replaceChildren();
  const max = Math.max(1, ...(space.folders || []).map(item => item.bytes));
  for (const item of (space.folders || [])) {
    const button = document.createElement('button'); button.className = 'folder-map-row';
    appendText(button, 'span', item.path); appendText(button, 'b', formatBytes(item.bytes));
    const bar = document.createElement('i'); bar.style.width = item.bytes / max * 100 + '%'; button.append(bar);
    button.addEventListener('click', async () => {
      if (item.path === 'Outras pastas') return;
      spaceFolderFilter = item.path; spaceCategoryFilter = null;
      if (!cleanupReportId && dashboardReviewId) await restoreReview(dashboardReviewId);
      $('space-drilldown').classList.remove('hidden'); $('space-category-title').textContent = item.path;
      const largest = $('space-largest-list'); largest.replaceChildren();
      for (const file of (space.largest || []).filter(file => insideSpaceFolder(file.path, item.path))) {
        const card = document.createElement('article'); card.className = 'program-item'; const info = document.createElement('div'); appendText(info, 'strong', formatBytes(file.bytes)); appendText(info, 'code', file.path); card.append(info);
        if (window.antiCyberVirus?.showItem) addItemButton(card, 'Abrir localização', () => window.antiCyberVirus.showItem(file.path)); largest.append(card);
      }
      renderCleanupCandidates();
    }); list.append(button);
  }
  const similar = $('space-similar'); similar.replaceChildren();
  for (const group of (space.similar || [])) {
    const details = document.createElement('details'); details.className = 'advanced-options'; appendText(details, 'summary', group.length + ' arquivos com o mesmo nome e tamanho');
    for (const file of group) appendText(details, 'p', file); similar.append(details);
  }
  if (!space.similar?.length) appendText(similar, 'p', 'Nenhuma semelhança por nome e tamanho foi identificada no conjunto examinado.', 'hint');
}
