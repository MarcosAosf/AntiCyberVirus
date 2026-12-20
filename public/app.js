const params = new URLSearchParams(location.search);
const token = params.get('token') || '';
const headers = { 'content-type': 'application/json', 'x-anticybervirus-token': token };
const $ = id => document.getElementById(id);
let activeJobId = null;
let cleanupReportId = null;
let cleanupCandidates = [];
let cleanupCurrentScope = 'all';
let catalogAvailable = false;
let catalogRevision = null;
let catalogOffset = 0;
let catalogRequest = 0;
let catalogLastSummary = null;

function setDot(id, good) { $(id).className = 'dot ' + (good ? 'good' : 'muted'); }
function setView(name) {
  const titles = { protection: 'Análise de arquivos', optimization: 'Espaço e limpeza', quarantine: 'Quarentena', history: 'Histórico e relatórios', tools: 'Ajustes e preferências' };
  $('main-menu').open = false;
  if (name === 'overview') { $('workspace-dialog').close(); return; }
  if (!titles[name]) return;
  document.querySelectorAll('[data-view-panel]').forEach(panel => panel.classList.toggle('hidden', panel.dataset.viewPanel !== name));
  $('workspace-title').textContent = titles[name];
  if (!$('workspace-dialog').open) $('workspace-dialog').showModal();
  $('workspace-dialog').querySelector('.workspace-content').scrollTop = 0;
  if (name === 'history') void loadDashboard();
  if (name === 'protection') void loadThreatCatalog();
}
let dialogQueue = Promise.resolve();
function showAppDialog(message, { title = 'Revisar ação', confirm = false, acceptLabel = 'Entendi', danger = false } = {}) {
  const operation = dialogQueue.then(() => new Promise(resolve => {
    const dialog = $('app-dialog');
    const previousFocus = document.activeElement;
    dialog.returnValue = '';
    $('app-dialog-title').textContent = title;
    $('app-dialog-message').textContent = message;
    $('app-dialog-cancel').classList.toggle('hidden', !confirm);
    $('app-dialog-accept').textContent = acceptLabel;
    $('app-dialog-accept').className = danger ? 'danger-button' : 'primary';
    dialog.addEventListener('close', () => {
      const accepted = dialog.returnValue === 'accept';
      if (previousFocus?.isConnected && !previousFocus.disabled) previousFocus.focus({ preventScroll: true });
      resolve(accepted);
    }, { once: true });
    dialog.showModal();
    (confirm ? $('app-dialog-cancel') : $('app-dialog-accept')).focus();
  }));
  dialogQueue = operation.catch(() => false);
  return operation;
}
function askConfirmation(message, options = {}) { return showAppDialog(message, { title: 'Confirmar ação', confirm: true, acceptLabel: 'Confirmar', ...options }); }
function showNotice(message) { return showAppDialog(message, { title: 'Confira esta informação' }); }

function verdictLabel(verdict) {
  return ({ suspicious: 'Suspeita heurística', detected: 'Detecção local', test_signature: 'Assinatura de teste', restored: 'Arquivo restaurado', no_detection: 'Sem detecção' })[verdict] || 'Item para revisar';
}
function formatDate(value) {
  if (!value) return 'Sem data disponível';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? 'Sem data disponível' : date.toLocaleDateString('pt-BR');
}
function formatBytes(value) {
  if (!Number.isFinite(value) || value < 0) return 'Tamanho indisponível';
  if (value < 1024) return value + ' B';
  const units = ['KB', 'MB', 'GB', 'TB'];
  let size = value / 1024;
  let unit = units[0];
  for (let index = 0; size >= 1024 && index < units.length - 1; index++) { size /= 1024; unit = units[index + 1]; }
  return size.toLocaleString('pt-BR', { maximumFractionDigits: 1 }) + ' ' + unit;
}
function displayResult(report, title = 'Resultado da varredura') {
  $('results-section').classList.remove('hidden');
  $('result-title').textContent = title;
  const flagged = report.result === 'detection';
  const suspicious = report.result === 'suspicious';
  const test = report.result === 'test_signature';
  const badge = $('result-badge');
  badge.textContent = flagged ? 'DETECÇÃO' : suspicious ? 'SUSPEITA HEURÍSTICA' : test ? 'ASSINATURA DE TESTE' : report.result === 'partial' ? 'PARCIAL' : 'SEM DETECÇÃO';
  badge.className = 'badge ' + (flagged || suspicious ? 'danger' : test || report.result === 'partial' ? 'warning' : 'safe');
  const lines = [];
  if (report.files_scanned !== undefined) lines.push(report.files_scanned + ' arquivo(s) analisado(s)');
  if (report.access_errors) lines.push(report.access_errors + ' item(ns) sem acesso');
  if (report.roots && report.roots.length) lines.push('Unidades locais: ' + report.roots.join(', '));
  if (report.findings_count) {
    lines.push('Detecções do motor próprio: ' + (report.findings_count.detected || 0) + ' · sinais heurísticos: ' + (report.findings_count.suspicious || 0));
    lines.push('Microsoft Defender: ' + engineResultLabel(report.defender, report.findings_count.defender));
    lines.push('ClamAV: ' + engineResultLabel(report.clamav, report.findings_count.clamav));
  }
  if (report.own_engine) lines.push(report.own_engine.name + ' ' + report.own_engine.version);
  if (report.files_scanned === 1 && report.files?.[0]) lines.push('SHA-256: ' + report.files[0].sha256 + ' · veredito: ' + verdictLabel(report.files[0].own_engine?.verdict));
  if (report.privacy) lines.push(report.privacy.file_content_uploaded ? 'Arquivo enviado para análise' : 'Análise local · nenhum envio');
  if (report.error) lines.push(report.error);
  if (report.alert_warning) lines.push(report.alert_warning);
  if (report.clamav?.findings_omitted) lines.push(report.clamav.findings_omitted + ' detecção(ões) do ClamAV fora dos detalhes; divida o alvo em análises menores para revisar os demais arquivos');
  $('result-summary').textContent = lines.join(' · ');
  $('result-detail').textContent = JSON.stringify(report, null, 2);
  const coverage = $('result-coverage'); coverage.replaceChildren();
  if (Number.isSafeInteger(report.clamav?.files_requested)) {
    const engine = report.clamav, total = engine.files_requested;
    const detail = document.createElement('details'); detail.className = 'engine-coverage';
    appendText(detail, 'summary', 'Cobertura do ClamAV · ' + engine.files_scanned + ' de ' + total + ' com resultado completo');
    const track = document.createElement('div'); track.className = 'engine-coverage-track'; track.setAttribute('role', 'img');
    const legend = document.createElement('div'); legend.className = 'engine-coverage-legend';
    const groups = [['scanned', 'Com resultado', engine.files_scanned], ['partial', 'Limites ou análise parcial', engine.files_partial], ['errors', 'Erros', engine.files_errors], ['pending', 'Não processados', engine.files_unprocessed]];
    track.setAttribute('aria-label', groups.map(([, name, value]) => name + ': ' + (value || 0)).join('; '));
    for (const [key, name, value] of groups) {
      const count = Number.isFinite(value) ? Math.max(0, value) : 0;
      const segment = document.createElement('span'); segment.className = key; segment.style.width = (total > 0 ? Math.min(100, count / total * 100) : 0) + '%'; segment.title = name + ': ' + count; track.append(segment);
      appendText(legend, 'span', name + ' · ' + count, key);
    }
    detail.append(track, legend);
    if (engine.findings_omitted) appendText(detail, 'p', engine.findings_omitted + ' detecção(ões) sem detalhes individuais. Divida o alvo em análises menores para revisar os demais arquivos.');
    coverage.append(detail);
  }
  if (report.coverage) {
    const p = document.createElement('p');
    p.textContent = 'Motor estático: ' + report.coverage.full_file_static + ' arquivo(s) com amostra completa · ' + report.coverage.partial_sample + ' com amostra parcial · ' + report.coverage.access_errors + ' erro(s).'; coverage.append(p);
    const reasons = report.coverage.partial_reasons || [];
    for (const reason of reasons.slice(0, 3)) appendText(coverage, 'p', reason);
    if (reasons.length > 3) {
      const more = document.createElement('details'); appendText(more, 'summary', 'Ver outros ' + (reasons.length - 3) + ' motivos de cobertura');
      for (const reason of reasons.slice(3)) appendText(more, 'p', reason);
      coverage.append(more);
    }
    const note = document.createElement('p'); note.textContent = report.coverage.note; coverage.append(note);
  }

  const findings = $('finding-list');
  findings.replaceChildren();
  const listed = (report.files || []).filter(item => item.own_engine?.verdict !== 'no_detection' || (item.detections?.length ?? 0) > 0);
  for (const item of listed) {
    const card = document.createElement('article');
    card.className = 'finding-card';
    const titleNode = document.createElement('strong');
    const heuristicReasons = (item.own_engine?.findings || []).filter(finding => finding.classification === 'suspicious').map(finding => finding.title);
    titleNode.textContent = item.local_signature?.label || item.detections?.join(' · ') || heuristicReasons.join(' · ') || verdictLabel(item.own_engine?.verdict);
    const pathNode = document.createElement('code');
    pathNode.textContent = item.path;
    card.append(titleNode, pathNode);
    findings.append(card);
  }
  $('results-section').scrollIntoView({ behavior: 'smooth', block: 'start' });
}

async function refreshStatus() {
  try {
    const response = await fetch('/api/status', { headers: { 'x-anticybervirus-token': token } });
    if (!response.ok) throw new Error('Falha de conexão');
    const data = await response.json();
    $('product-version').textContent = 'ANÁLISE LOCAL · ' + data.version;
    $('connection').textContent = 'LOCAL · CONECTADO';
    $('connection').className = 'pill connected';
    const d = data.defender;
    const dEnabled = d.available && d.AMServiceEnabled && d.AntivirusEnabled;
    const dRealtime = dEnabled && d.RealTimeProtectionEnabled;
    $('defender-state').textContent = !d.available ? 'Indisponível' : dRealtime ? 'Tempo real ativo' : dEnabled ? 'Verificação disponível' : 'Proteção inativa';
    $('defender-detail').textContent = d.available ? 'Modo: ' + (d.AMRunningMode || 'informação indisponível') + ' · Assinatura ' + (d.AntivirusSignatureVersion || 'n/d') : d.reason;
    setDot('defender-dot', dRealtime);
    $('clam-state').textContent = clamStateLabel(data.clamav);
    $('clam-detail').textContent = data.clamav.note;
    setDot('clam-dot', data.clamav.fresh && data.clamav.state === 'ready');
    $('local-state').textContent = 'Local e privada';
    $('local-detail').textContent = 'SHA-256, assinaturas e heurísticas';
    setDot('local-dot', true);
    $('own-state').textContent = data.ownEngine.active ? 'Ativo · ' + data.ownEngine.version : 'Indisponível';
    $('own-detail').textContent = data.ownEngine.mode;
    setDot('own-dot', data.ownEngine.active);
  } catch (error) {
    $('connection').textContent = 'DESCONECTADO';
    $('connection').className = 'pill disconnected';
    $('defender-state').textContent = 'Status indisponível';
    $('defender-detail').textContent = error.message;
  }
}

async function pickPath(kind) {
  if (!window.antiCyberVirus) { await showNotice('O seletor está disponível no aplicativo desktop AntiCyberVirus.'); return null; }
  return kind === 'file' ? window.antiCyberVirus.selectFile() : window.antiCyberVirus.selectTarget();
}

function showThreatPrompt(scanId, report) {
  const eligible = (report.files || []).filter(item => item.own_engine?.verdict !== 'no_detection' || (item.detections?.length ?? 0) > 0);
  if (!eligible.length) return;
  $('threat-title').textContent = eligible.length === 1 ? 'Um item precisa da sua revisão' : eligible.length + ' itens precisam da sua revisão';
  $('threat-summary').textContent = 'Suspeitas heurísticas são sinais, não confirmação de malware; valide o motivo e o publicador do arquivo. Selecione apenas o que deseja mover para a quarentena. O conteúdo será conferido novamente antes da ação.';
  const list = $('threat-items');
  list.replaceChildren();
  for (const item of eligible) {
    const label = document.createElement('label');
    label.className = 'threat-item';
    const check = document.createElement('input');
    check.type = 'checkbox';
    check.checked = item.own_engine?.verdict !== 'suspicious';
    check.dataset.path = item.path;
    check.dataset.sha256 = item.sha256;
    const detail = document.createElement('span');
    const name = document.createElement('strong');
    const heuristicReasons = (item.own_engine?.findings || []).filter(finding => finding.classification === 'suspicious').map(finding => finding.title);
    name.textContent = item.local_signature?.label || item.detections?.join(' · ') || heuristicReasons.join(' · ') || verdictLabel(item.own_engine?.verdict);
    const filePath = document.createElement('code');
    filePath.textContent = item.path;
    detail.append(name, filePath);
    label.append(check, detail);
    list.append(label);
  }
  const dialog = $('threat-dialog');
  $('threat-quarantine-button').dataset.scanId = scanId;
  if (!dialog.open) dialog.showModal();
}

async function runScan(body, button, title) {
  const buttons = [$('scan-button'), $('scan-quick-button'), $('scan-computer-button'), $('dashboard-scan-button')].filter(Boolean);
  buttons.forEach(item => { item.disabled = true; });
  button.dataset.oldText = button.textContent;
  button.textContent = 'Analisando…';
  $('scan-cancel-button').classList.remove('hidden');
  $('scan-progress').classList.remove('hidden');
  updateScanIndicator(null, 'Preparando arquivos…', 'Localizando arquivos para iniciar a análise.', true);
  try {
    body = { ...body, incremental: $('use-incremental').checked };
    const response = await fetch('/api/scan', { method: 'POST', headers, body: JSON.stringify(body) });
    const started = await response.json();
    const joinedExisting = response.status === 409 && Boolean(started.id);
    if (!response.ok && !joinedExisting) throw new Error(started.error || 'Não foi possível iniciar a varredura.');
    activeJobId = started.id;
    const scanId = started.id;
    if (joinedExisting) updateScanIndicator(null, 'Análise já em andamento', 'Conectando ao progresso da varredura ativa…', true);
    while (activeJobId) {
      await new Promise(resolve => setTimeout(resolve, 600));
      const statusResponse = await fetch('/api/scan/status?id=' + encodeURIComponent(activeJobId), { headers: { 'x-anticybervirus-token': token } });
      const status = await statusResponse.json();
      if (!statusResponse.ok) throw new Error(status.error || 'Não foi possível consultar o progresso.');
      const p = status.progress || {};
      const engineStage = p.stage === 'microsoft-defender' ? 'Microsoft Defender: ' : p.stage === 'clamav' ? 'ClamAV: ' : p.stage === 'clamav-update' ? 'Definições ClamAV: ' : p.stage === 'clamav-loading' ? 'Motor persistente: ' : '';
      if (p.stage === 'discovery') {
        updateScanIndicator(null, 'Preparando arquivos…', (p.files_discovered || 0).toLocaleString('pt-BR') + ' arquivo(s) localizados. O percentual começa quando a lista estiver pronta.', true);
      } else if (p.stage === 'clamav' && p.engine_files_total > 0) {
        const percent = Math.min(99, Math.floor((p.engine_files_scanned || 0) / p.engine_files_total * 100));
        updateScanIndicator(percent, 'ClamAV · motor persistente', (p.engine_files_scanned || 0) + ' de ' + p.engine_files_total + ' arquivos processados pelo ClamAV.', false);
      } else if (p.stage === 'microsoft-defender' || p.stage === 'clamav' || p.stage === 'clamav-update' || p.stage === 'clamav-loading') {
        updateScanIndicator(null, engineStage.trim() + 'verificação adicional', 'Este mecanismo não informa percentual próprio. ' + (p.files_scanned || 0).toLocaleString('pt-BR') + ' arquivos já passaram pelo motor local.', true);
      } else {
        const total = p.files_discovered || 0;
        const scanned = p.files_scanned || 0;
        const percent = total ? Math.min(99, Math.floor(scanned / total * 100)) : 0;
        updateScanIndicator(percent, 'Analisando arquivos…', scanned.toLocaleString('pt-BR') + ' de ' + total.toLocaleString('pt-BR') + ' arquivos · ' + (p.errors_count || 0) + ' sem acesso' + (p.current_path ? ' · ' + p.current_path : ''), false);
      }
      if (status.status === 'completed' || status.status === 'cancelled') {
        activeJobId = null;
        const finalPercent = status.status === 'completed' ? 100 : (p.files_discovered ? Math.floor((p.files_scanned || 0) / p.files_discovered * 100) : null);
        updateScanIndicator(finalPercent, status.status === 'cancelled' ? 'Análise cancelada' : 'Análise concluída', (status.result.files_scanned || 0).toLocaleString('pt-BR') + ' arquivo(s) analisados.', !Number.isFinite(finalPercent));
        displayResult(status.result, title);
        $('dashboard-scan-state').textContent = status.result.cancelled ? 'Análise cancelada' : ((status.result.findings_count?.detected || 0) + (status.result.findings_count?.defender || 0) + (status.result.findings_count?.clamav || 0)) + ' achado(s) dos motores (pode haver sobreposição)';
        $('dashboard-scan-detail').textContent = (status.result.files_scanned || 0) + ' arquivos · ' + new Date().toLocaleString('pt-BR');
        if (status.status === 'completed') showThreatPrompt(scanId, status.result);
        break;
      }
      if (status.status === 'failed') throw new Error(status.error || 'A varredura falhou.');
    }
  } catch (error) {
    activeJobId = null;
    updateScanIndicator(null, 'Análise interrompida', error.message, true);
    displayResult({ result: 'partial', error: error.message }, 'Falha na análise');
  } finally {
    buttons.forEach(item => { item.disabled = false; });
    button.textContent = button.dataset.oldText;
    $('scan-cancel-button').classList.add('hidden');
  }
}

function updateScanIndicator(percent, state, detail, indeterminate) {
  const ring = $('scan-progress-ring');
  const percentLabel = $('scan-progress-percent');
  ring.classList.toggle('is-indeterminate', Boolean(indeterminate));
  $('scan-progress-state').textContent = state;
  $('scan-progress-text').textContent = detail;
  percentLabel.textContent = Number.isFinite(percent) ? percent + '%' : '…';
  ring.style.setProperty('--scan-progress-angle', Number.isFinite(percent) ? Math.max(0, Math.min(100, percent)) * 3.6 + 'deg' : '0deg');
  if (Number.isFinite(percent)) {
    ring.setAttribute('aria-valuenow', String(Math.max(0, Math.min(100, percent))));
    ring.setAttribute('aria-valuetext', percent + '% · ' + state);
  } else {
    ring.removeAttribute('aria-valuenow');
    ring.setAttribute('aria-valuetext', state);
  }
}

function appendText(parent, tag, text, className = '') {
  const node = document.createElement(tag);
  node.textContent = text;
  if (className) node.className = className;
  parent.append(node);
  return node;
}

let cleanupJobId = null;
let cleanupRemoving = false;
let cleanupStopRequested = false;
let cleanupPrograms = null;

async function optimizationRequest(route, body) {
  const response = await fetch(route, body === undefined ? { headers } : { method: 'POST', headers, body: JSON.stringify(body) });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || 'Não foi possível concluir a operação.');
  return data;
}

function visibleOptimizationItems(items) {
  const search = $('cleanup-search').value.trim().toLocaleLowerCase('pt-BR');
  const minimum = Math.max(0, Number($('cleanup-min-size').value) || 0) * 1024 * 1024;
  const sort = $('cleanup-sort').value;
  return items.filter(item => (!search || (item.name || item.path || '').toLocaleLowerCase('pt-BR').includes(search)) && (minimum === 0 || (item.bytes ?? 0) >= minimum)).sort((a, b) => sort === 'name' ? (a.name || a.path).localeCompare(b.name || b.path) : sort === 'age' ? (a.mtimeMs ?? (Date.parse(a.lastUsedAt) || Infinity)) - (b.mtimeMs ?? (Date.parse(b.lastUsedAt) || Infinity)) : (b.bytes ?? -1) - (a.bytes ?? -1));
}

async function keepOptimizationItem(item, program = false) {
  try {
    await optimizationRequest('/api/optimization/preferences', { ignore: item.key });
    if (program) cleanupPrograms.items = cleanupPrograms.items.filter(other => other.key !== item.key);
    else cleanupCandidates = cleanupCandidates.filter(other => other.key !== item.key);
    renderCleanupCandidates(); renderPrograms();
  } catch (error) { $('cleanup-status').textContent = error.message; }
}

function addItemButton(parent, label, action) {
  const button = document.createElement('button'); button.className = 'secondary'; button.textContent = label;
  button.addEventListener('click', async () => {
    button.disabled = true;
    try { await action(); } catch (error) { $('cleanup-status').textContent = error.message; }
    finally { button.disabled = false; }
  });
  parent.append(button);
}

function renderCleanupCandidates() {
  const list = $('cleanup-list'); list.replaceChildren();
  $('file-review-count').textContent = cleanupCandidates.length + ' arquivo(s)';
  const visible = visibleOptimizationItems(cleanupCandidates).filter(item => (!spaceCategoryFilter || item.contentCategory === spaceCategoryFilter) && (!spaceFolderFilter || insideSpaceFolder(item.path, spaceFolderFilter)));
  $('cleanup-toolbar').classList.toggle('hidden', !visible.length);
  if (!visible.length) appendText(list, 'p', 'Nenhum arquivo corresponde aos critérios. Itens mantidos ficam fora das sugestões.', 'empty-state');
  for (const temporary of [true, false]) {
    const group = visible.filter(item => item.temporary === temporary);
    if (group.length) appendText(list, 'h3', temporary ? 'Temporários' : 'Arquivos pessoais · uso desconhecido');
    for (const item of group) {
      const card = document.createElement('article'); card.className = 'program-item cleanup-item';
      const check = document.createElement('input'); check.type = 'checkbox'; check.className = 'cleanup-item-check'; check.dataset.id = item.id;
      check.setAttribute('aria-label', 'Selecionar ' + item.path); check.addEventListener('change', updateCleanupSelection);
      const info = document.createElement('div');
      appendText(info, 'strong', item.category + ' · ' + formatBytes(item.bytes));
      appendText(info, 'small', 'Alterado em ' + formatDate(item.modifiedAt) + ' · ' + item.ageDays + ' dias sem alteração');
      appendText(info, 'p', item.reason); appendText(info, 'code', item.path);
      const actions = document.createElement('div'); actions.className = 'item-actions';
      addItemButton(actions, 'Manter', () => keepOptimizationItem(item));
      if (window.antiCyberVirus?.showItem) addItemButton(actions, 'Abrir localização', () => window.antiCyberVirus.showItem(item.path));
      card.append(check, info, actions); list.append(card);
    }
  }
  updateCleanupSelection();
}

function renderPrograms() {
  const list = $('programs-list'); list.replaceChildren();
  $('program-review-count').textContent = cleanupPrograms ? cleanupPrograms.items.filter(item => !item.protected).length + ' programa(s)' : 'Abrir inventário';
  if (!cleanupPrograms) { appendText(list, 'p', 'Clique em “Revisar programas” para listar os aplicativos.', 'empty-state'); return; }
  const protectedCount = cleanupPrograms.items.filter(item => item.protected).length;
  const cutoff = new Date(); const day = cutoff.getDate(); cutoff.setDate(1); cutoff.setMonth(cutoff.getMonth() - Number($('cleanup-months').value)); cutoff.setDate(Math.min(day, new Date(cutoff.getFullYear(), cutoff.getMonth()+1, 0).getDate()));
  const oldOnly = $('programs-old-only').checked;
  const items = visibleOptimizationItems(cleanupPrograms.items.filter(item => !item.protected && (!oldOnly || (item.lastUsedAt && Date.parse(item.lastUsedAt) < cutoff.getTime()))));
  $('programs-status').textContent = cleanupPrograms.usageCoverage + ' ' + cleanupPrograms.portableCoverage + ' ' + protectedCount + ' componentes fora das sugestões. ' + (cleanupPrograms.warnings || []).join(' ');
  if (!items.length) appendText(list, 'p', oldOnly ? 'Nenhum programa com observação antiga suficiente. Uso desconhecido não significa desuso.' : 'Nenhum aplicativo corresponde aos filtros.', 'empty-state');
  for (const item of items) {
    const card = document.createElement('article'); card.className = 'program-item';
    const info = document.createElement('div');
    appendText(info, 'strong', item.name + ' · ' + (item.bytes === null ? 'Tamanho desconhecido' : formatBytes(item.bytes) + ' estimados'));
    appendText(info, 'small', item.publisher + ' · ' + item.version);
    appendText(info, 'p', item.lastUsedAt ? 'Última execução observada: ' + formatDate(item.lastUsedAt) + '. ' + item.reason : 'Uso desconhecido. ' + item.reason);
    const actions = document.createElement('div'); actions.className = 'item-actions';
    addItemButton(actions, 'Manter', () => keepOptimizationItem(item, true));
    addItemButton(actions, 'Revisar desinstalação', async () => {
      if (!window.antiCyberVirus) throw new Error('Abra Configurações → Aplicativos → Aplicativos instalados no Windows.');
      await window.antiCyberVirus.openAppsSettings();
    });
    card.append(info, actions); list.append(card);
  }
}

function updateCleanupSelection() {
  const checks = [...document.querySelectorAll('.cleanup-item-check')];
  const selected = checks.filter(check => check.checked);
  $('cleanup-select-all').checked = checks.length > 0 && selected.length === checks.length;
  $('cleanup-select-all').indeterminate = selected.length > 0 && selected.length < checks.length;
  $('cleanup-trash-button').disabled = selected.length === 0 || !cleanupReportId;
  const ids = new Set(selected.map(check => check.dataset.id));
  const bytes = cleanupCandidates.filter(item => ids.has(item.id)).reduce((sum, item) => sum + item.bytes, 0);
  $('cleanup-trash-button').textContent = selected.length ? 'Enviar ' + selected.length + ' item(ns) (' + formatBytes(bytes) + ') à Lixeira' : 'Enviar selecionados à Lixeira';
}

function cleanupDuration(seconds) {
  if (seconds < 60) return seconds + ' s';
  const minutes = Math.floor(seconds / 60);
  return minutes + ' min ' + (seconds % 60) + ' s';
}

function updateCleanupProgress({ total, moved, failed, startedAt, state = 'running' }) {
  const processed = Math.min(total, moved.length + failed.length);
  const pending = Math.max(0, total - processed);
  const percent = total ? Math.floor(processed / total * 1000) / 10 : 0;
  const elapsed = Math.max(0, Math.floor((Date.now() - startedAt) / 1000));
  const active = state === 'running' || state === 'stopping';
  const title = state === 'stopping' ? 'Parando após o lote atual…' : state === 'stopped' ? 'Limpeza interrompida · progresso preservado' : state === 'error' ? 'Limpeza interrompida · confira os detalhes' : state === 'completed' ? (failed.length ? 'Concluída com falhas · revise os resultados' : 'Limpeza concluída') : 'Aguardando o Windows · lote de até 10 arquivos';
  $('cleanup-live-progress').classList.remove('hidden');
  $('cleanup-live-progress').classList.toggle('is-active', active);
  const ring = $('cleanup-progress-ring');
  ring.style.setProperty('--cleanup-success-angle', (total ? moved.length / total * 360 : 0) + 'deg');
  ring.style.setProperty('--cleanup-total-angle', (total ? processed / total * 360 : 0) + 'deg');
  ring.setAttribute('aria-valuenow', String(percent));
  ring.setAttribute('aria-valuetext', percent.toLocaleString('pt-BR') + '% · ' + processed + ' de ' + total + ' processados · ' + moved.length + ' enviados à Lixeira · ' + failed.length + ' falhas');
  $('cleanup-progress-percent').textContent = percent.toLocaleString('pt-BR') + '%';
  $('cleanup-live-state').textContent = title;
  $('cleanup-live-count').textContent = processed.toLocaleString('pt-BR') + ' de ' + total.toLocaleString('pt-BR') + ' arquivos processados';
  $('cleanup-moved-count').textContent = moved.length;
  $('cleanup-failed-count').textContent = failed.length;
  $('cleanup-pending-count').textContent = pending;
  const eta = active && processed && pending ? ' · restante estimado: ' + cleanupDuration(Math.ceil(elapsed / processed * pending)) : '';
  $('cleanup-live-time').textContent = 'Tempo decorrido: ' + cleanupDuration(elapsed) + eta;
  $('cleanup-live-bytes').textContent = formatBytes(moved.reduce((sum, item) => sum + (item.bytes || 0), 0)) + ' enviados à Lixeira';
  const results = $('cleanup-live-results');
  const key = moved.length + ':' + failed.length;
  if (results.dataset.counts !== key) {
    results.dataset.counts = key; results.replaceChildren();
    const recent = [...moved.slice(-5).map(item => ({ path: item.path, outcome: 'Enviado à Lixeira' })), ...failed.slice(-5).map(item => ({ path: item.path || item.id, outcome: item.uncertain ? 'Resultado sem confirmação: ' + item.error : 'Falha: ' + item.error }))];
    for (const item of recent) appendText(results, 'li', item.outcome + ' · ' + item.path);
    if (!recent.length) appendText(results, 'li', 'Aguardando o primeiro resultado do Windows.');
  }
  $('dashboard-cleanup-count').textContent = percent.toLocaleString('pt-BR') + '% · ' + processed + ' de ' + total + ' processados';
  $('dashboard-cleanup-detail').textContent = moved.length + ' na Lixeira · ' + failed.length + ' falhas · ' + pending + ' pendentes';
  $('dashboard-cleanup-progress').classList.remove('hidden');
  const bar = $('dashboard-cleanup-progress').querySelector('span');
  bar.style.animation = 'none'; bar.style.width = percent + '%';
}

async function loadCleanupCandidates(scope = 'all') {
  const buttons = ['cleanup-all-button','cleanup-scan-button','cleanup-temp-button','cleanup-programs-button','dashboard-temp-button'].map($);
  buttons.forEach(button => { button.disabled = true; });
  $('cleanup-live-progress').classList.add('hidden');
  cleanupCurrentScope = scope; cleanupReportId = null; cleanupCandidates = []; cleanupPrograms = null;
  renderCleanupCandidates(); renderPrograms();
  $('cleanup-progress').classList.remove('hidden'); $('cleanup-cancel-button').classList.remove('hidden');
  $('cleanup-progress-label').classList.remove('hidden');
  $('cleanup-status').textContent = 'Analisando. Nenhum arquivo será removido nesta etapa.';
  try {
    const started = await optimizationRequest('/api/cleanup/scan', { scope, months: Number($('cleanup-months').value), tempDays: Number($('cleanup-days').value), directory: $('cleanup-directory').value.trim() || undefined });
    cleanupJobId = started.id;
    while (cleanupJobId) {
      const job = await optimizationRequest('/api/cleanup/status?id=' + encodeURIComponent(cleanupJobId));
      $('cleanup-progress-label').textContent = (job.progress.visited || 0).toLocaleString('pt-BR') + ' itens examinados · ' + (job.progress.candidates || 0) + ' candidatos · ' + (job.progress.currentPath || 'Preparando…');
      if (job.status === 'failed') throw new Error(job.error || 'A análise falhou.');
      if (job.status === 'cancelled') { $('cleanup-status').textContent = 'Análise cancelada. Nenhum arquivo foi removido.'; break; }
      if (job.status === 'completed') {
        const data = job.result; cleanupReportId = data.id; cleanupCandidates = data.candidates; cleanupPrograms = data.programs || null;
        const warnings = [data.limitReached ? 'Limite de análise atingido.' : '', data.omitted ? data.omitted + ' candidatos fora do limite de exibição.' : '', data.accessErrors ? data.accessErrors + ' itens sem acesso.' : '', data.invalidDates ? data.invalidDates + ' datas inválidas ignoradas.' : '', data.programWarning || ''].filter(Boolean);
        $('cleanup-status').textContent = cleanupCandidates.length + ' arquivo(s) e ' + (cleanupPrograms?.items.filter(item => !item.protected).length || 0) + ' programa(s) para revisar. ' + warnings.join(' ');
        $('dashboard-cleanup-count').textContent = cleanupCandidates.length + ' arquivo(s) para revisar';
        $('dashboard-cleanup-detail').textContent = 'Análise concluída · temporários e arquivos pessoais exigem seleção.';
        $('file-review-group').open = scope !== 'programs'; $('program-review-group').open = scope === 'programs';
        if (data.space) renderSpaceMap(data.space);
        renderCleanupCandidates(); renderPrograms(); void loadDashboard(); break;
      }
      await new Promise(resolve => setTimeout(resolve, 400));
    }
  } catch (error) { $('cleanup-status').textContent = error.message; }
  finally {
    cleanupJobId = null; buttons.forEach(button => { button.disabled = false; });
    $('cleanup-progress').classList.add('hidden'); $('cleanup-cancel-button').classList.add('hidden'); $('cleanup-progress-label').classList.add('hidden');
  }
}

let observingCleanupId = null;
async function moveCleanupIdsToTrash(ids) {
  ids = [...new Set(ids)];
  if (!ids.length || !cleanupReportId || cleanupRemoving) return;
  const bytes = cleanupCandidates.filter(item => ids.includes(item.id)).reduce((sum, item) => sum + item.bytes, 0);
  if (!(await askConfirmation('Enviar ' + ids.length + ' arquivo(s), ' + formatBytes(bytes) + ', à Lixeira?\n\nEm pastas sincronizadas, a remoção pode se propagar para a nuvem. O espaço pode continuar ocupado até esvaziar a Lixeira.', { title: 'Revisar limpeza', acceptLabel: 'Enviar à Lixeira', danger: true }))) return;
  try {
    const operation = await optimizationRequest('/api/cleanup/start', { scanId: cleanupReportId, ids, confirmed: true });
    await followCleanupOperation(operation.id);
  } catch (error) { $('cleanup-status').textContent = error.message; }
}
async function followCleanupOperation(id) {
  if (observingCleanupId) return;
  observingCleanupId = id; cleanupRemoving = true; cleanupStopRequested = false;
  const controls = [...document.querySelectorAll('#cleanup-list button, #cleanup-list input, #cleanup-toolbar input, .optimization-controls input, .optimization-controls select')];
  const buttons = ['cleanup-all-button','cleanup-scan-button','cleanup-temp-button','cleanup-programs-button','cleanup-trash-button','dashboard-temp-button'].map($);
  [...controls, ...buttons].forEach(button => { button.disabled = true; });
  $('cleanup-cancel-button').classList.remove('hidden'); $('cleanup-cancel-button').textContent = 'Parar após o lote atual';
  try {
    while (true) {
      const operation = await optimizationRequest('/api/operations/item?id=' + encodeURIComponent(id));
      const { moved = [], failed = [] } = operation.outcome || {};
      const state = operation.status === 'running' ? (cleanupStopRequested ? 'stopping' : 'running') : operation.status === 'completed' ? 'completed' : operation.status === 'cancelled' ? 'stopped' : 'error';
      updateCleanupProgress({ total: operation.progress.total || 0, moved, failed, startedAt: Date.parse(operation.startedAt), state });
      $('cleanup-status').textContent = (moved.length + failed.length) + ' de ' + (operation.progress.total || 0) + ' processados · ' + moved.length + ' enviados à Lixeira · ' + failed.length + ' falhas.' + (cleanupStopRequested ? ' Parando após o lote atual…' : '');
      const removed = new Set([...moved, ...failed.filter(item => item.uncertain)].map(item => item.id));
      cleanupCandidates = cleanupCandidates.filter(item => !removed.has(item.id));
      if (operation.status !== 'running') {
        $('cleanup-status').textContent = (operation.status === 'cancelled' ? 'Limpeza interrompida após o lote atual. ' : '') + moved.length + ' itens enviados à Lixeira; ' + failed.length + ' falhas. ' + (operation.error || operation.recoveryMessage || '');
        if (failed.length) appendText($('cleanup-status'), 'p', failed.slice(0, 10).map(item => (item.path || '') + ': ' + item.error).join(' · '));
        break;
      }
      await new Promise(resolve => setTimeout(resolve, 600));
    }
  } catch { $('cleanup-status').textContent = 'A conexão foi interrompida. Os resultados ficam no histórico do serviço. Reabra o acompanhamento para consultar a operação antes de tentar novamente.'; }
  finally {
    observingCleanupId = null; cleanupRemoving = false;
    $('cleanup-cancel-button').classList.add('hidden'); $('cleanup-cancel-button').textContent = 'Cancelar';
    [...controls, ...buttons].forEach(button => { button.disabled = false; });
    renderCleanupCandidates(); await loadOptimizationPreferences(); void loadDashboard();
  }
}
async function moveSelectedCleanupToTrash() { await moveCleanupIdsToTrash([...document.querySelectorAll('.cleanup-item-check:checked')].map(check => check.dataset.id)); }
async function optimizeTemporaryFiles() { setView('optimization'); await loadCleanupCandidates('temporary'); }

async function loadOptimizationPreferences() {
  try {
    const preferences = await optimizationRequest('/api/optimization/preferences');
    $('observe-programs').checked = preferences.observation.enabled;
    $('observation-status').textContent = (preferences.observation.enabled ? 'Observação ativada' : 'Observação desativada') + (preferences.observation.since ? ' · histórico iniciado em ' + formatDate(preferences.observation.since) : '') + (preferences.observation.lastSampleAt ? ' · última amostra em ' + formatDate(preferences.observation.lastSampleAt) : '') + (preferences.observation.error ? ' · ' + preferences.observation.error : '');
    const list = $('cleanup-history'); list.replaceChildren();
    if (!preferences.history.length) appendText(list, 'p', 'Nenhuma limpeza registrada.', 'empty-state');
    for (const entry of preferences.history) appendText(list, 'p', formatDate(entry.at) + ' · ' + entry.moved + ' itens / ' + formatBytes(entry.bytes) + ' enviados à Lixeira · ' + entry.failed + ' falhas', 'hint');
  } catch (error) { $('observation-status').textContent = error.message; }
}

async function loadQuarantine() {
  const list = $('quarantine-list');
  list.replaceChildren();
  try {
    const response = await fetch('/api/quarantine', { headers: { 'x-anticybervirus-token': token } });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || 'Não foi possível ler a quarentena.');
    if (!(data.items || []).length) { appendText(list, 'p', 'Nenhum arquivo em quarentena.', 'empty-state'); return; }
    for (const item of data.items) {
      const card = document.createElement('article');
      card.className = 'program-item';
      const info = document.createElement('div');
      appendText(info, 'strong', item.source || 'Arquivo detectado');
      appendText(info, 'code', item.originalPath);
      appendText(info, 'small', formatDate(item.quarantinedAt) + ' · SHA-256 ' + item.sha256);
      card.append(info);
      if (item.present) {
        const restore = document.createElement('button');
        restore.className = 'secondary';
        restore.textContent = item.legacy ? 'Restaurar em…' : 'Restaurar';
        restore.addEventListener('click', async () => {
          if (!(await askConfirmation('Restaurar este arquivo ao caminho original? Faça isso somente se considerar a detecção um falso positivo.', { title: 'Restaurar arquivo?', acceptLabel: 'Restaurar' }))) return;
          let destination;
          if (item.legacy) {
            if (!window.antiCyberVirus?.selectRestoreDestination) { await showNotice('Use a versão desktop para escolher onde restaurar este item antigo.'); return; }
            destination = await window.antiCyberVirus.selectRestoreDestination(item.originalPath); if (!destination) return;
          }
          restore.disabled = true;
          try {
            const result = await fetch('/api/quarantine/restore', { method: 'POST', headers, body: JSON.stringify({ id: item.id, destination }) });
            const body = await result.json();
            if (!result.ok) await showNotice(body.error || 'A restauração falhou.');
            else if (body.warning) await showNotice(body.warning);
            void loadThreatCatalog(); void refreshProtection();
            await loadQuarantine();
          } catch { await showNotice('Não foi possível confirmar a restauração. Atualize a quarentena antes de tentar novamente.'); }
          finally { restore.disabled = false; }
        });
        card.append(restore);
      } else appendText(card, 'small', 'A amostra não foi encontrada no armazenamento local.');
      list.append(card);
    }
  } catch (error) { appendText(list, 'p', error.message, 'empty-state'); }
}

document.querySelectorAll('[data-view]').forEach(button => button.addEventListener('click', () => setView(button.dataset.view)));
$('dashboard-scan-button').addEventListener('click', () => { setView('protection'); $('scan-quick-button').click(); });
$('dashboard-temp-button').addEventListener('click', optimizeTemporaryFiles);
$('select-target-button').addEventListener('click', async () => {
  try { const selected = await pickPath('target'); if (selected) $('target').value = selected; }
  catch (error) { displayResult({ result: 'partial', error: error.message }, 'Falha ao selecionar caminho'); }
});
$('select-scan-file-button').addEventListener('click', async () => {
  try { const selected = await pickPath('file'); if (selected) $('target').value = selected; }
  catch (error) { displayResult({ result: 'partial', error: error.message }, 'Falha ao selecionar arquivo'); }
});
$('select-file-button').addEventListener('click', async () => {
  try { const selected = await pickPath('file'); if (selected) $('file-target').value = selected; }
  catch (error) { displayResult({ result: 'partial', error: error.message }, 'Falha ao selecionar arquivo'); }
});
$('scan-button').addEventListener('click', () => {
  const target = $('target').value.trim();
  if (!target) return $('target').focus();
  const engines = [];
  if ($('use-defender').checked) engines.push('defender');
  if ($('use-clam').checked) engines.push('clamav');
  runScan({ target, engines }, $('scan-button'), 'Resultado da varredura');
});
$('scan-quick-button').addEventListener('click', () => {
  const engines = [];
  if ($('use-defender').checked) engines.push('defender');
  if ($('use-clam').checked) engines.push('clamav');
  runScan({ scope: 'quick', engines }, $('scan-quick-button'), 'Resultado da análise rápida');
});
$('scan-computer-button').addEventListener('click', () => {
  const engines = [];
  if ($('use-defender').checked) engines.push('defender');
  if ($('use-clam').checked) engines.push('clamav');
  runScan({ scope: 'computer', engines }, $('scan-computer-button'), 'Análise dos discos internos');
});
$('scan-cancel-button').addEventListener('click', async () => {
  if (!activeJobId) return;
  $('scan-cancel-button').disabled = true;
  try {
    await fetch('/api/scan/cancel', { method: 'POST', headers, body: JSON.stringify({ id: activeJobId }) });
    $('scan-progress-text').textContent = 'Cancelando com segurança…';
  } finally { $('scan-cancel-button').disabled = false; }
});
$('threat-quarantine-button').addEventListener('click', async () => {
  const selected = [...$('threat-items').querySelectorAll('input[type=checkbox]:checked:not(:disabled)')];
  if (!selected.length) { $('threat-summary').textContent = 'Selecione pelo menos um arquivo.'; return; }
  const button = $('threat-quarantine-button');
  button.disabled = true; button.textContent = 'Verificando e movendo…';
  const errors = [];
  let moved = 0;
  try {
    for (const check of selected) {
      try {
        const response = await fetch('/api/quarantine', { method: 'POST', headers, body: JSON.stringify({ scanId: button.dataset.scanId, path: check.dataset.path, sha256: check.dataset.sha256 }) });
        const result = await response.json();
        if (!response.ok) { errors.push(result.error || check.dataset.path); continue; }
        moved++; check.checked = false; check.disabled = true;
        appendText(check.parentElement, 'small', 'Enviado à quarentena');
      } catch { errors.push('A conexão foi interrompida. Confira a quarentena antes de tentar novamente.'); break; }
    }
    if (errors.length) $('threat-summary').textContent = moved + ' item(ns) movido(s). Confira os demais: ' + errors.join(' · ');
    else $('threat-dialog').close();
    await loadQuarantine();
  } finally { button.disabled = false; button.textContent = 'Colocar selecionados em quarentena'; }
});
$('cleanup-scan-button').addEventListener('click', () => loadCleanupCandidates('files'));
$('cleanup-all-button').addEventListener('click', () => loadCleanupCandidates('all'));
$('cleanup-programs-button').addEventListener('click', () => loadCleanupCandidates('programs'));
$('cleanup-temp-button').addEventListener('click', optimizeTemporaryFiles);
$('cleanup-select-all').addEventListener('change', () => {
  document.querySelectorAll('.cleanup-item-check').forEach(check => { check.checked = $('cleanup-select-all').checked; });
  updateCleanupSelection();
});
$('cleanup-trash-button').addEventListener('click', moveSelectedCleanupToTrash);
$('refresh-quarantine-button').addEventListener('click', loadQuarantine);
$('file-scan-button').addEventListener('click', () => {
  const target = $('file-target').value.trim();
  if (!target) return $('file-target').focus();
  const engines = [];
  if ($('use-defender').checked) engines.push('defender');
  if ($('use-clam').checked) engines.push('clamav');
  runScan({ target, engines }, $('file-scan-button'), 'Análise local do arquivo');
});
$('file-target').addEventListener('keydown', event => { if (event.key === 'Enter') $('file-scan-button').click(); });
$('target').addEventListener('keydown', event => { if (event.key === 'Enter') $('scan-button').click(); });
refreshStatus();

$('cleanup-cancel-button').addEventListener('click', async () => {
  if (cleanupRemoving && observingCleanupId) {
    cleanupStopRequested = true;
    try { await optimizationRequest('/api/operations/cancel', { id: observingCleanupId }); } catch (error) { $('cleanup-status').textContent = error.message; }
    return;
  }
  if (!cleanupJobId) return;
  try { await optimizationRequest('/api/cleanup/cancel', { id: cleanupJobId }); } catch (error) { $('cleanup-status').textContent = error.message; }
});
for (const id of ['cleanup-search','cleanup-min-size','cleanup-sort','programs-old-only','cleanup-months']) $(id).addEventListener('input', () => { renderCleanupCandidates(); renderPrograms(); });
$('cleanup-select-folder').addEventListener('click', async () => {
  try {
    if (!window.antiCyberVirus?.selectCleanupFolder) throw new Error('Digite o caminho de uma pasta pessoal ou use a versão desktop.');
    const folder = await window.antiCyberVirus.selectCleanupFolder(); if (folder) $('cleanup-directory').value = folder;
  } catch (error) { $('cleanup-status').textContent = error.message; }
});
$('reset-kept').addEventListener('click', async () => {
  if (!(await askConfirmation('Voltar a sugerir todos os itens marcados como Manter?'))) return;
  try { await optimizationRequest('/api/optimization/preferences', { reset: true }); $('cleanup-status').textContent = 'Exceções removidas. Faça uma nova análise.'; } catch (error) { $('cleanup-status').textContent = error.message; }
});
$('observe-programs').addEventListener('change', async () => {
  try { await optimizationRequest('/api/optimization/preferences', { observe: $('observe-programs').checked }); } catch (error) { $('observation-status').textContent = error.message; }
  await loadOptimizationPreferences();
});
$('clear-observation').addEventListener('click', async () => {
  if (!(await askConfirmation('Apagar o histórico local de execução e desativar a observação?'))) return;
  try { await optimizationRequest('/api/optimization/preferences', { clearObservation: true }); cleanupPrograms = null; renderPrograms(); await loadOptimizationPreferences(); } catch (error) { $('observation-status').textContent = error.message; }
});
$('open-storage').addEventListener('click', async () => {
  try { if (window.antiCyberVirus?.openStorageSettings) await window.antiCyberVirus.openStorageSettings(); else $('cleanup-status').textContent = 'Abra Configurações → Sistema → Armazenamento no Windows.'; } catch (error) { $('cleanup-status').textContent = error.message; }
});
loadOptimizationPreferences();

for (const button of document.querySelectorAll('[data-setting]')) button.addEventListener('click', async () => {
  button.disabled = true;
  try {
    if (!window.antiCyberVirus?.openWindowsSettings) throw new Error('Abra a versão desktop para acessar esta página do Windows.');
    await window.antiCyberVirus.openWindowsSettings(button.dataset.setting);
    $('tools-status').textContent = 'A página foi solicitada ao Windows. Confira as opções disponíveis na janela de Configurações.';
  } catch (error) { $('tools-status').textContent = error.message; }
  finally { button.disabled = false; }
});

$('workspace-close').addEventListener('click', () => $('workspace-dialog').close());

function engineResultLabel(engine, count = 0) {
  if (!engine) return 'Não executado';
  const label = { completed: 'Concluído', no_detection: 'Sem detecção', detection: 'Detecção', partial: 'Cobertura parcial', cancelled: 'Cancelado', scan_error: 'Falha na análise', unavailable: 'Indisponível', unavailable_or_error: 'Indisponível ou com erro', possible_detection_or_error: 'Resultado inconclusivo' }[engine.status] || 'Resultado indisponível';
  return label + (['completed', 'no_detection', 'detection'].includes(engine.status) ? ' · ' + count + ' achado(s)' : '') + (engine.message ? ' · ' + engine.message : '') + (engine.definitions_fresh === false ? ' · definições desatualizadas' : '');
}
function clamStateLabel(state) {
  return ({ integrity_failed: 'Integridade inválida', ready: 'Definições atualizadas', updating: 'Atualizando definições…', stale: 'Definições sem atualização confirmada', missing: 'Preparar definições', unavailable: 'Indisponível' })[state.state] || 'Estado desconhecido';
}
let protectionLoading = false;
let monitorReportId = null;
let monitorFindingId = null;
async function refreshProtection() {
  if (protectionLoading) return;
  protectionLoading = true;
  try {
    const data = await optimizationRequest('/api/protection'); const m = data.monitor, c = data.clamav;
    renderEnginePreparation(data.engine);
    if (data.threats) {
      applyCatalogSummary(data.threats);
      if (catalogRevision !== data.threats.revision && $('workspace-dialog').open && !$('protection-view').classList.contains('hidden')) void loadThreatCatalog();
    } else catalogAvailable = false;
    $('monitor-enabled').checked = m.enabled;
    $('monitor-state').textContent = !m.enabled ? 'Monitoramento desativado' : m.initializing ? 'Preparando pastas…' : m.running ? 'Analisando arquivo alterado…' : m.warning ? 'Monitoramento com ressalvas' : 'Acompanhando mudanças';
    $('monitor-summary').textContent = m.currentPath || (m.enabled ? m.roots.length + ' pasta(s) disponível(is) · eventos e conferência periódica' : 'Ative para acompanhar Downloads, Área de Trabalho, inicialização e unidades removíveis reconhecidas pelo Windows.');
    $('monitor-queued').textContent = m.queued; $('monitor-processed').textContent = m.processed; $('monitor-dropped').textContent = m.dropped;
    $('monitor-warning').textContent = m.warning || ''; $('monitor-warning').classList.toggle('hidden', !m.warning);
    $('monitor-note').textContent = m.note;
    $('service-state').textContent = data.service?.resident ? 'Serviço residente ativo · fechar a janela mantém a proteção em segundo plano. Use o ícone próximo ao relógio para abrir ou encerrar.' : 'Execução vinculada ao processo atual. Não há serviço do sistema instalado.';
    monitorFindingId = m.lastFinding?.operationId;
    $('monitor-finding').classList.toggle('hidden', !monitorFindingId || catalogAvailable);
    if (monitorFindingId && !catalogAvailable) {
      $('monitor-warning').classList.remove('hidden');
      $('monitor-warning').textContent = (m.warning ? m.warning + ' ' : '') + m.findings + ' análise(s) com achados registrados. Último: ' + verdictLabel(m.lastFinding.result) + ' · ' + m.lastFinding.path + '. Revise antes de agir.';
    }

    const roots = $('monitor-roots'); roots.replaceChildren();
    for (const root of m.roots) { const li = document.createElement('li'); li.textContent = root; roots.append(li); }
    monitorReportId = m.last?.operationId; $('monitor-report').classList.toggle('hidden', !monitorReportId);
    $('definitions-state').textContent = c.note + (c.checkedAt ? ' Última conferência: ' + new Date(c.checkedAt).toLocaleString('pt-BR') + '.' : '') + (c.nextAttemptAt ? ' Nova tentativa após ' + new Date(c.nextAttemptAt).toLocaleString('pt-BR') + '.' : '');
    $('definitions-error').textContent = [c.error, data.engine?.error ? 'Motor isolado: ' + data.engine.error : null].filter(Boolean).join(' ');
    if (data.engine?.state === 'ready') $('definitions-state').textContent += ' Motor persistente carregado · ' + (data.engine.info?.signatures || 0).toLocaleString('pt-BR') + ' assinaturas · ' + data.engine.filesScanned + ' arquivo(s) processados.';
    if (data.engine?.state === 'ready' && data.engine.info?.isolation?.mode === 'appcontainer') $('definitions-state').textContent += ' Parser em AppContainer sem capacidades de rede · ' + data.engine.info.isolation.memoryMiB + ' MiB de memória · ' + data.engine.info.isolation.cpuPercent + '% da capacidade total de CPU.';
    if (data.engine?.cleanupWarning) $('definitions-error').textContent += ' ' + data.engine.cleanupWarning;
    $('definitions-update').disabled = !c.available || c.state === 'updating';
    $('clam-state').textContent = data.engine?.state === 'failed' ? 'Motor isolado indisponível' : data.engine?.state === 'loading' ? 'Preparando motor isolado' : clamStateLabel(c);
    $('clam-detail').textContent = c.note + (data.engine?.state === 'ready' && data.engine.info?.isolation?.mode === 'appcontainer' ? ' Parser isolado em AppContainer.' : ' O parser isolado é preparado ao iniciar uma análise.');
    setDot('clam-dot', c.fresh && c.state === 'ready' && !['failed', 'loading'].includes(data.engine?.state));
  } catch (error) { $('monitor-warning').classList.remove('hidden'); $('monitor-warning').textContent = 'Estado do monitor indisponível: ' + error.message; }
  finally { protectionLoading = false; }
}
$('monitor-enabled').addEventListener('change', async () => {
  const control = $('monitor-enabled'); control.disabled = true;
  try { await optimizationRequest('/api/protection/monitor', { enabled: control.checked }); }
  catch (error) { await showNotice(error.message); }
  finally { control.disabled = false; await refreshProtection(); }
});
$('definitions-update').addEventListener('click', async () => {
  $('definitions-update').disabled = true;
  try { await optimizationRequest('/api/clamav/update', {}); }
  catch (error) { await showNotice(error.message); }
  finally { await refreshProtection(); }
});
$('monitor-report').addEventListener('click', () => { if (monitorReportId) { setView('history'); void openOperation(monitorReportId); } });
void refreshProtection(); setInterval(() => { void refreshProtection(); }, 2000);

$('monitor-finding').addEventListener('click', async () => {
  if (catalogAvailable) { openThreatCatalog(); return; }
  if (!monitorFindingId) return;
  try { const operation = await optimizationRequest('/api/operations/item?id=' + encodeURIComponent(monitorFindingId)); showThreatPrompt(operation.id, operation.result); }
  catch (error) { await showNotice(error.message); }
});

async function refreshBackgroundSettings() {
  if (!window.antiCyberVirus?.backgroundSettings) return;
  try {
    const settings = await window.antiCyberVirus.backgroundSettings();
    $('startup-option').classList.toggle('hidden', !settings.resident);
    $('startup-enabled').checked = settings.startup;
  } catch { /* Connection state is shown by the service panel. */ }
}
$('startup-enabled').addEventListener('change', async () => {
  const control = $('startup-enabled'); control.disabled = true;
  try { const value = await window.antiCyberVirus.setStartup(control.checked); control.checked = value.startup; }
  catch (error) { await showNotice(error.message); await refreshBackgroundSettings(); }
  finally { control.disabled = false; }
});
void refreshBackgroundSettings();

function renderEnginePreparation(engine) {
  const value = engine?.state === 'loading' ? engine.preparation : null;
  $('engine-preparation').classList.toggle('hidden', !value);
  if (!value) return;
  $('engine-preparation-phase').textContent = ({ 'checking-runtime': 'Conferindo componentes oficiais', planning: 'Planejando cópias privadas', 'checking-space': 'Conferindo espaço disponível', copying: 'Copiando e conferindo componentes', verifying: 'Validando o runtime copiado', loading: 'Carregando motor e assinaturas' })[value.phase] || 'Preparando motor isolado';
  const percent = value.phase === 'copying' && Number.isFinite(value.percent) ? Math.max(0, Math.min(100, value.percent)) : null;
  if (percent === null) $('engine-preparation-progress').removeAttribute('value'); else $('engine-preparation-progress').value = percent;
  $('engine-preparation-percent').textContent = percent === null ? '' : percent + '%';
  $('engine-preparation-detail').textContent = value.phase === 'copying' ? value.filesCompleted + ' de ' + value.filesTotal + ' componente(s) conferidos · ' + formatBytes(value.bytesCompleted) + ' de ' + formatBytes(value.bytesTotal) : value.phase === 'loading' ? 'A carga das assinaturas não informa uma porcentagem exata. Aguarde ou cancele a análise.' : 'Preparação das cópias do motor; a análise dos arquivos começa depois desta etapa.';
}
function applyCatalogSummary(summary) {
  catalogAvailable = summary.available; catalogLastSummary = summary;
  $('threat-pending-count').textContent = summary.available ? summary.attention : 'indisponível';
  $('open-threats').classList.toggle('has-alerts', summary.attention > 0 || !summary.available);
  $('catalog-summary').textContent = summary.total + ' registro(s) · ' + summary.attention + ' para revisar · ' + summary.quarantined + ' em quarentena · ' + summary.reviewed + ' revisados';
  const capacity = summary.capacity;
  $('catalog-capacity-label').textContent = capacity ? capacity.used + ' de ' + capacity.limit + ' posições · ' + capacity.free + ' livres' + (capacity.invalid ? ' · ' + capacity.invalid + ' registro(s) inválido(s) preservado(s)' : '') : 'Indisponível';
  $('catalog-meter').max = capacity?.limit || 3000; $('catalog-meter').value = capacity?.used || 0;
  $('catalog-meter').setAttribute('aria-valuetext', $('catalog-capacity-label').textContent);
  $('export-threats').disabled = !summary.available;
  $('threat-catalog-warning').textContent = summary.warning || '';
  $('threat-catalog-warning').classList.toggle('hidden', !summary.warning);
}
function openThreatCatalog() { setView('protection'); $('threat-catalog').scrollIntoView({ block: 'start' }); }
async function catalogAction(record, action, button) {
  const quarantine = action === 'quarantine';
  const message = quarantine ? 'Mover este arquivo para a quarentena? O conteúdo será conferido novamente.\n\n' + record.path : 'Marcar este achado como revisado? O arquivo continua sendo verificado e uma nova detecção volta a pedir revisão.';
  if (!(await askConfirmation(message, { title: quarantine ? 'Quarentena' : 'Registrar revisão', acceptLabel: quarantine ? 'Mover para quarentena' : 'Marcar revisado', danger: quarantine }))) return;
  button.disabled = true;
  try {
    const result = await optimizationRequest(quarantine ? '/api/quarantine' : '/api/threats/review', quarantine ? { threatId: record.id } : { id: record.id });
    if (result.warning) await showNotice(result.warning);
  } catch (error) { await showNotice(error.message); }
  finally { button.disabled = false; await loadThreatCatalog(); void refreshProtection(); }
}
async function loadThreatCatalog() {
  const request = ++catalogRequest;
  $('refresh-threats').disabled = true;
  try {
    const response = await fetch('/api/threats?filter=' + encodeURIComponent($('threat-filter').value) + '&offset=' + catalogOffset, { headers: { 'x-anticybervirus-token': token } });
    const data = await response.json();
    if (request !== catalogRequest) return;
    if (!response.ok && !data.summary) throw new Error(data.error || 'Catálogo indisponível.');
    if (catalogOffset >= data.total && catalogOffset > 0) { catalogOffset = Math.max(0, catalogOffset - 50); void loadThreatCatalog(); return; }
    applyCatalogSummary(data.summary); catalogRevision = data.summary.revision;
    const list = $('threat-catalog-list'); list.replaceChildren();
    for (const record of data.items || []) {
      const card = document.createElement('article'); card.className = 'catalog-item';
      const heading = document.createElement('div'); heading.className = 'catalog-item-heading';
      appendText(heading, 'strong', record.labels?.[0] || verdictLabel(record.verdict));
      appendText(heading, 'span', ({ pending: 'Para revisar', reviewed: 'Revisado', quarantined: 'Em quarentena', restored: 'Restaurado · revisar' })[record.state] || 'Verificar', 'badge ' + (['pending', 'restored'].includes(record.state) ? 'warning' : 'safe'));
      card.append(heading); appendText(card, 'code', record.path);
      appendText(card, 'small', verdictLabel(record.verdict) + ' · ' + record.occurrences + ' ocorrência(s) · último registro: ' + formatDate(record.lastSeen));
      const details = document.createElement('details'); appendText(details, 'summary', 'Identidade e motivos'); appendText(details, 'code', 'SHA-256: ' + record.sha256);
      for (const label of record.labels || []) appendText(details, 'p', label);
      if (record.restoredTo) appendText(details, 'p', 'Restaurado em: ' + record.restoredTo);
      card.append(details);
      const actions = document.createElement('div'); actions.className = 'catalog-actions';
      if (record.state !== 'quarantined') {
        const scan = document.createElement('button'); scan.className = 'secondary'; scan.textContent = 'Reanalisar'; scan.addEventListener('click', () => { $('target').value = record.path; $('scan-button').click(); }); actions.append(scan);
        if (record.verdict !== 'restored') { const move = document.createElement('button'); move.className = 'danger-button'; move.textContent = 'Quarentena…'; move.addEventListener('click', () => { void catalogAction(record, 'quarantine', move); }); actions.append(move); }
        if (['pending', 'restored'].includes(record.state)) { const review = document.createElement('button'); review.className = 'secondary'; review.textContent = 'Marcar revisado'; review.addEventListener('click', () => { void catalogAction(record, 'review', review); }); actions.append(review); }
      } else { const view = document.createElement('button'); view.className = 'secondary'; view.textContent = 'Ver quarentena'; view.addEventListener('click', () => { setView('quarantine'); void loadQuarantine(); }); actions.append(view); }
      card.append(actions); list.append(card);
      if (record.state === 'reviewed') {
        const maintenance = document.createElement('details'); maintenance.className = 'advanced-options'; appendText(maintenance, 'summary', 'Manutenção do registro');
        const remove = document.createElement('button'); remove.className = 'secondary'; remove.textContent = 'Remover registro…';
        const revision = data.summary.revision;
        remove.addEventListener('click', async () => {
          if (!(await askConfirmation('Remover este registro revisado do catálogo? O arquivo e a quarentena serão preservados. Uma nova detecção será registrada novamente.\n\n' + record.path, { title: 'Remover registro revisado', acceptLabel: 'Remover registro' }))) return;
          remove.disabled = true;
          try { await optimizationRequest('/api/threats/remove', { id: record.id, revision }); }
          catch (error) { await showNotice(error.message); }
          finally { await loadThreatCatalog(); void refreshProtection(); }
        });
        maintenance.append(remove); card.append(maintenance);
      }
    }
    if (!(data.items || []).length) appendText(list, 'p', data.summary.available ? 'Nenhum achado neste filtro. Os próximos achados serão preservados aqui.' : 'O catálogo está indisponível. Confira a mensagem acima.', 'empty-state');
    $('threat-previous').disabled = !catalogOffset; $('threat-next').disabled = !data.hasMore;
    $('threat-page').textContent = data.total ? (catalogOffset + 1) + '–' + Math.min(catalogOffset + 50, data.total) + ' de ' + data.total : '0 registros';
  } catch (error) { if (request === catalogRequest) { $('threat-catalog-warning').classList.remove('hidden'); $('threat-catalog-warning').textContent = error.message; } }
  finally { if (request === catalogRequest) $('refresh-threats').disabled = false; }
}
$('open-threats').addEventListener('click', openThreatCatalog);
$('refresh-threats').addEventListener('click', () => { void loadThreatCatalog(); });
$('threat-filter').addEventListener('change', () => { catalogOffset = 0; void loadThreatCatalog(); });
$('threat-previous').addEventListener('click', () => { catalogOffset = Math.max(0, catalogOffset - 50); void loadThreatCatalog(); });
$('threat-next').addEventListener('click', () => { catalogOffset += 50; void loadThreatCatalog(); });
$('export-threats').addEventListener('click', async () => {
  $('export-threats').disabled = true;
  try {
    const report = await optimizationRequest('/api/threats/export');
    const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' }));
    const link = document.createElement('a'); link.href = url; link.download = 'AntiCyberVirus-alertas-' + new Date().toISOString().slice(0, 10) + '.json'; link.click(); setTimeout(() => URL.revokeObjectURL(url), 10000);
  } catch (error) { await showNotice(error.message); }
  finally { $('export-threats').disabled = !catalogAvailable; }
});
