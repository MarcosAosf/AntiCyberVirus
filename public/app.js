const params = new URLSearchParams(location.search);
const token = params.get('token') || '';
const headers = { 'content-type': 'application/json', 'x-anticybervirus-token': token };
const $ = id => document.getElementById(id);
let activeJobId = null;
let cleanupReportId = null;
let cleanupCandidates = [];
let cleanupAvailabilityReason = null;

function setDot(id, good) { $(id).className = 'dot ' + (good ? 'good' : 'muted'); }
function setView(name) {
  document.querySelectorAll('[data-view-panel]').forEach(panel => panel.classList.toggle('hidden', panel.dataset.viewPanel !== name));
  document.querySelectorAll('[data-view]').forEach(button => button.classList.toggle('active', button.dataset.view === name));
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
  badge.textContent = flagged ? 'DETECÇÃO' : suspicious ? 'SUSPEITO' : test ? 'ASSINATURA DE TESTE' : report.result === 'partial' ? 'PARCIAL' : 'SEM DETECÇÃO';
  badge.className = 'badge ' + (flagged || suspicious ? 'danger' : test || report.result === 'partial' ? 'warning' : 'safe');
  const lines = [];
  if (report.files_scanned !== undefined) lines.push(report.files_scanned + ' arquivo(s) analisado(s)');
  if (report.access_errors) lines.push(report.access_errors + ' item(ns) sem acesso');
  if (report.roots && report.roots.length) lines.push('Unidades locais: ' + report.roots.join(', '));
  if (report.findings_count) lines.push('Detecções: ' + (report.findings_count.detected || 0) + ' · suspeitos: ' + (report.findings_count.suspicious || 0));
  if (report.own_engine) lines.push(report.own_engine.name + ' ' + report.own_engine.version);
  if (report.files_scanned === 1 && report.files?.[0]) lines.push('SHA-256: ' + report.files[0].sha256 + ' · veredito: ' + (report.files[0].own_engine?.verdict || 'sem classificação'));
  if (report.privacy) lines.push(report.privacy.file_content_uploaded ? 'Arquivo enviado para análise' : 'Análise local · nenhum envio');
  if (report.error) lines.push(report.error);
  $('result-summary').textContent = lines.join(' · ');
  $('result-detail').textContent = JSON.stringify(report, null, 2);
  const findings = $('finding-list');
  findings.replaceChildren();
  const listed = (report.files || []).filter(item => item.own_engine?.verdict !== 'no_detection' || (item.detections?.length ?? 0) > 0);
  for (const item of listed) {
    const card = document.createElement('article');
    card.className = 'finding-card';
    const titleNode = document.createElement('strong');
    titleNode.textContent = item.local_signature?.label || item.detections?.join(' · ') || item.own_engine?.verdict || 'Detecção';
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
    $('connection').textContent = 'LOCAL · CONECTADO';
    $('connection').className = 'pill connected';
    const d = data.defender;
    const dEnabled = d.available && d.AMServiceEnabled && d.AntivirusEnabled;
    const dRealtime = dEnabled && d.RealTimeProtectionEnabled;
    $('defender-state').textContent = !d.available ? 'Indisponível' : dRealtime ? 'Tempo real ativo' : dEnabled ? 'Verificação disponível' : 'Proteção inativa';
    $('defender-detail').textContent = d.available ? 'Modo: ' + (d.AMRunningMode || 'informação indisponível') + ' · Assinatura ' + (d.AntivirusSignatureVersion || 'n/d') : d.reason;
    setDot('defender-dot', dRealtime);
    $('clam-state').textContent = !data.clamav.available ? 'Indisponível' : data.clamav.databaseReady ? 'Instalado · pronto' : 'Instalado · inicializar';
    $('clam-detail').textContent = data.clamav.note;
    setDot('clam-dot', data.clamav.available);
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
  if (!window.antiCyberVirus) { alert('O seletor está disponível no aplicativo desktop AntiCyberVirus.'); return null; }
  return kind === 'file' ? window.antiCyberVirus.selectFile() : window.antiCyberVirus.selectTarget();
}

function showThreatPrompt(scanId, report) {
  const eligible = (report.files || []).filter(item => item.own_engine?.verdict !== 'no_detection' || (item.detections?.length ?? 0) > 0);
  if (!eligible.length) return;
  $('threat-title').textContent = eligible.length === 1 ? 'Uma detecção precisa da sua decisão' : eligible.length + ' detecções precisam da sua decisão';
  $('threat-summary').textContent = 'Selecione os arquivos que deseja mover para a quarentena. O conteúdo é conferido novamente antes de ser movido. Nada será removido sem sua escolha.';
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
    name.textContent = item.local_signature?.label || item.detections?.join(' · ') || item.own_engine?.verdict || 'Detecção';
    const filePath = document.createElement('code');
    filePath.textContent = item.path;
    detail.append(name, filePath);
    label.append(check, detail);
    list.append(label);
  }
  const dialog = $('threat-dialog');
  $('threat-quarantine-button').dataset.scanId = scanId;
  dialog.showModal();
}

async function runScan(body, button, title) {
  const buttons = [$('scan-button'), $('scan-computer-button'), $('dashboard-scan-button')].filter(Boolean);
  buttons.forEach(item => { item.disabled = true; });
  button.dataset.oldText = button.textContent;
  button.textContent = 'Analisando…';
  $('scan-cancel-button').classList.remove('hidden');
  $('scan-progress').classList.remove('hidden');
  $('scan-progress-text').classList.remove('hidden');
  $('scan-progress-text').textContent = 'Iniciando varredura…';
  $('scan-progress-text').classList.add('progress-label');
  try {
    const response = await fetch('/api/scan', { method: 'POST', headers, body: JSON.stringify(body) });
    const started = await response.json();
    if (!response.ok) throw new Error(started.error || 'Não foi possível iniciar a varredura.');
    activeJobId = started.id;
    const scanId = started.id;
    while (activeJobId) {
      await new Promise(resolve => setTimeout(resolve, 600));
      const statusResponse = await fetch('/api/scan/status?id=' + encodeURIComponent(activeJobId), { headers: { 'x-anticybervirus-token': token } });
      const status = await statusResponse.json();
      if (!statusResponse.ok) throw new Error(status.error || 'Não foi possível consultar o progresso.');
      const p = status.progress || {};
      const engineStage = p.stage === 'microsoft-defender' ? 'Microsoft Defender: ' : p.stage === 'clamav' ? 'ClamAV: ' : '';
      $('scan-progress-text').textContent = engineStage + (p.files_scanned || 0) + ' arquivos analisados · ' + (p.errors_count || 0) + ' itens sem acesso' + (p.current_path ? ' · ' + p.current_path : '');
      if (status.status === 'completed' || status.status === 'cancelled') {
        activeJobId = null;
        displayResult(status.result, title);
        $('dashboard-scan-state').textContent = status.result.cancelled ? 'Análise cancelada' : (status.result.findings_count?.detected || 0) + ' detecção(ões) confirmada(s)';
        $('dashboard-scan-detail').textContent = (status.result.files_scanned || 0) + ' arquivos · ' + new Date().toLocaleString('pt-BR');
        if (status.status === 'completed') showThreatPrompt(scanId, status.result);
        break;
      }
      if (status.status === 'failed') throw new Error(status.error || 'A varredura falhou.');
    }
  } catch (error) {
    activeJobId = null;
    displayResult({ result: 'partial', error: error.message }, 'Falha na análise');
  } finally {
    buttons.forEach(item => { item.disabled = false; });
    button.textContent = button.dataset.oldText;
    $('scan-cancel-button').classList.add('hidden');
    $('scan-progress').classList.add('hidden');
    $('scan-progress-text').classList.add('hidden');
    $('scan-progress-text').classList.remove('progress-label');
  }
}

function appendText(parent, tag, text, className = '') {
  const node = document.createElement(tag);
  node.textContent = text;
  if (className) node.className = className;
  parent.append(node);
  return node;
}

function renderCleanupCandidates() {
  const list = $('cleanup-list');
  list.replaceChildren();
  if (!cleanupCandidates.length) {
    appendText(list, 'p', cleanupAvailabilityReason || 'Nenhum arquivo sem acesso há pelo menos 6 meses foi encontrado nas áreas verificadas.', 'empty-state');
    $('cleanup-toolbar').classList.add('hidden');
    return;
  }
  $('cleanup-toolbar').classList.remove('hidden');
  for (const item of cleanupCandidates) {
    const card = document.createElement('article');
    card.className = 'program-item cleanup-item';
    const check = document.createElement('input');
    check.type = 'checkbox';
    check.className = 'cleanup-item-check';
    check.dataset.id = item.id;
    check.setAttribute('aria-label', 'Selecionar ' + item.path);
    check.addEventListener('change', updateCleanupSelection);
    const info = document.createElement('div');
    appendText(info, 'strong', item.category + ' · ' + formatBytes(item.bytes));
    appendText(info, 'small', 'Último acesso em ' + formatDate(item.lastAccessedAt) + ' · ' + item.ageDays + ' dia(s) sem acesso');
    appendText(info, 'code', item.path);
    card.append(check, info);
    list.append(card);
  }
  updateCleanupSelection();
}

function updateCleanupSelection() {
  const checks = [...document.querySelectorAll('.cleanup-item-check')];
  const selected = checks.filter(check => check.checked).length;
  $('cleanup-select-all').checked = checks.length > 0 && selected === checks.length;
  $('cleanup-trash-button').disabled = selected === 0 || selected > 100;
  $('cleanup-trash-button').textContent = selected > 100 ? 'Selecione até 100 itens por vez' : selected ? 'Enviar ' + selected + ' item(ns) à Lixeira' : 'Enviar selecionados à Lixeira';
}

async function loadCleanupCandidates() {
  const button = $('cleanup-scan-button');
  button.disabled = true;
  button.textContent = 'Procurando arquivos…';
  $('cleanup-status').textContent = 'Consultando o último acesso registrado pelo Windows nas pastas pessoais e temporárias…';
  $('cleanup-toolbar').classList.add('hidden');
  $('cleanup-list').replaceChildren();
  try {
    const response = await fetch('/api/cleanup/scan', { method: 'POST', headers, body: '{}' });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || 'Não foi possível analisar as pastas.');
    cleanupReportId = data.id;
    cleanupCandidates = Array.isArray(data.candidates) ? data.candidates : [];
    cleanupAvailabilityReason = data.availabilityReason || null;
    const roots = Array.isArray(data.roots) ? data.roots.length : 0;
    $('cleanup-status').textContent = cleanupCandidates.length + ' item(ns) sem acesso recente para revisar · ' + (data.visited || 0) + ' item(ns) verificados · ' + roots + ' pasta(s) examinadas' + (data.omitted ? ' · lista limitada; ' + data.omitted + ' não exibidos' : '') + (cleanupAvailabilityReason ? ' · ' + cleanupAvailabilityReason : '.');
    $('dashboard-cleanup-count').textContent = cleanupCandidates.length + ' item(ns) para revisar';
    $('dashboard-cleanup-detail').textContent = (data.visited || 0) + ' arquivos verificados · critério: último acesso registrado pelo Windows';
    renderCleanupCandidates();
  } catch (error) {
    $('cleanup-status').textContent = error.message;
    $('dashboard-cleanup-count').textContent = 'Análise não concluída';
  } finally {
    button.disabled = false;
    button.innerHTML = 'Procurar arquivos sem acesso recente <span>↗</span>';
  }
}

async function moveSelectedCleanupToTrash() {
  const ids = [...document.querySelectorAll('.cleanup-item-check:checked')].map(check => check.dataset.id);
  if (!ids.length || !cleanupReportId) return;
  if (!confirm('Enviar ' + ids.length + ' item(ns) selecionado(s) para a Lixeira do Windows? Você poderá restaurá-los pela Lixeira antes de esvaziá-la.')) return;
  const button = $('cleanup-trash-button');
  button.disabled = true;
  button.textContent = 'Enviando à Lixeira…';
  try {
    const response = await fetch('/api/cleanup/trash', { method: 'POST', headers, body: JSON.stringify({ scanId: cleanupReportId, ids, confirmed: true }) });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || 'Não foi possível enviar os itens à Lixeira.');
    const movedIds = new Set((data.moved || []).map(item => item.id));
    cleanupCandidates = cleanupCandidates.filter(item => !movedIds.has(item.id));
    $('cleanup-status').textContent = (data.moved || []).length + ' item(ns) enviado(s) à Lixeira.' + (data.failed?.length ? ' ' + data.failed.length + ' item(ns) não foram movidos; confira a seleção e tente novamente.' : '');
    renderCleanupCandidates();
    $('dashboard-cleanup-count').textContent = cleanupCandidates.length + ' item(ns) restantes para revisar';
  } catch (error) {
    $('cleanup-status').textContent = error.message;
    updateCleanupSelection();
  }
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
        restore.textContent = 'Restaurar';
        restore.addEventListener('click', async () => {
          if (!confirm('Restaurar este arquivo ao caminho original? Faça isso somente se considerar a detecção um falso positivo.')) return;
          restore.disabled = true;
          const result = await fetch('/api/quarantine/restore', { method: 'POST', headers, body: JSON.stringify({ id: item.id }) });
          const body = await result.json();
          if (!result.ok) alert(body.error || 'A restauração falhou.');
          await loadQuarantine();
        });
        card.append(restore);
      } else appendText(card, 'small', 'A amostra não foi encontrada no armazenamento local.');
      list.append(card);
    }
  } catch (error) { appendText(list, 'p', error.message, 'empty-state'); }
}

document.querySelectorAll('[data-view]').forEach(button => button.addEventListener('click', () => setView(button.dataset.view)));
$('dashboard-scan-button').addEventListener('click', () => { setView('protection'); $('scan-computer-button').click(); });
$('dashboard-cleanup-button').addEventListener('click', () => { setView('optimization'); loadCleanupCandidates(); });
$('select-target-button').addEventListener('click', async () => {
  try { const selected = await pickPath('target'); if (selected) $('target').value = selected; }
  catch (error) { displayResult({ result: 'partial', error: error.message }, 'Falha ao selecionar caminho'); }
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
  const selected = [...$('threat-items').querySelectorAll('input[type=checkbox]:checked')];
  if (!selected.length) { $('threat-summary').textContent = 'Selecione pelo menos um arquivo.'; return; }
  const button = $('threat-quarantine-button');
  button.disabled = true;
  button.textContent = 'Verificando e movendo…';
  const errors = [];
  for (const check of selected) {
    const response = await fetch('/api/quarantine', { method: 'POST', headers, body: JSON.stringify({ scanId: button.dataset.scanId, path: check.dataset.path, sha256: check.dataset.sha256 }) });
    const result = await response.json();
    if (!response.ok) errors.push(result.error || check.dataset.path);
  }
  button.disabled = false;
  button.textContent = 'Colocar selecionados em quarentena';
  $('threat-dialog').close();
  if (errors.length) alert('Alguns arquivos não foram movidos:\n' + errors.join('\n'));
  await loadQuarantine();
});
$('cleanup-scan-button').addEventListener('click', loadCleanupCandidates);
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
