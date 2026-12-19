const { app, BrowserWindow, dialog, ipcMain, shell, screen, Tray, Menu, nativeImage } = require('electron');
const { spawn, execFile } = require('node:child_process');
const { existsSync, mkdirSync, writeFileSync } = require('node:fs');
const path = require('node:path');
const { verifyRuntime } = require('../runtime-integrity.cjs');
const clamPackage = require('../assets/clamav-package.json');
const productVersion = require('../package.json').version;
if (process.env.ANTICYBERVIRUS_TEST_SOFTWARE_RENDERING === '1') app.disableHardwareAcceleration();

const desktopProfile = path.join(process.env.LOCALAPPDATA || app.getPath('appData'), 'AntiCyberVirus', 'Desktop');
mkdirSync(desktopProfile, { recursive: true });
app.setPath('userData', desktopProfile);

let service = null;
let mainWindow = null;
let clamavRoot = null;
let trustedOrigin = null;
let residentSession = null;
let tray = null;
let quitting = false;
let watchdog = null;
let recoveringService = false;
let serviceFailures = [];
const attachedLifetime = process.env.ANTICYBERVIRUS_TEST_LIFETIME === '1';
const residentClient = require('./resident.cjs');
const dataDirectory = path.dirname(desktopProfile);
function loginOptions() { return { path: app.getPath('exe'), args: app.isPackaged ? ['--background'] : [app.getAppPath(), '--background'] }; }
function loginSettings() { return app.getLoginItemSettings(loginOptions()); }
function showMainWindow() {
  if (!mainWindow && residentSession) createWindow(residentSession.url);
  if (mainWindow) { if (mainWindow.isMinimized()) mainWindow.restore(); mainWindow.show(); mainWindow.focus(); }
}
function trayIcon() {
  const size = 32, bitmap = Buffer.alloc(size * size * 4);
  for (let y = 3; y < 29; y++) for (let x = 4; x < 28; x++) {
    if (y < 18 || Math.abs(x - 15.5) < (29 - y) * 1.1) {
      const offset = (y * size + x) * 4; bitmap[offset] = 125; bitmap[offset + 1] = 220; bitmap[offset + 2] = 106; bitmap[offset + 3] = 255;
      if ((x >= 9 && x <= 15 && Math.abs(y - (x + 4)) < 2) || (x >= 14 && x <= 23 && Math.abs(y - (33 - x)) < 2)) { bitmap[offset] = 35; bitmap[offset + 1] = 55; bitmap[offset + 2] = 20; }
    }
  }
  return nativeImage.createFromBitmap(bitmap, { width: size, height: size, scaleFactor: 1 });
}
async function quitProtection() {
  quitting = true;
  try {
    if (residentSession) await residentClient.shutdown(residentSession);
    quitting = true; clearInterval(watchdog); app.quit();
  } catch (error) { quitting = false; await dialog.showMessageBox(mainWindow || undefined, { type: 'info', title: 'Proteção em andamento', message: error.message }); }
}
function refreshTray() {
  if (!tray) return;
  tray.setContextMenu(Menu.buildFromTemplate([
    { label: 'Abrir AntiCyberVirus', click: showMainWindow },
    { label: recoveringService ? 'Recuperando serviço…' : 'Serviço de proteção residente', enabled: false },
    { type: 'separator' },
    { label: 'Iniciar com o Windows', type: 'checkbox', checked: loginSettings().openAtLogin, click: item => { app.setLoginItemSettings({ ...loginOptions(), openAtLogin: item.checked }); refreshTray(); } },
    { type: 'separator' },
    { label: 'Encerrar proteção e aplicativo', click: () => { void quitProtection(); } },
  ]));
}
function createTray() {
  tray = new Tray(trayIcon()); tray.setToolTip('AntiCyberVirus · proteção em segundo plano');
  tray.on('double-click', showMainWindow); refreshTray();
}
async function watchService() {
  if (quitting || recoveringService || attachedLifetime) return;
  const live = await residentClient.connect(dataDirectory);
  if (live && live.version === productVersion) { residentSession = live; return; }
  serviceFailures = serviceFailures.filter(time => Date.now() - time < 60000);
  if (serviceFailures.length >= 3) { tray?.setToolTip('AntiCyberVirus · serviço indisponível; nova tentativa em breve'); return; }
  recoveringService = true; refreshTray();
  try {
    const previous = residentSession?.url;
    const url = await startService();
    if (mainWindow && previous !== url) { trustedOrigin = new URL(url).origin; await mainWindow.loadURL(url); }
    tray?.setToolTip('AntiCyberVirus · serviço recuperado');
  } catch (error) { serviceFailures.push(Date.now()); tray?.setToolTip('AntiCyberVirus · serviço indisponível'); }
  finally { recoveringService = false; refreshTray(); }
}

function handleLocal(channel, handler) {
  ipcMain.handle(channel, (event, ...args) => {
    if (!mainWindow || event.sender !== mainWindow.webContents || !event.senderFrame || new URL(event.senderFrame.url).origin !== trustedOrigin) throw new Error('Origem da solicitação inválida.');
    return handler(event, ...args);
  });
}

function findClamScan(directory, depth = 0) {
  if (!existsSync(directory) || depth > 3) return null;
  const direct = path.join(directory, 'clamscan.exe');
  if (existsSync(direct)) return directory;
  try {
    for (const entry of require('node:fs').readdirSync(directory, { withFileTypes: true })) {
      if (entry.isDirectory()) {
        const found = findClamScan(path.join(directory, entry.name), depth + 1);
        if (found) return found;
      }
    }
  } catch { /* O pacote pode conter diretórios sem acesso. */ }
  return null;
}

function ensureClamAV() {
  if (process.env.ANTICYBERVIRUS_DISABLE_BUNDLED_CLAMAV === '1') return null;
  const archive = app.isPackaged ? path.join(process.resourcesPath, 'clamav-win-x64.zip') : path.join(__dirname, '..', 'vendor', clamPackage.archive);
  if (!app.isPackaged && !existsSync(archive)) return null;
  const destination = path.join(app.getPath('userData'), 'ClamAV');
  mkdirSync(destination, { recursive: true });
  let installed = findClamScan(destination);
  if (!installed) {
    const fs = require('node:fs');
    const hash = require('node:crypto').createHash('sha256');
    const fd = fs.openSync(archive, 'r');
    try { const buffer = Buffer.alloc(1024 * 1024); let length; while ((length = fs.readSync(fd, buffer)) > 0) hash.update(buffer.subarray(0, length)); }
    finally { fs.closeSync(fd); }
    if (hash.digest('hex') !== clamPackage.sha256) throw new Error('Integridade do pacote ClamAV inválida.');
    if (!existsSync(archive)) throw new Error('O pacote interno do ClamAV não foi encontrado.');
    const result = require('node:child_process').spawnSync('tar.exe', ['-xf', archive, '-C', destination], { windowsHide: true, timeout: 5 * 60 * 1000, stdio: 'ignore' });
    if (result.error || result.status !== 0) throw new Error('Não foi possível preparar o ClamAV incluído no aplicativo.');
    installed = findClamScan(destination);
  }
  if (!installed) throw new Error('O pacote ClamAV foi extraído, mas clamscan.exe não foi localizado.');
  const database = path.join(destination, 'database');
  mkdirSync(database, { recursive: true });
  const databaseConfigPath = database.split(path.sep).join('/');
  writeFileSync(path.join(destination, 'freshclam.conf'), `DatabaseDirectory "${databaseConfigPath}"\nDatabaseMirror database.clamav.net\nConnectTimeout 30\nReceiveTimeout 120\nChecks 24\n`, 'utf8');
  return installed;
}

function servicePath() {
  return app.isPackaged
    ? path.join(process.resourcesPath, 'AntiCyberVirusService.exe')
    : path.join(__dirname, '..', 'dist', 'AntiCyberVirusService.exe');
}

async function startService() {
  if (!attachedLifetime) {
    const env = { ...process.env }; delete env.ELECTRON_RUN_AS_NODE;
    if (clamavRoot) { env.ANTICYBERVIRUS_CLAMAV_ROOT = clamavRoot; env.ANTICYBERVIRUS_CLAMAV_DB = path.join(app.getPath('userData'), 'ClamAV', 'database'); }
    residentSession = await residentClient.start({ directory: dataDirectory, executable: app.isPackaged ? servicePath() : (process.env.npm_node_execpath || 'node.exe'), args: app.isPackaged ? [] : [path.join(__dirname, '..', 'server.mjs')], env, version: productVersion });
    return residentSession.url;
  }
  return new Promise((resolve, reject) => {
    const exe = servicePath();
    const env = { ...process.env };
    if (clamavRoot) {
      env.ANTICYBERVIRUS_CLAMAV_ROOT = clamavRoot;
      env.ANTICYBERVIRUS_CLAMAV_DB = path.join(app.getPath('userData'), 'ClamAV', 'database');
    }
    delete env.ELECTRON_RUN_AS_NODE;
    service = spawn(app.isPackaged ? exe : (process.env.npm_node_execpath || 'node.exe'), app.isPackaged ? [] : [path.join(__dirname, '..', 'server.mjs')], { env, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    let settled = false;
    const timeout = setTimeout(() => finish(new Error('O serviço local não iniciou no tempo esperado.')), 30000);
    const finish = (error, url) => {
      if (settled) return;
      settled = true;
      clearTimeout(timeout);
      if (error) reject(error);
      else resolve(url);
    };
    service.once('error', error => finish(new Error(`Não foi possível iniciar o motor local: ${error.message}`)));
    service.once('exit', (code, signal) => {
      if (!settled) finish(new Error(`O serviço local encerrou antes de abrir a janela (código ${code ?? signal}). ${stderr.slice(-1500)}`));
    });
    service.stdout.setEncoding('utf8');
    service.stderr.setEncoding('utf8');
    service.stdout.on('data', chunk => {
      stdout = (stdout + chunk).slice(-8000);
      const match = stdout.match(/http:\/\/127\.0\.0\.1:\d+\/?\?token=[A-Za-z0-9_-]+/);
      if (match) finish(null, match[0]);
    });
    service.stderr.on('data', chunk => { stderr = (stderr + chunk).slice(-4000); });
  });
}

function createWindow(url) {
  trustedOrigin = new URL(url).origin;
  const area = screen.getPrimaryDisplay().workAreaSize;
  mainWindow = new BrowserWindow({
    width: Math.min(1240, area.width - 32),
    height: Math.min(880, area.height - 32),
    minWidth: Math.min(680, area.width - 32),
    minHeight: Math.min(520, area.height - 32),
    center: true,
    show: false,
    backgroundColor: '#0d1115',
    title: 'AntiCyberVirus',
    autoHideMenuBar: true,
    webPreferences: {
      nodeIntegration: false,
      contextIsolation: true,
      sandbox: true,
      preload: path.join(__dirname, 'preload.cjs'),
    },
  });
  mainWindow.webContents.setWindowOpenHandler(({ url: target }) => {
    if (target.startsWith('https://')) shell.openExternal(target);
    return { action: 'deny' };
  });
  mainWindow.webContents.on('will-navigate', (event, target) => {
    if (new URL(target).origin !== trustedOrigin) event.preventDefault();
  });
  mainWindow.once('ready-to-show', () => { if (!process.argv.includes('--background')) mainWindow.show(); });
  mainWindow.on('close', event => { if (!attachedLifetime && !quitting) { event.preventDefault(); mainWindow.hide(); } });
  mainWindow.on('closed', () => { mainWindow = null; });
  mainWindow.loadURL(url).catch(error => {
    dialog.showErrorBox('AntiCyberVirus', `A janela não conseguiu carregar a interface local: ${error.message}`);
    app.quit();
  });
}

handleLocal('select-target', async () => {
  const result = await dialog.showOpenDialog(mainWindow, {
    title: 'Selecione uma pasta para analisar',
    properties: ['openDirectory'],
    buttonLabel: 'Analisar esta pasta',
  });
  return result.canceled ? null : result.filePaths[0] ?? null;
});

handleLocal('select-file', async () => {
  const result = await dialog.showOpenDialog(mainWindow, {
    title: 'Selecione um arquivo para analisar localmente',
    properties: ['openFile'],
  });
  return result.canceled ? null : result.filePaths[0] ?? null;
});

const windowsSettings = new Map([
  ['power', 'ms-settings:powersleep'], ['graphics', 'ms-settings:display-advancedgraphics'],
  ['captures', 'ms-settings:gaming-gamedvr'], ['game-mode', 'ms-settings:gaming-gamemode'],
  ['startup', 'ms-settings:startupapps'], ['mouse', 'ms-settings:mousetouchpad'],
  ['storage', 'ms-settings:storagesense'], ['apps', 'ms-settings:appsfeatures'],
]);
handleLocal('open-windows-settings', async (_event, setting) => {
  const uri = windowsSettings.get(setting);
  if (!uri) throw new Error('Página de configuração inválida.');
  await shell.openExternal(uri);
  return true;
});

handleLocal('select-restore-destination', async (_event, name) => {
  const result = await dialog.showSaveDialog(mainWindow, { title: 'Restaurar item de formato antigo', defaultPath: path.basename(typeof name === 'string' ? name : 'arquivo-restaurado'), buttonLabel: 'Escolher destino' });
  return result.canceled ? null : result.filePath;
});

handleLocal('open-apps-settings', async () => {
  await shell.openExternal('ms-settings:appsfeatures');
  return true;
});

handleLocal('select-cleanup-folder', async () => {
  const result = await dialog.showOpenDialog(mainWindow, { title: 'Selecione uma pasta pessoal para revisar', properties: ['openDirectory'] });
  return result.canceled ? null : result.filePaths[0] ?? null;
});

handleLocal('open-storage-settings', async () => {
  await shell.openExternal('ms-settings:storagesense');
  return true;
});

handleLocal('show-item', async (_event, file) => {
  if (typeof file !== 'string' || file.length > 4096 || !path.isAbsolute(file) || !existsSync(file)) throw new Error('Caminho indisponível.');
  shell.showItemInFolder(file);
  return true;
});

const ownsInstance = app.requestSingleInstanceLock();
if (!ownsInstance) app.quit();
app.on('second-instance', showMainWindow);
app.whenReady().then(async () => {
  if (!ownsInstance) return;
  try {
    clamavRoot = ensureClamAV();
    if (clamavRoot) await verifyRuntime(clamavRoot);
    createWindow(await startService());
    if (!attachedLifetime) { createTray(); watchdog = setInterval(() => { void watchService(); }, 10000); watchdog.unref(); }
  } catch (error) {
    dialog.showErrorBox('AntiCyberVirus', error.message);
    app.quit();
  }
});

app.on('activate', showMainWindow);
app.on('before-quit', () => {
  quitting = true; clearInterval(watchdog);
  if (attachedLifetime && service && !service.killed) service.kill();
});
app.on('window-all-closed', () => { if (attachedLifetime) app.quit(); });
handleLocal('background-settings', async () => ({ resident: !attachedLifetime, startup: !attachedLifetime && loginSettings().openAtLogin, servicePid: residentSession?.pid || service?.pid || null }));
handleLocal('set-startup', async (_event, enabled) => {
  if (typeof enabled !== 'boolean' || attachedLifetime) throw new Error('Preferência de inicialização indisponível neste ambiente.');
  app.setLoginItemSettings({ ...loginOptions(), openAtLogin: enabled }); refreshTray();
  return { startup: loginSettings().openAtLogin };
});
