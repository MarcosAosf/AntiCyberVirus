const { app, BrowserWindow, dialog, ipcMain, shell, screen } = require('electron');
const { spawn, execFile } = require('node:child_process');
const { existsSync, mkdirSync, writeFileSync } = require('node:fs');
const path = require('node:path');

const desktopProfile = path.join(process.env.LOCALAPPDATA || app.getPath('appData'), 'AntiCyberVirus', 'Desktop');
mkdirSync(desktopProfile, { recursive: true });
app.setPath('userData', desktopProfile);

let service = null;
let mainWindow = null;
let clamavRoot = null;
let trustedOrigin = null;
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
  const archive = app.isPackaged ? path.join(process.resourcesPath, 'clamav-win-x64.zip') : path.join(__dirname, '..', 'vendor', 'clamav-1.5.5.win.x64.zip');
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
    if (hash.digest('hex') !== '90169f5e551010bfbd0208b50d9b2fa8988ef396cccbd46b0cc8cae03e22a4a4') throw new Error('Integridade do pacote ClamAV inválida.');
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

function startService() {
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
    if (new URL(target).origin !== new URL(url).origin) event.preventDefault();
  });
  mainWindow.once('ready-to-show', () => mainWindow.show());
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
app.on('second-instance', () => { if (mainWindow) { if (mainWindow.isMinimized()) mainWindow.restore(); mainWindow.show(); mainWindow.focus(); } });
app.whenReady().then(async () => {
  if (!ownsInstance) return;
  try {
    clamavRoot = ensureClamAV();
    createWindow(await startService());
  } catch (error) {
    dialog.showErrorBox('AntiCyberVirus', error.message);
    app.quit();
  }
});

app.on('activate', () => {
  if (BrowserWindow.getAllWindows().length === 0 && service?.pid) {
    dialog.showErrorBox('AntiCyberVirus', 'O serviço local foi encerrado. Feche e abra o AntiCyberVirus novamente.');
  }
});

app.on('before-quit', () => {
  if (service && !service.killed) service.kill();
});

app.on('window-all-closed', () => app.quit());
