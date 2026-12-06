const { app, BrowserWindow, dialog, ipcMain, shell } = require('electron');
const { spawn, execFile } = require('node:child_process');
const { existsSync, mkdirSync, writeFileSync } = require('node:fs');
const path = require('node:path');

let service = null;
let mainWindow = null;
let clamavRoot = null;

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
  if (!app.isPackaged) return null;
  const destination = path.join(app.getPath('userData'), 'ClamAV');
  mkdirSync(destination, { recursive: true });
  let installed = findClamScan(destination);
  if (!installed) {
    const archive = path.join(process.resourcesPath, 'clamav-win-x64.zip');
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
    service = spawn(exe, [], { env, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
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
  mainWindow = new BrowserWindow({
    width: 1120,
    height: 820,
    minWidth: 760,
    minHeight: 620,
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
    if (!target.startsWith('http://127.0.0.1:')) event.preventDefault();
  });
  mainWindow.once('ready-to-show', () => mainWindow.show());
  mainWindow.on('closed', () => { mainWindow = null; });
  mainWindow.loadURL(url).catch(error => {
    dialog.showErrorBox('AntiCyberVirus', `A janela não conseguiu carregar a interface local: ${error.message}`);
    app.quit();
  });
}

ipcMain.handle('select-target', async () => {
  const result = await dialog.showOpenDialog(mainWindow, {
    title: 'Selecione um arquivo ou pasta para analisar',
    properties: ['openFile', 'openDirectory'],
  });
  return result.canceled ? null : result.filePaths[0] ?? null;
});

ipcMain.handle('select-file', async () => {
  const result = await dialog.showOpenDialog(mainWindow, {
    title: 'Selecione um arquivo para analisar localmente',
    properties: ['openFile'],
  });
  return result.canceled ? null : result.filePaths[0] ?? null;
});

ipcMain.handle('open-apps-settings', async () => {
  await shell.openExternal('ms-settings:appsfeatures');
  return true;
});

app.whenReady().then(async () => {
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
