const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('antiCyberVirus', {
  backgroundSettings: () => ipcRenderer.invoke('background-settings'),
  setStartup: enabled => ipcRenderer.invoke('set-startup', enabled),
  selectTarget: () => ipcRenderer.invoke('select-target'),
  selectRestoreDestination: name => ipcRenderer.invoke('select-restore-destination', name),
  selectFile: () => ipcRenderer.invoke('select-file'),
  openAppsSettings: () => ipcRenderer.invoke('open-apps-settings'),
  showItem: file => ipcRenderer.invoke('show-item', file),
  selectCleanupFolder: () => ipcRenderer.invoke('select-cleanup-folder'),
  openWindowsSettings: setting => ipcRenderer.invoke('open-windows-settings', setting),
  openStorageSettings: () => ipcRenderer.invoke('open-storage-settings'),
});
