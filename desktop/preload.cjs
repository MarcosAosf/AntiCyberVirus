const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('antiCyberVirus', {
  selectTarget: () => ipcRenderer.invoke('select-target'),
  selectFile: () => ipcRenderer.invoke('select-file'),
  openAppsSettings: () => ipcRenderer.invoke('open-apps-settings'),
});
