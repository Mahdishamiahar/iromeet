const { contextBridge, ipcRenderer } = require('electron');

// Minimal, safe bridge. The app UI itself is loaded from the Worker (context-isolated).
contextBridge.exposeInMainWorld('iroMeetDesktop', {
  isDesktop: true,
  version: process.env.npm_package_version || null,
  onLangChanged: (cb) => ipcRenderer.on('iromeet:lang', (_e, lang) => cb(lang))
});
