// preload.js - Secure IPC Bridge
const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('electronAPI', {
  // DNS Management
  getInterfaces: () => ipcRenderer.invoke('get-interfaces'),
  getDnsProfiles: () => ipcRenderer.invoke('get-dns-profiles'),
  getCurrentDns: (iface) => ipcRenderer.invoke('get-current-dns', iface),
  switchDns: (iface, profile, dnsName) =>
    ipcRenderer.invoke('switch-dns', { interface: iface, profile, dnsName }),
  resetDns: (iface) => ipcRenderer.invoke('reset-dns', iface),

  // Network Diagnostics
  pingHost: (host) => ipcRenderer.invoke('ping-host', host),
  resolveHost: (host) => ipcRenderer.invoke('resolve-host', host),
  runSpeedtest: () => ipcRenderer.invoke('run-speedtest'),
  runFullDiagnostics: (apiKey) => ipcRenderer.invoke('run-full-diagnostics', { apiKey }),  // ✅ FIXED

  // AI Assistant
  queryAssistant: (query, apiKey) =>
    ipcRenderer.invoke('query-assistant', { query, api_key: apiKey })  // ✅ FIXED key name
});
