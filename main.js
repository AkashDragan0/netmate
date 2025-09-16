
const { app, BrowserWindow, ipcMain } = require('electron');
const path = require('path');
const { spawn } = require('child_process');  
const axios = require('axios');


let backendProcess = null;
let diagnosticsProcess = null;


const POSSIBLE_PORTS = [8000, 8001, 8002, 8003, 8004];
const AUTH_TOKEN = 'netmate-dev-token';
let API_BASE_URL = 'http://127.0.0.1:8000'; // Default

function getBackendPath() {
  if (app.isPackaged) return path.join(process.resourcesPath, 'backends');
  return path.join(__dirname, 'dist');
}

function waitForPort(port, host='127.0.0.1', timeoutMs=15000) {
  const start = Date.now();
  return new Promise((resolve, reject) => {
    (function tryConnect(){
      const net = require('net'); 
      const s = new net.Socket(); 
      s.setTimeout(2000);
      s.once('error', () => { s.destroy(); retry(); });
      s.once('timeout', () => { s.destroy(); retry(); });
      s.connect(port, host, () => { s.end(); resolve(true); });
      function retry(){ 
        if (Date.now()-start>timeoutMs) return reject(new Error('Timeout '+port)); 
        setTimeout(tryConnect, 500); 
      }
    })();
  });
}

async function startBackends() {
  console.log('🚀 Starting NetMate backends...');

  const dir = getBackendPath();
  const backendExe = path.join(dir, 'netmate_backend.exe');
  const diagExe = path.join(dir, 'netmate_diagnostics.exe');

  console.log('Backend path:', dir);
  console.log('Backend exe:', backendExe);
  console.log('Diagnostics exe:', diagExe);

  try {
    // Start main backend (port 8000)
    backendProcess = spawn(backendExe, [], { 
      detached: false, 
      stdio: ['ignore', 'pipe', 'pipe'] 
    });

    backendProcess.stdout.on('data', (data) => {
      console.log(`Backend: ${data}`);
    });

    backendProcess.stderr.on('data', (data) => {
      console.error(`Backend Error: ${data}`);
    });

    // Start diagnostics backend (port 8001)
    diagnosticsProcess = spawn(diagExe, [], { 
      detached: false, 
      stdio: ['ignore', 'pipe', 'pipe'] 
    });

    diagnosticsProcess.stdout.on('data', (data) => {
      console.log(`Diagnostics: ${data}`);
    });

    diagnosticsProcess.stderr.on('data', (data) => {
      console.error(`Diagnostics Error: ${data}`);
    });

    console.log('⏳ Waiting for backends to start...');
    await waitForPort(8000);
    console.log('✅ Backend ready on port 8000');

    await waitForPort(8002);
    console.log('✅ Diagnostics ready on port 8001');

    API_BASE_URL = 'http://127.0.0.1:8000';

  } catch (error) {
    console.error('❌ Failed to start backends:', error);
  }
}

function stopBackends() {
  console.log('🛑 Stopping backends...');

  if (backendProcess && !backendProcess.killed) {
    backendProcess.kill('SIGTERM');
    backendProcess = null;
  }

  if (diagnosticsProcess && !diagnosticsProcess.killed) {
    diagnosticsProcess.kill('SIGTERM');
    diagnosticsProcess = null;
  }

  console.log('✅ Backends stopped');
}

// Function to find the working backend port (fallback)
async function findBackendPort() {
  for (const port of POSSIBLE_PORTS) {
    try {
      const testUrl = `http://127.0.0.1:${port}`;
      const response = await axios.get(testUrl, { timeout: 1000 });
      if (response.status === 200) {
        API_BASE_URL = testUrl;
        console.log(`✅ Found backend on port ${port}`);
        return true;
      }
    } catch (error) {
      // Port not available, try next
    }
  }
  console.log('❌ Backend not found on any port');
  return false;
}

function createWindow() {
  const mainWindow = new BrowserWindow({
    width: 1200,
    height: 800,
    webPreferences: {
      nodeIntegration: false,
      contextIsolation: true,
      preload: path.join(__dirname, 'preload.js')
    },
    show: false  // Don't show until backends are ready
  });

  mainWindow.loadFile('index.html');

  // Show window when ready
  mainWindow.once('ready-to-show', () => {
    mainWindow.show();
    mainWindow.focus();
  });

  return mainWindow;
}

// App event handlers
app.whenReady().then(async () => {
  console.log('🚀 App ready, starting backends...');

  // Start backends first
  await startBackends();

  // Then create window
  createWindow();
});

app.on('window-all-closed', () => {
  stopBackends();
  if (process.platform !== 'darwin') {
    app.quit();
  }
});

app.on('before-quit', () => {
  stopBackends();
});

app.on('activate', () => {
  if (BrowserWindow.getAllWindows().length === 0) {
    createWindow();
  }
});

// IPC Handlers for secure communication
ipcMain.handle('get-interfaces', async () => {
  try {
    await findBackendPort();
    const response = await axios.get(`${API_BASE_URL}/interfaces`);
    return { success: true, data: response.data };
  } catch (error) {
    return { success: false, error: error.message };
  }
});

ipcMain.handle('get-dns-profiles', async () => {
  try {
    await findBackendPort();
    const response = await axios.get(`${API_BASE_URL}/dns/profiles`);
    return { success: true, data: response.data };
  } catch (error) {
    return { success: false, error: error.message };
  }
});

ipcMain.handle('get-current-dns', async (event, interface) => {
  try {
    await findBackendPort();
    const response = await axios.get(`${API_BASE_URL}/dns/current/${interface}`);
    return { success: true, data: response.data };
  } catch (error) {
    return { success: false, error: error.message };
  }
});

ipcMain.handle('switch-dns', async (event, { interface, profile, dnsName }) => {
  try {
    await findBackendPort();
    const response = await axios.post(
      `${API_BASE_URL}/dns/profile/switch`,
      {
        interface: interface,
        profile: profile,
        dns_name: dnsName
      },
      {
        headers: {
          'Authorization': `Bearer ${AUTH_TOKEN}`,
          'Content-Type': 'application/json'
        }
      }
    );
    return { success: true, data: response.data };
  } catch (error) {
    return { success: false, error: error.response?.data?.detail || error.message };
  }
});

ipcMain.handle('reset-dns', async (event, interface) => {
  try {
    await findBackendPort();
    const response = await axios.post(
      `${API_BASE_URL}/dns/reset?interface=${interface}`,
      {},
      {
        headers: {
          'Authorization': `Bearer ${AUTH_TOKEN}`
        }
      }
    );
    return { success: true, data: response.data };
  } catch (error) {
    return { success: false, error: error.response?.data?.detail || error.message };
  }
});

ipcMain.handle('ping-host', async (event, host) => {
  try {
    await findBackendPort();
    const response = await axios.post(
      `${API_BASE_URL}/diagnostics/ping`,
      { host: host },
      {
        headers: {
          'Authorization': `Bearer ${AUTH_TOKEN}`,
          'Content-Type': 'application/json'
        }
      }
    );
    return { success: true, data: response.data };
  } catch (error) {
    return { success: false, error: error.response?.data?.detail || error.message };
  }
});

ipcMain.handle('resolve-host', async (event, host) => {
  try {
    await findBackendPort();
    const response = await axios.post(
      `${API_BASE_URL}/diagnostics/resolve`,
      { host: host },
      {
        headers: {
          'Authorization': `Bearer ${AUTH_TOKEN}`,
          'Content-Type': 'application/json'
        }
      }
    );
    return { success: true, data: response.data };
  } catch (error) {
    return { success: false, error: error.response?.data?.detail || error.message };
  }
});

ipcMain.handle('run-speedtest', async () => {
  try {
    await findBackendPort();
    const response = await axios.get(
      `${API_BASE_URL}/diagnostics/speedtest`,
      {
        headers: {
          'Authorization': `Bearer ${AUTH_TOKEN}`
        }
      }
    );
    return { success: true, data: response.data };
  } catch (error) {
    return { success: false, error: error.response?.data?.detail || error.message };
  }
});

ipcMain.handle('query-assistant', async (event, { query, apiKey }) => {
  try {
    await findBackendPort();
    const response = await axios.post(
      `${API_BASE_URL}/assistant/query`,
      {
        query: query,
        api_key: apiKey
      },
      {
        headers: {
          'Content-Type': 'application/json'
        }
      }
    );
    return { success: true, data: response.data };
  } catch (error) {
    return { success: false, error: error.response?.data?.detail || error.message };
  }
});

// Add full diagnostics handler
ipcMain.handle('run-full-diagnostics', async (event, { apiKey }) => {
  try {
    await findBackendPort();
    const response = await axios.post(
      `${API_BASE_URL}/proxy/diagnostics`,
      {
        api_key: apiKey,
        include_ai_analysis: !!apiKey
      },
      {
        headers: {
          'Content-Type': 'application/json'
        }
      }
    );
    return { success: true, data: response.data };
  } catch (error) {
    return { success: false, error: error.response?.data?.detail || error.message };
  }
});
