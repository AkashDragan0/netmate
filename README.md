NetMate
Advanced DNS Manager & Network Diagnostics Tool
A desktop application that manages DNS profiles, runs comprehensive network diagnostics, and optionally provides AI-powered analysis using Google Gemini. 
This repository runs in development mode without packaging to an executable. The app is composed of:
  netmate_backend.py (FastAPI, port 8000)
  netmate_diagnostics.py (FastAPI, port 8002)
  Electron app (main.js + index.html + preload.js) as the UI


Features
DNS profile switching (Cloudflare, Google, Quad9, OpenDNS, AdGuard, ControlD) on Windows and Linux
Reset DNS to automatic (DHCP)
  Diagnostics:
    Internet connectivity check
    DNS resolution test
    Ping connectivity test
    Speed test (download/upload/ping)
    Local network info (IP, hostname, gateway)
Optional AI analysis of diagnostic results with Gemini (when available)
Rate limiting, input validation, and basic auth token on protected routes

Prerequisites
  Python 3.10+ recommended
  Node.js 18+ and npm
  Windows or Linux (DNS operations require elevated privileges on Windows)
  Internet connectivity for external checks and optional Gemini API calls

Project structure
  netmate_backend.py — REST API for DNS management and proxy to diagnostics (default port 8000)
  netmate_diagnostics.py — Diagnostics microservice (default port 8002)
  main.js — Electron main process (spawns/targets the services in dev or connects to them)
  preload.js — Secure IPC bridge
  index.html + assets — UI

Installation
  Clone the repo
    git clone https://github.com/<your-username>/netmate.git
    cd netmate
  Create Python virtual environment
    python -m venv .venv
    On Windows: .venv\Scripts\activate
    On Linux/macOS: source .venv/bin/activate
  Install Python dependencies
    pip install fastapi uvicorn httpx requests ping3 dnspython speedtest-cli pydantic
  Install Node dependencies
    npm install

Running (3 terminals)
  Terminal A — Backend (port 8000):python netmate_backend.py
  Terminal B — Diagnostics (port 8002):python netmate_diagnostics.py
  Terminal C — Electron app:npm start

Notes:
  The backend proxy points to diagnostics at http://127.0.0.1:8002 by default.
  If using a different port, update the URL inside netmate_backend.py in the /proxy/diagnostics handler.

Usage
  Start all three processes as above.
  The Electron UI will connect to the backend on 127.0.0.1:8000, which proxies to diagnostics on 127.0.0.1:8002.
  Use the “Save & Test API Key” button to validate the Gemini API key (optional for AI analysis).
  Use Network Diagnostics:
    Run Speed Test
    Ping Test
    Run Full Diagnostics (with optional AI analysis if a valid API key is provided)
    
Configuration
  Gemini API key: enter in the UI; must start with “AIza” (basic format check).
  Auth token for protected DNS routes: hardcoded as netmate-dev-token in the app; the Electron main process sends this in requests.

Windows-specific notes
  DNS operations require Administrator privileges:
  Run PowerShell/Command Prompt as Administrator before starting the backend if invoking netsh for DNS.
  Alternatively, perform diagnostics only (no DNS changes) without elevation.

Troubleshooting
  Ports and processes:
    Port in use errors:
      Terminate running processes that occupy ports 8000 or 8002.
      Windows: netstat -ano | findstr :8000, then taskkill /f /pid <PID>
    Change diagnostics port:
      In netmate_diagnostics.py (uvicorn.run(... port=<newport>))
      Update proxy URL in netmate_backend.py (/proxy/diagnostics handler)
      
  Upstream returned non-JSON:
    Typically indicates the diagnostics service returned HTML/text or empty body.
    Use the existing debug prints in netmate_backend.py’s proxy to inspect status, headers, and response text.

  Diagnostics timed out:
    The default proxy timeout is extended; slow networks or speedtest may still delay.
    You can skip speedtest by commenting out its call in ComprehensiveDiagnostics.run_all_tests() or reduce the speedtest intensity.
    
  Gemini 503 errors:
    AI analysis may fail when the upstream service is temporarily unavailable.
    Run diagnostics with include_ai_analysis=false (default when API key is not supplied), or try again later.
    
  Ping issues on Windows:
    Using ping3 can be unreliable due to ICMP permissions; the code includes logic to use the system ping for better compatibility in some paths.
    Ensure firewall rules allow ICMP echo (ping).
    
  Administrator errors for DNS:
    “Failed to set DNS settings. Ensure you have administrator privileges.” means elevation is required.
    Run the backend with elevated privileges or avoid DNS-changing operations.

API overview (selected)
  GET /health (backend): health check
  GET /interfaces: list system interfaces
  GET /dns/profiles: predefined profiles
  GET /dns/current/{interface}: current DNS servers
  POST /dns/profile/switch (auth required): switch DNS by profile/name
  POST /dns/reset (auth required): reset DNS to DHCP
  POST /assistant/query: send a prompt to Gemini (requires valid api_key)
  POST /proxy/diagnostics: forwards to diagnostics /diagnostics/comprehensive

Diagnostics service:
  GET /: service status
  POST /diagnostics/comprehensive: run full diagnostics
  Body: { "api_key": "AIza...", "include_ai_analysis": true } or { "include_ai_analysis": false }

Development
  Electron IPC is exposed via preload.js under window.electronAPI.
  Keep identifiers consistent between renderer (index.html scripts) and preload.
  The backend uses Pydantic v2-style field validators for request validation.

Roadmap
  Improve ping implementation cross-platform without elevation
  Optional persistence for API key (secure storage)
  Granular toggles for diagnostics steps (skip/enable speedtest)
  Packaging scripts for future platform installers (optional, currently not in scope)

Acknowledgements
  FastAPI, Uvicorn
  Electron
  ping3, dnspython, speedtest-cli
  Google Gemini API (optional AI analysis)

