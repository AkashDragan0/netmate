from fastapi import FastAPI, HTTPException, Depends, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, field_validator
import platform, requests, subprocess, socket
import subprocess
import ipaddress
import re
import time
import httpx
from collections import defaultdict
from typing import List, Optional, Dict, Any
from ping3 import ping
import dns.resolver
import speedtest
import json
from fastapi import Body
from requests.adapters import HTTPAdapter
from requests.packages.urllib3.util.retry import Retry

# CREATE APP FIRST - BEFORE USING @app DECORATORS
app = FastAPI(
    title="NetMate Backend",
    version="1.0.0",
    description="""
NetMate Backend API

Secure DNS Management & Network Diagnostics Tool

Supported Platforms: **Windows** and **Linux**

Features:
- Secure DNS management with profile switching
- Network diagnostics (ping, traceroute, DNS lookup, speedtest)
- Rate limiting and authentication
- Input validation and security hardening
- AI Assistant integration
"""
)

# Add CORS middleware for Electron frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],  # Electron dev server
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Security setup
security = HTTPBearer()

# Rate limiting
class RateLimiter:
    def __init__(self, max_requests: int = 10, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.requests = defaultdict(list)

    def __call__(self, request: Request):
        client_ip = request.client.host
        current_time = time.time()

        # Clean old requests
        self.requests[client_ip] = [
            req_time for req_time in self.requests[client_ip]
            if req_time > current_time - self.window_seconds
        ]

        # Check rate limit
        if len(self.requests[client_ip]) >= self.max_requests:
            raise HTTPException(status_code=429, detail="Rate limit exceeded")

        # Add current request
        self.requests[client_ip].append(current_time)

rate_limiter = RateLimiter(max_requests=15, window_seconds=60)

# Configure requests session with retry logic
def create_requests_session():
    session = requests.Session()
    retry_strategy = Retry(
        total=3,
        backoff_factor=1,
        status_forcelist=[429, 500, 502, 503, 504],
    )
    adapter = HTTPAdapter(max_retries=retry_strategy)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session

# -------------------------------
# Predefined DNS Profiles
# -------------------------------
DNS_PROFILES = {
    "gaming": [
        {"name": "Cloudflare", "primary": "1.1.1.1", "secondary": "1.0.0.1"},
        {"name": "Google Public DNS", "primary": "8.8.8.8", "secondary": "8.8.4.4"},
        {"name": "OpenDNS", "primary": "208.67.222.222", "secondary": "208.67.220.220"},
    ],
    "movies": [
        {"name": "Cloudflare", "primary": "1.1.1.1", "secondary": "1.0.0.1"},
        {"name": "Google Public DNS", "primary": "8.8.8.8", "secondary": "8.8.4.4"},
        {"name": "Quad9", "primary": "9.9.9.9", "secondary": "149.112.112.112"},
    ],
    "private": [
        {"name": "Quad9", "primary": "9.9.9.9", "secondary": "149.112.112.112"},
        {"name": "Cloudflare", "primary": "1.1.1.1", "secondary": "1.0.0.1"},
        {"name": "AdGuard", "primary": "94.140.14.14", "secondary": "94.140.15.15"},
        {"name": "ControlD", "primary": "76.76.2.2", "secondary": "76.76.10.2"},
    ],
    "downloading": [
        {"name": "Cloudflare", "primary": "1.1.1.1", "secondary": "1.0.0.1"},
        {"name": "Google Public DNS", "primary": "8.8.8.8", "secondary": "8.8.4.4"},
        {"name": "OpenDNS", "primary": "208.67.222.222", "secondary": "208.67.220.220"},
    ]
}

# -------------------------------
# Models (Updated to Pydantic V2)
# -------------------------------
class DNSRequest(BaseModel):
    interface: str
    primary: str
    secondary: Optional[str] = None

    @field_validator('interface')
    @classmethod
    def validate_interface_name(cls, v):
        if not re.match(r'^[a-zA-Z0-9\s\-_]+$', v) or len(v) > 50:
            raise ValueError('Invalid interface name')
        return v

    @field_validator('primary', 'secondary')
    @classmethod
    def validate_ip_address(cls, v):
        if v is None:
            return v
        try:
            ipaddress.IPv4Address(v)
            return v
        except ipaddress.AddressValueError:
            raise ValueError('Invalid IP address format')

class DNSProfileRequest(BaseModel):
    interface: str
    profile: str
    dns_name: str

    @field_validator('interface')
    @classmethod
    def validate_interface_name(cls, v):
        if not re.match(r'^[a-zA-Z0-9\s\-_]+$', v) or len(v) > 50:
            raise ValueError('Invalid interface name')
        return v

    @field_validator('profile')
    @classmethod
    def validate_profile(cls, v):
        if v not in DNS_PROFILES:
            raise ValueError(f'Invalid profile. Choose from: {list(DNS_PROFILES.keys())}')
        return v

class PingRequest(BaseModel):
    host: str

    @field_validator('host')
    @classmethod
    def validate_hostname(cls, v):
        if not re.match(r'^[a-zA-Z0-9.-]+$', v) or len(v) > 253:
            raise ValueError('Invalid hostname format')
        return v

class TraceRequest(BaseModel):
    host: str

    @field_validator('host')
    @classmethod
    def validate_hostname(cls, v):
        if not re.match(r'^[a-zA-Z0-9.-]+$', v) or len(v) > 253:
            raise ValueError('Invalid hostname format')
        return v

class AIQueryRequest(BaseModel):
    query: str
    api_key: str

    @field_validator('query')
    @classmethod
    def validate_query(cls, v):
        if not v or not v.strip():
            raise ValueError('Query cannot be empty')
        if len(v) > 10000:  # Reasonable limit
            raise ValueError('Query too long')
        return v.strip()

    @field_validator('api_key')
    @classmethod
    def validate_api_key(cls, v):
        if not v or not v.strip():
            raise ValueError('API key cannot be empty')
        # Basic format check for Gemini API keys
        if not v.startswith('AIza') or len(v) < 20:
            raise ValueError('Invalid API key format')
        return v.strip()

# -------------------------------
# Authentication & Validation
# -------------------------------
async def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    """Simple token verification - replace with your auth logic"""
    valid_tokens = ["netmate-dev-token", "your-secret-token"]

    if credentials.credentials not in valid_tokens:
        raise HTTPException(
            status_code=401,
            detail="Invalid authentication token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return credentials.credentials

def get_network_interfaces():
    """Get available network interfaces"""
    interfaces = []
    os_type = platform.system()

    try:
        if os_type == "Windows":
            cmd = ["netsh", "interface", "show", "interface"]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            if result.returncode == 0:
                lines = result.stdout.split('\n')
                for line in lines:
                    if 'Connected' in line and 'Dedicated' in line:
                        parts = line.split()
                        if len(parts) >= 4:
                            interface_name = ' '.join(parts[3:])
                            interfaces.append(interface_name.strip())
        elif os_type == "Linux":
            cmd = ["ip", "link", "show"]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            if result.returncode == 0:
                lines = result.stdout.split('\n')
                for line in lines:
                    if ': ' in line and 'state UP' in line:
                        interface_name = line.split(':')[1].strip().split('@')[0]
                        if interface_name != 'lo':  # Skip loopback
                            interfaces.append(interface_name)
    except Exception:
        pass

    return interfaces

def find_free_port(start_port=8000):
    """Find a free port starting from start_port"""
    for port in range(start_port, start_port + 100):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(('127.0.0.1', port))
                return port
        except OSError:
            continue
    return start_port  # Fallback to original port

def get_current_dns(interface: str):
    """Get current DNS servers for an interface"""
    os_type = platform.system()
    dns_servers = []

    try:
        if os_type == "Windows":
            # Get DNS servers for the interface
            cmd = ["netsh", "interface", "ipv4", "show", "dnsservers", f"name={interface}"]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)

            if result.returncode == 0:
                lines = result.stdout.split('\n')
                for line in lines:
                    line = line.strip()
                    # Look for IP addresses in the output
                    if re.match(r'^\d+\.\d+\.\d+\.\d+$', line):
                        dns_servers.append(line)

        elif os_type == "Linux":
            # Get DNS from systemd-resolved or /etc/resolv.conf
            try:
                cmd = ["resolvectl", "status", interface]
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
                if result.returncode == 0:
                    lines = result.stdout.split('\n')
                    for line in lines:
                        if 'DNS Servers:' in line:
                            dns_part = line.split('DNS Servers:')[1].strip()
                            if dns_part:
                                dns_servers.append(dns_part)
            except:
                # Fallback to /etc/resolv.conf
                with open('/etc/resolv.conf', 'r') as f:
                    for line in f:
                        if line.startswith('nameserver'):
                            dns_servers.append(line.split()[1])
    except Exception:
        pass

    return dns_servers

# Improved AI query function with better error handling
async def query_gemini_ai(query: str, api_key: str) -> dict:
    """Query Gemini AI with improved error handling and timeout"""
    url = "https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent"

    headers = {
        "Content-Type": "application/json",
        "User-Agent": "NetMate/1.0"
    }

    params = {"key": api_key}

    # Optimize the request payload
    data = {
        "contents": [
            {
                "parts": [
                    {"text": query}
                ]
            }
        ],
        "generationConfig": {
            "temperature": 0.7,
            "topK": 1,
            "topP": 1,
            "maxOutputTokens": 2048,
        },
        "safetySettings": [
            {
                "category": "HARM_CATEGORY_HARASSMENT",
                "threshold": "BLOCK_MEDIUM_AND_ABOVE"
            },
            {
                "category": "HARM_CATEGORY_HATE_SPEECH",
                "threshold": "BLOCK_MEDIUM_AND_ABOVE"
            },
            {
                "category": "HARM_CATEGORY_SEXUALLY_EXPLICIT",
                "threshold": "BLOCK_MEDIUM_AND_ABOVE"
            },
            {
                "category": "HARM_CATEGORY_DANGEROUS_CONTENT",
                "threshold": "BLOCK_MEDIUM_AND_ABOVE"
            }
        ]
    }

    try:
        # Use session with retry logic and increased timeout
        session = create_requests_session()

        # Try with longer timeout first
        response = session.post(
            url, 
            headers=headers, 
            params=params, 
            json=data, 
            timeout=45  # Increased timeout to 45 seconds
        )

        response.raise_for_status()
        result = response.json()

        # Extract the response text
        if 'candidates' in result and len(result['candidates']) > 0:
            candidate = result['candidates'][0]
            if 'content' in candidate and 'parts' in candidate['content']:
                parts = candidate['content']['parts']
                if len(parts) > 0 and 'text' in parts[0]:
                    answer = parts[0]['text']
                    return {"status": "success", "answer": answer.strip()}

        # Handle blocked or filtered responses
        if 'candidates' in result and len(result['candidates']) > 0:
            candidate = result['candidates'][0]
            if 'finishReason' in candidate:
                reason = candidate['finishReason']
                if reason in ['SAFETY', 'RECITATION']:
                    return {"status": "failed", "error": f"Response blocked due to: {reason}"}

        return {"status": "failed", "error": "No valid response from AI"}

    except requests.exceptions.Timeout:
        return {"status": "failed", "error": "Request timed out. The AI service is taking too long to respond. Please try a shorter query."}
    except requests.exceptions.ConnectionError:
        return {"status": "failed", "error": "Connection failed. Please check your internet connection."}
    except requests.exceptions.HTTPError as e:
        if e.response.status_code == 400:
            return {"status": "failed", "error": "Invalid API key or request format"}
        elif e.response.status_code == 429:
            return {"status": "failed", "error": "API quota exceeded. Please try again later."}
        elif e.response.status_code == 403:
            return {"status": "failed", "error": "API key doesn't have permission. Check your API key settings."}
        else:
            return {"status": "failed", "error": f"HTTP error: {e.response.status_code}"}
    except requests.exceptions.RequestException as e:
        return {"status": "failed", "error": f"Network error: {str(e)}"}
    except json.JSONDecodeError:
        return {"status": "failed", "error": "Invalid response format from AI service"}
    except KeyError as e:
        return {"status": "failed", "error": f"Unexpected response format: missing {str(e)}"}
    except Exception as e:
        return {"status": "failed", "error": f"Unexpected error: {str(e)}"}

# -------------------------------
# Routes
# -------------------------------

@app.post("/assistant/query", tags=["AI"])
async def assistant_query(req: AIQueryRequest):
    """Query AI assistant with Gemini API"""
    try:
        # Validate inputs
        if not req.query.strip():
            return {"status": "failed", "error": "Query cannot be empty"}

        if len(req.query) > 5000:
            return {"status": "failed", "error": "Query is too long. Please keep it under 5000 characters."}

        print(f"AI Query: {req.query[:100]}...")

        result = await query_gemini_ai(req.query, req.api_key)

        if result["status"] == "success":
            print("AI Response received successfully")
            return {
                "status": "success",
                "answer": result["answer"]
            }
        else:
            print(f"AI Error: {result['error']}")
            return {
                "status": "failed",
                "error": result["error"]
            }

    except Exception as e:
        print(f"Unexpected error in assistant_query: {str(e)}")
        return {"status": "failed", "error": f"Internal server error: {str(e)}"}
    
@app.get("/", tags=["System"])
def root():
    """Check if backend is running"""
    return {
        "status": "running",
        "message": "NetMate Backend is ready",
        "version": "1.0.0",
        "platform": platform.system()
    }

@app.get("/interfaces", tags=["System"])
def get_interfaces():
    """Get available network interfaces"""
    try:
        interfaces = get_network_interfaces()
        return {
            "status": "success",
            "interfaces": interfaces,
            "platform": platform.system()
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail="Failed to retrieve network interfaces")

@app.get("/dns/current/{interface}", tags=["DNS"])
def get_current_dns_servers(interface: str):
    """Get current DNS servers for an interface"""
    try:
        dns_servers = get_current_dns(interface)
        return {
            "status": "success",
            "interface": interface,
            "dns_servers": dns_servers,
            "platform": platform.system()
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get DNS servers: {str(e)}")

@app.get("/dns/profiles", tags=["DNS"])
def get_dns_profiles():
    """Get all available DNS profiles and servers"""
    return {
        "status": "success",
        "profiles": DNS_PROFILES
    }

@app.post("/dns/set", dependencies=[Depends(verify_token), Depends(rate_limiter)], tags=["DNS"])
def set_dns(req: DNSRequest):
    """Set custom DNS for a network interface (Windows/Linux only)"""
    os_type = platform.system()

    try:
        if os_type == "Windows":
            # Set primary DNS
            cmd = [
                "netsh", "interface", "ipv4", "set", "dns",
                f"name={req.interface}", "source=static", f"address={req.primary}"
            ]
            subprocess.run(cmd, check=True, timeout=15)

            # Set secondary DNS if provided
            if req.secondary:
                cmd_secondary = [
                    "netsh", "interface", "ipv4", "add", "dns",
                    f"name={req.interface}", f"address={req.secondary}", "index=2"
                ]
                subprocess.run(cmd_secondary, check=True, timeout=15)

        elif os_type == "Linux":
            # Check if systemd-resolved is running
            cmd_check = ["systemctl", "is-active", "--quiet", "systemd-resolved"]
            result = subprocess.run(cmd_check, capture_output=True)

            if result.returncode == 0:
                # Use resolvectl for systemd-resolved systems
                servers = [req.primary]
                if req.secondary:
                    servers.append(req.secondary)

                cmd = ["resolvectl", "dns", req.interface] + servers
                subprocess.run(cmd, check=True, timeout=15)
            else:
                # Fallback to NetworkManager or manual configuration
                raise HTTPException(
                    status_code=500,
                    detail="DNS service not available. Please configure manually."
                )
        else:
            raise HTTPException(status_code=400, detail=f"Unsupported OS: {os_type}")

    except subprocess.TimeoutExpired:
        raise HTTPException(status_code=408, detail="DNS operation timed out")
    except subprocess.CalledProcessError as e:
        raise HTTPException(
            status_code=500,
            detail=f"Failed to set DNS settings. Ensure you have administrator privileges."
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail="Internal server error")

    return {
        "status": "success",
        "message": f"DNS set to {req.primary}" + (f", {req.secondary}" if req.secondary else ""),
        "interface": req.interface
    }

@app.post("/dns/profile/switch", dependencies=[Depends(verify_token), Depends(rate_limiter)], tags=["DNS"])
def switch_dns_server(req: DNSProfileRequest):
    """Switch to a specific DNS server within a profile"""
    profile_servers = DNS_PROFILES.get(req.profile)
    if not profile_servers:
        raise HTTPException(status_code=400, detail=f"Profile '{req.profile}' not found")

    # Find the DNS server by name
    selected_dns = None
    for dns_server in profile_servers:
        if dns_server["name"] == req.dns_name:
            selected_dns = dns_server
            break

    if not selected_dns:
        available_names = [dns["name"] for dns in profile_servers]
        raise HTTPException(
            status_code=400,
            detail=f"DNS server '{req.dns_name}' not found in profile '{req.profile}'. Available: {available_names}"
        )

    # Apply the selected DNS
    os_type = platform.system()

    try:
        if os_type == "Windows":
            # Set primary DNS
            cmd = [
                "netsh", "interface", "ipv4", "set", "dns",
                f"name={req.interface}", "source=static", f"address={selected_dns['primary']}"
            ]
            subprocess.run(cmd, check=True, timeout=15)

            # Set secondary DNS
            if selected_dns["secondary"]:
                cmd_secondary = [
                    "netsh", "interface", "ipv4", "add", "dns",
                    f"name={req.interface}", f"address={selected_dns['secondary']}", "index=2"
                ]
                subprocess.run(cmd_secondary, check=True, timeout=15)

        elif os_type == "Linux":
            cmd_check = ["systemctl", "is-active", "--quiet", "systemd-resolved"]
            result = subprocess.run(cmd_check, capture_output=True)

            if result.returncode == 0:
                servers = [selected_dns["primary"]]
                if selected_dns["secondary"]:
                    servers.append(selected_dns["secondary"])

                cmd = ["resolvectl", "dns", req.interface] + servers
                subprocess.run(cmd, check=True, timeout=15)
            else:
                raise HTTPException(status_code=500, detail="DNS service not available")
        else:
            raise HTTPException(status_code=400, detail=f"Unsupported OS: {os_type}")

    except subprocess.TimeoutExpired:
        raise HTTPException(status_code=408, detail="DNS operation timed out")
    except subprocess.CalledProcessError:
        raise HTTPException(
            status_code=500,
            detail="Failed to set DNS settings. Ensure you have administrator privileges."
        )
    except Exception:
        raise HTTPException(status_code=500, detail="Internal server error")

    return {
        "status": "success",
        "message": f"Switched to {selected_dns['name']} DNS",
        "profile": req.profile,
        "dns_server": selected_dns,
        "interface": req.interface
    }

@app.post("/dns/reset", dependencies=[Depends(verify_token), Depends(rate_limiter)], tags=["DNS"])
def reset_dns(interface: str):
    """Reset DNS to automatic (DHCP)"""
    # Validate interface name
    if not re.match(r'^[a-zA-Z0-9\s\-_]+$', interface) or len(interface) > 50:
        raise HTTPException(status_code=400, detail="Invalid interface name")

    os_type = platform.system()

    try:
        if os_type == "Windows":
            cmd = ["netsh", "interface", "ipv4", "set", "dns", f"name={interface}", "source=dhcp"]
            subprocess.run(cmd, check=True, timeout=15)
        elif os_type == "Linux":
            cmd_check = ["systemctl", "is-active", "--quiet", "systemd-resolved"]
            result = subprocess.run(cmd_check, capture_output=True)

            if result.returncode == 0:
                cmd = ["resolvectl", "revert", interface]
                subprocess.run(cmd, check=True, timeout=15)
            else:
                raise HTTPException(status_code=500, detail="DNS service not available")
        else:
            raise HTTPException(status_code=400, detail=f"Unsupported OS: {os_type}")

    except subprocess.TimeoutExpired:
        raise HTTPException(status_code=408, detail="DNS reset operation timed out")
    except subprocess.CalledProcessError:
        raise HTTPException(
            status_code=500,
            detail="Failed to reset DNS settings. Ensure you have administrator privileges."
        )
    except Exception:
        raise HTTPException(status_code=500, detail="Internal server error")

    return {
        "status": "success",
        "message": f"DNS reset to automatic for interface: {interface}",
        "interface": interface
    }

@app.post("/diagnostics/ping", dependencies=[Depends(verify_token), Depends(rate_limiter)], tags=["Diagnostics"])
def run_ping(req: PingRequest):
    """Ping a host and return latency in ms"""
    try:
        latency = ping(req.host, timeout=5)
        if latency is None:
            return {"status": "failed", "message": f"{req.host} unreachable", "host": req.host}
        return {
            "status": "success",
            "host": req.host,
            "latency_ms": round(latency * 1000, 2),
            "message": f"Ping to {req.host} successful"
        }
    except Exception:
        return {"status": "failed", "message": "Ping operation failed", "host": req.host}

@app.post("/diagnostics/resolve", dependencies=[Depends(verify_token), Depends(rate_limiter)], tags=["Diagnostics"])
def resolve_host(req: PingRequest):
    """Resolve a hostname using system DNS and return which DNS server was used"""
    try:
        # Use system resolver (uses configured DNS)
        resolver = dns.resolver.Resolver()
        answers = resolver.resolve(req.host, "A")

        # Get the nameservers that were used
        nameservers = resolver.nameservers
        ips = [rdata.to_text() for rdata in answers]

        return {
            "status": "success",
            "host": req.host,
            "resolved_ips": ips,
            "dns_servers_used": nameservers,
            "message": f"Resolved {req.host} using DNS servers: {', '.join(nameservers)}"
        }
    except dns.resolver.NXDOMAIN:
        return {"status": "failed", "host": req.host, "error": "Domain not found"}
    except dns.resolver.NoAnswer:
        return {"status": "failed", "host": req.host, "error": "No A record found"}
    except Exception as e:
        return {"status": "failed", "host": req.host, "error": f"Resolution failed: {str(e)}"}

@app.get("/diagnostics/dnslookup/{domain}", dependencies=[Depends(verify_token), Depends(rate_limiter)], tags=["Diagnostics"])
def dns_lookup(domain: str):
    """DNS lookup for a domain"""
    # Validate domain format
    if not re.match(r'^[a-zA-Z0-9.-]+$', domain) or len(domain) > 253:
        raise HTTPException(status_code=400, detail="Invalid domain format")

    try:
        answers = dns.resolver.resolve(domain, "A")
        ips = [rdata.to_text() for rdata in answers]
        return {"status": "success", "domain": domain, "ips": ips}
    except dns.resolver.NXDOMAIN:
        return {"status": "failed", "domain": domain, "error": "Domain not found"}
    except dns.resolver.NoAnswer:
        return {"status": "failed", "domain": domain, "error": "No A record found"}
    except Exception as e:
        return {"status": "failed", "domain": domain, "error": "DNS lookup failed"}

@app.post("/proxy/diagnostics", tags=["Diagnostics"])
async def proxy_diagnostics(request: Request):
    try:
        body = await request.json()
    except Exception:
        body = {}

    url = "http://127.0.0.1:8002/diagnostics/comprehensive"
    timeout = httpx.Timeout(180.0, connect=15.0)
    async with httpx.AsyncClient(timeout=timeout) as client:
        try:
            r = await client.post(url, json=body, headers={"Content-Type": "application/json"})
            
            # DEBUG: Print what we received
            print(f"🔍 Status Code: {r.status_code}")
            print(f"🔍 Response Headers: {r.headers}")
            print(f"🔍 Response Text (first 500 chars): {r.text[:500]}")
            
            try:
                return r.json()
            except Exception as e:
                print(f"🔍 JSON Parse Error: {e}")
                return {
                    "status": "error", 
                    "message": "Upstream returned non-JSON", 
                    "upstream_status": r.status_code, 
                    "text": r.text[:200],
                    "content_type": r.headers.get("content-type", "unknown")
                }
        except httpx.ConnectError:
            return {"status": "error", "message": "Diagnostics service not reachable on 8001", "code": "DIAG_BACKEND_DOWN"}
        except httpx.ReadTimeout:
            return {"status": "error", "message": "Diagnostics timed out", "code": "DIAG_TIMEOUT"}
        except Exception as e:
            return {"status": "error", "message": f"Proxy error: {str(e)}", "code": "DIAG_PROXY_ERROR"}



@app.post("/diagnostics/traceroute", dependencies=[Depends(verify_token), Depends(rate_limiter)], tags=["Diagnostics"])
def run_traceroute(req: TraceRequest):
    """Run traceroute (Windows/Linux only)"""
    os_type = platform.system()

    try:
        if os_type == "Windows":
            cmd = ["tracert", "-h", "15", req.host]  # Limit to 15 hops
        elif os_type == "Linux":
            cmd = ["traceroute", "-m", "15", req.host]  # Limit to 15 hops
        else:
            raise HTTPException(status_code=400, detail=f"Unsupported OS: {os_type}")

        result = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=True)
        return {
            "status": "success",
            "host": req.host,
            "output": result.stdout.splitlines()
        }

    except subprocess.TimeoutExpired:
        raise HTTPException(status_code=408, detail="Traceroute operation timed out")
    except subprocess.CalledProcessError:
        return {"status": "failed", "host": req.host, "error": "Traceroute failed"}
    except Exception:
        raise HTTPException(status_code=500, detail="Internal server error")

@app.get("/diagnostics/speedtest", dependencies=[Depends(verify_token), Depends(rate_limiter)], tags=["Diagnostics"])
def run_speedtest():
    """Run internet speedtest (download, upload, ping)"""
    try:
        st = speedtest.Speedtest()
        st.get_best_server()

        # Get server info
        server_info = st.get_best_server()

        download = round(st.download() / 1_000_000, 2)  # Mbps
        upload = round(st.upload() / 1_000_000, 2)      # Mbps
        ping_val = st.results.ping

        return {
            "status": "success",
            "ping_ms": ping_val,
            "download_mbps": download,
            "upload_mbps": upload,
            "server": {
                "name": server_info["name"],
                "country": server_info["country"],
                "sponsor": server_info["sponsor"]
            }
        }
    except Exception as e:
        return {"status": "failed", "error": "Speedtest failed"}

@app.get("/health", tags=["System"])
def health_check():
    """Health check endpoint"""
    return {
        "status": "healthy",
        "platform": platform.system(),
        "version": "1.0.0",
        "timestamp": time.time()
    }

if __name__ == "__main__":
    import uvicorn

    # Find a free port to avoid conflicts
    free_port = find_free_port(8000)

    if free_port != 8000:
        print(f"WARNING: Port 8000 is busy, using port {free_port}")
        print(f"Update your Electron app to use: http://127.0.0.1:{free_port}")

    print(f"Starting NetMate Backend on port {free_port}")
    uvicorn.run(app, host="127.0.0.1", port=free_port, log_level="info")

# Remove the duplicate endpoint definition and fix the first one
@app.get("/diagnostics/full", dependencies=[Depends(verify_token), Depends(rate_limiter)], tags=["Diagnostics"])
def full_diagnostics():
    """Comprehensive network diagnostics"""
    results = {
        "timestamp": time.time(),
        "internet": {},
        "dns": {},
        "ping": {},
        "speedtest": {},
        "network_info": {}
    }

    # 1. Internet connectivity
    try:
        response = requests.get("https://www.google.com", timeout=10)
        results["internet"] = {
            "status": "connected",
            "status_code": response.status_code,
            "response_time": response.elapsed.total_seconds() * 1000
        }
    except Exception as e:
        results["internet"] = {"status": "disconnected", "error": str(e)}

    # 2. DNS resolution test
    test_domains = ["google.com", "cloudflare.com", "github.com"]
    results["dns"]["domains"] = {}
    
    for domain in test_domains:
        try:
            start_time = time.time()
            ip = socket.gethostbyname(domain)
            resolve_time = (time.time() - start_time) * 1000
            results["dns"]["domains"][domain] = {
                "status": "resolved", 
                "ip": ip,
                "resolve_time_ms": round(resolve_time, 2)
            }
        except Exception as e:
            results["dns"]["domains"][domain] = {
                "status": "failed", 
                "error": str(e)
            }

    # 3. Ping common servers
    servers = ["8.8.8.8", "1.1.1.1", "8.8.4.4"]
    for server in servers:
        try:
            latency = ping(server, timeout=3)
            if latency is not None:
                results["ping"][server] = {
                    "status": "reachable",
                    "latency_ms": round(latency * 1000, 2)
                }
            else:
                results["ping"][server] = {
                    "status": "unreachable",
                    "error": "Timeout or host not reachable"
                }
        except Exception as e:
            results["ping"][server] = {
                "status": "error",
                "error": str(e)
            }

    # 4. Speedtest
    try:
        st = speedtest.Speedtest()
        st.get_best_server()
        download = round(st.download() / 1_000_000, 2)
        upload = round(st.upload() / 1_000_000, 2)
        ping_ms = round(st.results.ping, 2)
        results["speedtest"] = {
            "status": "completed",
            "ping_ms": ping_ms,
            "download_mbps": download,
            "upload_mbps": upload,
            "server": st.results.server.get('name', 'Unknown')
        }
    except Exception as e:
        results["speedtest"] = {"status": "failed", "error": str(e)}

    # 5. Network information
    try:
        # Get local IP
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        
        results["network_info"]["local_ip"] = local_ip
        results["network_info"]["hostname"] = socket.gethostname()
        
    except Exception as e:
        results["network_info"]["error"] = str(e)

    return {"status": "success", "data": results}

if __name__ == "__main__":
    import uvicorn

    # Find a free port to avoid conflicts
    free_port = find_free_port(8000)

    if free_port != 8000:
        print(f"WARNING: Port 8000 is busy, using port {free_port}")
        print(f"Update your Electron app to use: http://127.0.0.1:{free_port}")

    print(f"Starting NetMate Backend on port {free_port}")
    uvicorn.run(app, host="127.0.0.1", port=free_port, log_level="info")