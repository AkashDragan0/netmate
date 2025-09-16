from fastapi import FastAPI, HTTPException, Depends, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, field_validator
import platform
import subprocess
import ipaddress
import re
import time
import socket
import httpx
from collections import defaultdict
from typing import List, Optional, Dict, Any
from ping3 import ping
import dns.resolver
import speedtest
import json
import requests
from requests.adapters import HTTPAdapter
from requests.packages.urllib3.util.retry import Retry

# Diagnostic Request Model
class DiagnosticRequest(BaseModel):
    api_key: Optional[str] = None
    include_ai_analysis: bool = True

    @field_validator('api_key')
    @classmethod
    def validate_api_key(cls, v):
        # Only validate API key format if it's provided and not empty
        if v and v.strip() and not v.startswith('AIza'):  # Fixed: startswith not startsWith
            raise ValueError('Invalid API key format')
        return v

class ComprehensiveDiagnostics:
    def __init__(self):
        self.results = {
            "timestamp": time.time(),
            "summary": {"total_tests": 0, "passed": 0, "failed": 0, "warnings": 0},
            "tests": {},
            "errors": [],
            "recommendations": [],
            "ai_analysis": None
        }

    async def run_all_tests(self, api_key: str = None):
        """Run all diagnostic tests"""
        print("🔍 Starting comprehensive network diagnostics...")

        # Run individual tests
        await self._test_internet_connectivity()
        await self._test_dns_resolution()
        await self._test_ping_connectivity()
        await self._test_speedtest()
        await self._test_network_info()

        # Calculate summary
        self._calculate_summary()

        # Get AI analysis if API key provided
        if api_key and self.results["errors"]:
            self.results["ai_analysis"] = await self._get_ai_analysis(api_key)

        return self.results

    async def _test_internet_connectivity(self):
        """Test basic internet connectivity"""
        test_name = "internet_connectivity"
        print(f"🌐 Testing {test_name}...")

        try:
            start_time = time.time()
            response = requests.get("https://www.google.com", timeout=10)
            response_time = round((time.time() - start_time) * 1000, 2)

            if response.status_code == 200:
                self.results["tests"][test_name] = {
                    "status": "PASS",
                    "details": {
                        "response_time_ms": response_time,
                        "status_code": response.status_code
                    },
                    "message": f"Internet connection active (Response: {response_time}ms)"
                }
            else:
                self._add_error(test_name, f"HTTP {response.status_code}", "Internet connectivity issue")

        except requests.exceptions.Timeout:
            self._add_error(test_name, "TIMEOUT", "Internet connection timeout - check your connection")
        except requests.exceptions.ConnectionError:
            self._add_error(test_name, "CONNECTION_ERROR", "No internet connection - check cables/WiFi")
        except Exception as e:
            self._add_error(test_name, str(e), "Unknown internet connectivity error")

    async def _test_dns_resolution(self):
        """Test DNS resolution for multiple domains"""
        test_name = "dns_resolution"
        print(f"📡 Testing {test_name}...")

        test_domains = ["google.com", "cloudflare.com", "github.com", "stackoverflow.com"]
        dns_results = {}
        failed_domains = []

        for domain in test_domains:
            try:
                start_time = time.time()
                ip = socket.gethostbyname(domain)
                resolve_time = round((time.time() - start_time) * 1000, 2)

                dns_results[domain] = {
                    "status": "RESOLVED",
                    "ip": ip,
                    "resolve_time_ms": resolve_time
                }
            except socket.gaierror as e:
                failed_domains.append(domain)
                dns_results[domain] = {
                    "status": "FAILED",
                    "error": str(e)
                }
            except Exception as e:
                failed_domains.append(domain)
                dns_results[domain] = {
                    "status": "ERROR",
                    "error": str(e)
                }

        if len(failed_domains) == 0:
            self.results["tests"][test_name] = {
                "status": "PASS",
                "details": dns_results,
                "message": f"All {len(test_domains)} domains resolved successfully"
            }
        elif len(failed_domains) < len(test_domains):
            self.results["tests"][test_name] = {
                "status": "WARNING",
                "details": dns_results,
                "message": f"{len(failed_domains)} of {len(test_domains)} domains failed to resolve"
            }
            self._add_error(test_name, "PARTIAL_DNS_FAILURE", f"Failed to resolve: {', '.join(failed_domains)}")
        else:
            self._add_error(test_name, "DNS_COMPLETE_FAILURE", "All DNS resolution failed - check DNS settings")

    async def _test_ping_connectivity(self):
        """Test ping connectivity to key servers"""
        test_name = "ping_connectivity"
        print(f"🏓 Testing {test_name}...")

        servers = {
            "Google DNS": "8.8.8.8",
            "Cloudflare DNS": "1.1.1.1",
            "Quad9 DNS": "9.9.9.9",
            "OpenDNS": "208.67.222.222"
        }

        ping_results = {}
        failed_servers = []

        for name, ip in servers.items():
            try:
                latency = ping(ip, timeout=3)
                if latency is not None:
                    ping_ms = round(latency * 1000, 2)
                    ping_results[name] = {
                        "status": "REACHABLE",
                        "ip": ip,
                        "latency_ms": ping_ms,
                        "quality": self._assess_ping_quality(ping_ms)
                    }
                else:
                    failed_servers.append(name)
                    ping_results[name] = {
                        "status": "UNREACHABLE",
                        "ip": ip,
                        "error": "Timeout or host unreachable"
                    }
            except Exception as e:
                failed_servers.append(name)
                ping_results[name] = {
                    "status": "ERROR",
                    "ip": ip,
                    "error": str(e)
                }

        if len(failed_servers) == 0:
            avg_latency = round(sum(r["latency_ms"] for r in ping_results.values() if "latency_ms" in r) / len(ping_results), 2)
            self.results["tests"][test_name] = {
                "status": "PASS",
                "details": ping_results,
                "message": f"All servers reachable (Avg latency: {avg_latency}ms)"
            }
        elif len(failed_servers) < len(servers):
            self.results["tests"][test_name] = {
                "status": "WARNING", 
                "details": ping_results,
                "message": f"{len(failed_servers)} of {len(servers)} servers unreachable"
            }
            self._add_error(test_name, "PARTIAL_PING_FAILURE", f"Unreachable servers: {', '.join(failed_servers)}")
        else:
            self._add_error(test_name, "PING_COMPLETE_FAILURE", "All ping tests failed - network connectivity issues")

    async def _test_speedtest(self):
        """Test internet speed"""
        test_name = "speed_test"
        print(f"⚡ Testing {test_name}...")

        try:
            st = speedtest.Speedtest()
            st.get_best_server()
            server_info = st.get_best_server()

            # Get results
            download = round(st.download() / 1_000_000, 2)
            upload = round(st.upload() / 1_000_000, 2)
            ping_ms = round(st.results.ping, 2)

            # Assess speeds
            speed_assessment = self._assess_internet_speed(download, upload, ping_ms)

            self.results["tests"][test_name] = {
                "status": "PASS",
                "details": {
                    "ping_ms": ping_ms,
                    "download_mbps": download,
                    "upload_mbps": upload,
                    "server": {
                        "name": server_info.get("name", "Unknown"),
                        "country": server_info.get("country", "Unknown"),
                        "sponsor": server_info.get("sponsor", "Unknown")
                    },
                    "assessment": speed_assessment
                },
                "message": f"Speed test completed - Download: {download}Mbps, Upload: {upload}Mbps, Ping: {ping_ms}ms"
            }

            # Add warnings for slow speeds
            if speed_assessment["overall"] in ["Poor", "Very Poor"]:
                self._add_error(test_name, "SLOW_INTERNET", f"Internet speed is {speed_assessment['overall'].lower()} - consider upgrading")

        except Exception as e:
            self._add_error(test_name, str(e), "Speed test failed - network connectivity issues")

    async def _test_network_info(self):
        """Get network information"""
        test_name = "network_info"
        print(f"🔍 Testing {test_name}...")

        try:
            # Get local IP
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()

            # Get hostname
            hostname = socket.gethostname()

            # Try to get default gateway (Windows/Linux)
            gateway = None
            try:
                if platform.system() == "Windows":
                    result = subprocess.run(["ipconfig"], capture_output=True, text=True, timeout=10)
                    # Parse gateway from ipconfig output (simplified)
                    lines = result.stdout.split('\n')
                    for line in lines:
                        if 'Default Gateway' in line and ':' in line:
                            gateway = line.split(':')[1].strip()
                            break
                else:
                    result = subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True, timeout=10)
                    if result.returncode == 0 and result.stdout:
                        gateway = result.stdout.split()[2]
            except:
                pass

            self.results["tests"][test_name] = {
                "status": "PASS",
                "details": {
                    "local_ip": local_ip,
                    "hostname": hostname,
                    "default_gateway": gateway,
                    "platform": platform.system()
                },
                "message": f"Network info gathered - Local IP: {local_ip}"
            }

        except Exception as e:
            self._add_error(test_name, str(e), "Failed to gather network information")

    def _add_error(self, test_name: str, error_code: str, description: str):
        """Add error to results"""
        self.results["tests"][test_name] = {
            "status": "FAIL",
            "error_code": error_code,
            "message": description
        }
        self.results["errors"].append({
            "test": test_name,
            "code": error_code,
            "description": description
        })

    def _calculate_summary(self):
        """Calculate test summary"""
        for test_name, test_result in self.results["tests"].items():
            self.results["summary"]["total_tests"] += 1

            if test_result["status"] == "PASS":
                self.results["summary"]["passed"] += 1
            elif test_result["status"] == "WARNING":
                self.results["summary"]["warnings"] += 1
            else:
                self.results["summary"]["failed"] += 1

    def _assess_ping_quality(self, ping_ms: float) -> str:
        """Assess ping quality"""
        if ping_ms < 20:
            return "Excellent"
        elif ping_ms < 50:
            return "Good"
        elif ping_ms < 100:
            return "Fair"
        elif ping_ms < 200:
            return "Poor"
        else:
            return "Very Poor"

    def _assess_internet_speed(self, download: float, upload: float, ping: float) -> dict:
        """Assess internet speed quality"""
        def speed_rating(mbps):
            if mbps >= 100:
                return "Excellent"
            elif mbps >= 50:
                return "Very Good"
            elif mbps >= 25:
                return "Good"
            elif mbps >= 10:
                return "Fair"
            elif mbps >= 5:
                return "Poor"
            else:
                return "Very Poor"

        download_rating = speed_rating(download)
        upload_rating = speed_rating(upload / 10)  # Upload is typically lower
        ping_rating = self._assess_ping_quality(ping)

        # Overall assessment
        ratings = ["Excellent", "Very Good", "Good", "Fair", "Poor", "Very Poor"]
        overall_index = max(
            ratings.index(download_rating),
            ratings.index(upload_rating),
            ratings.index(ping_rating)
        )

        return {
            "download": download_rating,
            "upload": upload_rating,
            "ping": ping_rating,
            "overall": ratings[overall_index]
        }

    async def _get_ai_analysis(self, api_key: str) -> dict:
        """Get AI analysis of diagnostic results"""
        try:
            # Prepare data for AI analysis
            error_summary = f"""
Network Diagnostic Results Analysis Request:

SUMMARY:
- Total Tests: {self.results['summary']['total_tests']}
- Passed: {self.results['summary']['passed']}
- Failed: {self.results['summary']['failed']}  
- Warnings: {self.results['summary']['warnings']}

ERRORS FOUND:
"""

            for error in self.results["errors"]:
                error_summary += f"- {error['test']}: {error['code']} - {error['description']}\n"

            error_summary += """
DETAILED TEST RESULTS:
"""
            for test_name, result in self.results["tests"].items():
                error_summary += f"- {test_name}: {result['status']} - {result.get('message', 'No message')}\n"

            error_summary += """
Please provide:
1. A simple explanation of what these network issues mean for a regular user
2. Step-by-step troubleshooting recommendations to fix these problems
3. When to contact ISP or technical support
4. Overall network health assessment

Keep the response clear and non-technical for end users."""

            # Call Gemini AI
            url = "https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent"
            headers = {
                "Content-Type": "application/json",
                "User-Agent": "NetMate-Diagnostics/1.0"
            }
            params = {"key": api_key}
            data = {
                "contents": [{"parts": [{"text": error_summary}]}],
                "generationConfig": {
                    "temperature": 0.3,
                    "topK": 10,
                    "topP": 0.8,
                    "maxOutputTokens": 1024,
                }
            }

            session = requests.Session()
            response = session.post(url, headers=headers, params=params, json=data, timeout=30)
            response.raise_for_status()
            result = response.json()

            if 'candidates' in result and len(result['candidates']) > 0:
                candidate = result['candidates'][0]
                if 'content' in candidate and 'parts' in candidate['content']:
                    parts = candidate['content']['parts']
                    if len(parts) > 0 and 'text' in parts[0]:
                        return {
                            "status": "success",
                            "analysis": parts[0]['text'].strip(),
                            "timestamp": time.time()
                        }

            return {"status": "failed", "error": "No valid AI response"}

        except Exception as e:
            return {"status": "failed", "error": f"AI analysis failed: {str(e)}"}

# FastAPI app for diagnostic tool
app = FastAPI(title="NetMate Diagnostics Tool", version="1.0.0")

# Add CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.options("/diagnostics/comprehensive")
async def opt_diag():
    return {"status": "ok"}

@app.post("/diagnostics/comprehensive", tags=["Diagnostics"])
async def run_comprehensive_diagnostics(req: DiagnosticRequest):
    """Run comprehensive network diagnostics with AI analysis"""
    
    # Only validate API key if AI analysis is actually requested
    if req.include_ai_analysis:
        if not req.api_key:
            return {
                "status": "error",
                "message": "⚠️ API Key Required for AI Analysis\nPlease add your Gemini API key in the chatbot to get AI-powered analysis.\n\nDiagnostics will still run and show technical results.",
                "code": "API_KEY_REQUIRED"
            }
        
        # Validate API key format only when needed
        if not req.api_key.startswith('AIza'):
            return {
                "status": "error", 
                "message": "Invalid API key format. Gemini API keys should start with 'AIza'",
                "code": "INVALID_API_KEY"
            }

    try:
        print(f"🚀 Starting comprehensive diagnostics (AI: {req.include_ai_analysis})")
        
        # Run diagnostics
        diagnostics = ComprehensiveDiagnostics()
        results = await diagnostics.run_all_tests(req.api_key if req.include_ai_analysis else None)
        
        # Determine overall status
        if results["summary"]["failed"] == 0:
            if results["summary"]["warnings"] == 0:
                overall_status = "EXCELLENT"
                status_message = "All network tests passed successfully!"
            else:
                overall_status = "GOOD"
                status_message = "Network is working with minor issues"
        elif results["summary"]["passed"] > results["summary"]["failed"]:
            overall_status = "ISSUES"
            status_message = "Network has some problems that need attention"
        else:
            overall_status = "CRITICAL"
            status_message = "Network has serious connectivity issues"

        return {
            "status": "success",
            "overall_status": overall_status,
            "message": status_message,
            "results": results,
            "timestamp": time.time()
        }

    except Exception as e:
        print(f"💥 Diagnostic error: {str(e)}")
        return {
            "status": "error",
            "message": f"Diagnostic test failed: {str(e)}",
            "code": "DIAGNOSTIC_FAILURE"
        }


@app.get("/", tags=["System"])
def root():
    return {
        "status": "running",
        "message": "NetMate Comprehensive Diagnostics Tool",
        "version": "1.0.0"
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8002, log_level="info")
