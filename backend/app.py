import os
import re
import sys
import json
import argparse
import datetime
from typing import Dict, List, Optional, Any
from pathlib import Path

# Ensure UTF-8 stdout/stderr encoding on Windows
if sys.platform == "win32":
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

# Load environment variables
try:
    from dotenv import load_dotenv
    # Load .env from backend or root directory
    env_backend = Path(__file__).parent / ".env"
    env_root = Path(__file__).parent.parent / ".env"
    if env_backend.exists():
        load_dotenv(env_backend)
    elif env_root.exists():
        load_dotenv(env_root)
    else:
        load_dotenv()
except ImportError:
    pass

# Colors for terminal output
try:
    import colorama
    colorama.init(autoreset=True)
except ImportError:
    pass

GREEN = "\033[92m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
RED = "\033[91m"
MAGENTA = "\033[95m"
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"

from database import ScanStorage

# Initialize persistent storage
storage = ScanStorage(
    mongo_uri=os.getenv("MONGODB_URI"),
    db_name=os.getenv("DATABASE_NAME", "securescan")
)

# =====================================================================
# 1. Jira Client (Real REST API + Contextual Mock Engine)
# =====================================================================

class JiraClient:
    def __init__(self):
        raw_url = os.getenv("JIRA_URL", "").strip().rstrip("/")
        if raw_url:
            import urllib.parse
            if "://" not in raw_url:
                raw_url = f"https://{raw_url}"
            elif raw_url.startswith("http://"):
                raw_url = f"https://{raw_url[7:]}"
            parsed = urllib.parse.urlparse(raw_url)
            if parsed.netloc:
                raw_url = f"{parsed.scheme or 'https'}://{parsed.netloc}"
        self.url = raw_url
        self.user = os.getenv("JIRA_USER", "").strip()
        self.token = os.getenv("JIRA_API_TOKEN", "").strip()
        self.is_configured = bool(
            self.url 
            and not self.url.startswith("https://your-domain") 
            and self.token 
            and not self.token.startswith("your-")
        )

    def fetch_ticket(self, ticket_id: str) -> Dict[str, Any]:
        """Fetch Jira ticket details from REST API or fallback to realistic mock."""
        ticket_id = ticket_id.strip().upper()
        if self.is_configured:
            try:
                import time
                import requests
                from requests.auth import HTTPBasicAuth
                api_endpoint = f"{self.url}/rest/api/3/issue/{ticket_id}"
                auth = HTTPBasicAuth(self.user, self.token)
                headers = {"Accept": "application/json"}
                print(f"\n{CYAN}{BOLD}🌐 [JIRA API REQUEST]{RESET} GET {api_endpoint} (Auth: {self.user})")
                start_t = time.time()
                response = requests.get(api_endpoint, headers=headers, auth=auth, timeout=10)
                elapsed = time.time() - start_t
                if response.status_code == 200:
                    data = response.json()
                    fields = data.get("fields", {})
                    summary = fields.get("summary", "")
                    desc = fields.get("description", "")
                    if isinstance(desc, dict): # Atlassian Document Format (ADF)
                        desc_text = self._extract_adf_text(desc)
                    else:
                        desc_text = str(desc or "")
                    
                    if not desc_text.strip():
                        desc_text = f"Feature summary: '{summary}'. (Note: No extended description was provided in Jira for ticket {ticket_id}. Architectural review evaluated against baseline secure design principles)."

                    issuetype_obj = fields.get("issuetype")
                    issue_type_name = issuetype_obj.get("name", "Story") if isinstance(issuetype_obj, dict) else "Story"

                    priority_obj = fields.get("priority")
                    priority_name = priority_obj.get("name", "Medium") if isinstance(priority_obj, dict) else "Medium"

                    status_obj = fields.get("status")
                    status_name = status_obj.get("name", "In Progress") if isinstance(status_obj, dict) else "In Progress"

                    components_list = fields.get("components") or []
                    component_names = [c.get("name") for c in components_list if isinstance(c, dict) and c.get("name")]

                    print(f"  {GREEN}✓ [JIRA API RESPONSE]{RESET} HTTP 200 OK ({elapsed:.2f}s) | Title: '{summary}' | Status: {status_name} | Priority: {priority_name}")

                    return {
                        "ticket_id": ticket_id,
                        "title": summary or f"Jira Ticket {ticket_id}",
                        "description": desc_text,
                        "issue_type": issue_type_name,
                        "priority": priority_name,
                        "status": status_name,
                        "components": component_names,
                        "source": f"Jira Cloud REST API ({self.url})"
                    }
                else:
                    print(f"  {YELLOW}⚠ [JIRA API WARNING]{RESET} HTTP {response.status_code} for {ticket_id}. Falling back to simulation mode.")
            except Exception as e:
                print(f"  {YELLOW}⚠ [JIRA API ERROR]{RESET} {e}. Falling back to simulation mode.")

        # Intelligent contextual mock generator
        return self._generate_mock_ticket(ticket_id)

    def _extract_adf_text(self, node: Any) -> str:
        """Extract plain text from Atlassian Document Format (ADF)."""
        if isinstance(node, str):
            return node
        if isinstance(node, dict):
            text = node.get("text", "")
            if "content" in node and isinstance(node["content"], list):
                child_texts = [self._extract_adf_text(c) for c in node["content"]]
                return text + "\n".join(filter(None, child_texts))
            return text
        if isinstance(node, list):
            return "\n".join(filter(None, [self._extract_adf_text(c) for c in node]))
        return ""

    def _generate_mock_ticket(self, ticket_id: str) -> Dict[str, Any]:
        """Generate high-fidelity mock ticket specifications for testing."""
        presets = {
            "SEC-101": {
                "title": "Implement OAuth2 SSO and Password Reset Flow",
                "description": (
                    "Implement unified user authentication system with Google & GitHub OAuth2 providers. "
                    "Include password reset mechanism via time-limited JWT tokens sent to email. "
                    "Tokens are currently passed via URL query parameters in the redirect link. "
                    "Stores session tokens in local cookies without HttpOnly flags for SPA client-side access."
                ),
                "components": ["Authentication", "User-Service", "Frontend-SPA"],
                "priority": "High"
            },
            "PROJ-123": {
                "title": "Add File Upload & Cloud Storage Sync Endpoint",
                "description": (
                    "Build a REST endpoint `POST /api/v1/files/upload` to allow users to upload PDF/DOCX invoices and profile images. "
                    "Files will be saved to temporary local directory `/tmp/uploads` before syncing to S3 bucket. "
                    "File types are validated via client-supplied Content-Type header. "
                    "Extracts file metadata using ImageMagick CLI and unzips uploaded archive packages without path filtering."
                ),
                "components": ["File-Service", "S3-Gateway", "API-Router"],
                "priority": "Highest"
            },
            "AUTH-404": {
                "title": "Public User Profile & Webhook Dispatcher Service",
                "description": (
                    "Allow enterprise customers to configure custom outgoing Webhooks triggered on user profile changes. "
                    "The dispatcher sends an HTTP POST request to user-supplied URLs without IP range validation or private subnet restrictions. "
                    "Includes an administrative debug endpoint `/api/admin/raw-query` accepting raw SQL for analytics dashboards."
                ),
                "components": ["Webhooks", "Database", "Admin-Portal"],
                "priority": "Critical"
            }
        }

        if ticket_id in presets:
            preset = presets[ticket_id]
            return {
                "ticket_id": ticket_id,
                "title": preset["title"],
                "description": preset["description"],
                "issue_type": "Security Feature Spec",
                "priority": preset["priority"],
                "status": "In Review",
                "components": preset["components"],
                "source": "SecureScan Simulation Engine"
            }

        # Dynamic mock for any ticket ID (e.g. DEV-999)
        return {
            "ticket_id": ticket_id,
            "title": f"Feature Specification & Backend Integration for {ticket_id}",
            "description": (
                f"Implement REST API endpoints and data model changes for feature ticket {ticket_id}. "
                "Exposes external endpoints with JSON request validation, JWT bearer authentication, "
                "database CRUD operations, and third-party API webhook integrations. "
                "Requires input sanitization, rate limiting, and role-based access control (RBAC)."
            ),
            "issue_type": "Story",
            "priority": "Medium",
            "status": "In Progress",
            "components": ["API-Gateway", "Core-Service"],
            "source": "SecureScan Dynamic Simulation"
        }


# =====================================================================
# 2. LLM Security Review Engine (OpenAI / Groq / Ollama / Built-in Heuristics)
# =====================================================================

class SecurityReviewEngine:
    def __init__(self):
        self.api_key = os.getenv("OPEN_SOURCE_LLM_API_KEY", "")
        self.base_url = os.getenv("LLM_BASE_URL", "https://api.groq.com/openai/v1").rstrip("/")
        self.model_name = os.getenv("LLM_MODEL_NAME", "llama-3.3-70b-versatile")
        
        self.is_configured = bool(
            self.api_key 
            and not self.api_key.startswith("your-") 
            and not self.api_key.startswith("your_")
        )

    def analyze(self, ticket_data: Dict[str, Any]) -> Dict[str, Any]:
        """Perform deep threat modeling & vulnerability analysis."""
        title = ticket_data.get("title", "")
        desc = ticket_data.get("description", "")
        ticket_id = ticket_data.get("ticket_id", "CUSTOM-SPEC")
        components = ticket_data.get("components", [])

        # Try LLM inference if configured
        if self.is_configured:
            try:
                llm_result = self._call_llm_analysis(ticket_id, title, desc, components)
                if llm_result:
                    return llm_result
            except Exception as e:
                print(f"{YELLOW}[!] LLM inference error: {e}. Using deterministic security rule engine.{RESET}")

        # Intelligent Deterministic Security Analyzer Fallback
        return self._heuristic_security_analysis(ticket_id, title, desc, components)

    def _call_llm_analysis(self, ticket_id: str, title: str, desc: str, components: List[str]) -> Optional[Dict[str, Any]]:
        """Call OpenAI-compatible LLM endpoint (Groq / OpenRouter / Ollama / OpenAI)."""
        import time
        import openai
        client = openai.OpenAI(
            api_key=self.api_key,
            base_url=self.base_url
        )

        prompt = f"""
You are SecureScan-AI, an expert Application Security & Threat Modeling Agent.
Perform a thorough, production-grade security architecture review on the following feature specification:

Ticket ID: {ticket_id}
Title: {title}
Components: {', '.join(components) if components else 'General'}
Description / Spec:
{desc}

Return a valid JSON object strictly matching this schema:
{{
  "executive_summary": "High-level security evaluation (2-3 sentences)",
  "overall_risk_score": 75, // 0 to 100 integer score (100 being extreme risk)
  "overall_verdict": "REJECT / CONDITIONALLY_APPROVED / APPROVED",
  "stride_threat_model": [
    {{
      "category": "Spoofing / Tampering / Repudiation / Information Disclosure / Denial of Service / Elevation of Privilege",
      "threat": "Description of threat scenario",
      "impact": "High / Medium / Low",
      "mitigation": "Prescribed architectural mitigation"
    }}
  ],
  "vulnerabilities": [
    {{
      "id": "SEC-VULN-1",
      "title": "Concise vulnerability title",
      "severity": "CRITICAL / HIGH / MEDIUM / LOW / INFO",
      "owasp_category": "A01:2021-Broken Access Control (or relevant OWASP Top 10)",
      "description": "Detailed explanation of the vulnerability and attack vector",
      "affected_component": "Component name",
      "remediation": "Step-by-step remediation guide",
      "code_snippet": "// Secure implementation code example\\n..."
    }}
  ],
  "security_checklist": [
    "Checklist item 1",
    "Checklist item 2"
  ]
}}
"""
        print(f"\n{MAGENTA}{BOLD}⚡ [GROQ LLM INFERENCE REQUEST]{RESET} Model: {self.model_name} | Endpoint: {self.base_url}")
        print(f"  {DIM}→ Sending prompt ({len(prompt)} chars) for ticket '{ticket_id}'...{RESET}")
        start_t = time.time()
        
        response = client.chat.completions.create(
            model=self.model_name,
            messages=[
                {"role": "system", "content": "You are SecureScan-AI, an elite cyber security architect. You respond ONLY with clean, valid JSON."},
                {"role": "user", "content": prompt}
            ],
            temperature=0.2,
            response_format={"type": "json_object"}
        )

        elapsed = time.time() - start_t
        raw_content = response.choices[0].message.content
        if raw_content:
            raw_content = raw_content.strip()
            if raw_content.startswith("```json"):
                raw_content = raw_content[7:]
            if raw_content.startswith("```"):
                raw_content = raw_content[3:]
            if raw_content.endswith("```"):
                raw_content = raw_content[:-3]
            data = json.loads(raw_content.strip())
            data["analyzed_by"] = f"LLM ({self.model_name})"
            print(f"  {GREEN}✓ [GROQ LLM RESPONSE]{RESET} Completed in {elapsed:.2f}s | Identified {len(data.get('vulnerabilities', []))} vulnerabilities, {len(data.get('stride_threat_model', []))} STRIDE threats | Verdict: {data.get('overall_verdict')} (Risk Score: {data.get('overall_risk_score')}/100)")
            return data
        return None

    def _heuristic_security_analysis(self, ticket_id: str, title: str, desc: str, components: List[str]) -> Dict[str, Any]:
        """Deep deterministic rule-based threat model and vulnerability classifier."""
        text = f"{title} {desc}".lower()
        vulns = []
        stride = []
        checklist = []
        risk_score = 30 # Baseline

        # Rule 1: Authentication & Token Leakage in URLs
        if any(k in text for k in ["token", "jwt", "password reset", "oauth", "sso", "url query", "redirect"]):
            risk_score += 25
            vulns.append({
                "id": "SEC-VULN-01",
                "title": "Sensitive Authentication Token Transmitted via URL Query Parameters",
                "severity": "HIGH",
                "owasp_category": "A02:2021-Cryptographic Failures",
                "description": "Passing password reset or session tokens in URL query strings exposes secrets in browser history, proxy server access logs, and HTTP Referer headers.",
                "affected_component": "Auth-Service / Redirect Handler",
                "remediation": "Transmit tokens in request body or HTTP authorization headers. Use short-lived, single-use, cryptographically signed tokens with SHA-256 hash validation.",
                "code_snippet": (
                    "# Secure Token Verification & Header Extraction\n"
                    "auth_header = request.headers.get('Authorization')\n"
                    "if not auth_header or not auth_header.startswith('Bearer '):\n"
                    "    raise HTTPException(status_code=401, detail='Missing or invalid authorization header')\n"
                    "token = auth_header.split(' ')[1]\n"
                    "payload = jwt.decode(token, SECRET_KEY, algorithms=['HS256'])"
                )
            })
            stride.append({
                "category": "Information Disclosure",
                "threat": "Token leakage via server access logs and web proxy telemetry",
                "impact": "High",
                "mitigation": "Use Authorization Bearer headers or secure HttpOnly cookies instead of query parameters."
            })
            checklist.append("Ensure tokens are never logged to stdout or logging aggregators.")

        # Rule 2: Insecure Cookie Flags (Missing HttpOnly / SameSite / Secure)
        if any(k in text for k in ["cookie", "session", "spa", "localstorage", "local cookie"]):
            risk_score += 20
            vulns.append({
                "id": "SEC-VULN-02",
                "title": "Missing HttpOnly and SameSite Attributes on Session Cookies",
                "severity": "HIGH",
                "owasp_category": "A07:2021-Identification and Authentication Failures",
                "description": "Storing session tokens in accessible cookies without HttpOnly allows Cross-Site Scripting (XSS) attacks to exfiltrate active session credentials.",
                "affected_component": "Cookie Management / Session Layer",
                "remediation": "Set `HttpOnly=True`, `Secure=True`, and `SameSite='Strict'` or `'Lax'` on all authentication cookies.",
                "code_snippet": (
                    "# FastAPI Secure Cookie Setting\n"
                    "response.set_cookie(\n"
                    "    key='session_id',\n"
                    "    value=session_token,\n"
                    "    httponly=True,   # Prevents client-side JS XSS exfiltration\n"
                    "    secure=True,     # Requires HTTPS\n"
                    "    samesite='lax',  # CSRF mitigation\n"
                    "    max_age=3600\n"
                    ")"
                )
            })
            stride.append({
                "category": "Spoofing",
                "threat": "Session hijacking via Cross-Site Scripting (XSS)",
                "impact": "High",
                "mitigation": "Enforce HttpOnly and Secure cookie flags across all environments."
            })

        # Rule 3: File Upload Vulnerabilities & Path Traversal / Zip Slip
        if any(k in text for k in ["file", "upload", "s3", "archive", "zip", "imagemagick", "/tmp"]):
            risk_score += 30
            vulns.append({
                "id": "SEC-VULN-03",
                "title": "Unrestricted File Upload & Path Traversal (Zip Slip / Command Injection)",
                "severity": "CRITICAL",
                "owasp_category": "A03:2021-Injection",
                "description": "Validating file types solely using client-provided Content-Type headers allows arbitrary binary execution. Unsanitized archive extraction permits Zip-Slip directory traversal.",
                "affected_component": "File-Service / Storage Pipeline",
                "remediation": "Validate files using magic-byte inspection (e.g. `python-magic`), generate server-side UUID filenames, and strictly validate file paths before extracting archives.",
                "code_snippet": (
                    "import os, uuid, magic\n\n"
                    "ALLOWED_MIMES = {'image/jpeg', 'image/png', 'application/pdf'}\n\n"
                    "def save_uploaded_file(file_bytes: bytes, filename: str) -> str:\n"
                    "    mime = magic.from_buffer(file_bytes, mime=True)\n"
                    "    if mime not in ALLOWED_MIMES:\n"
                    "        raise ValueError(f'Disallowed file mime type: {mime}')\n"
                    "    safe_filename = f'{uuid.uuid4().hex}_{os.path.basename(filename)}'\n"
                    "    return safe_filename"
                )
            })
            stride.append({
                "category": "Tampering",
                "threat": "Arbitrary file overwrite and remote code execution via malicious file upload",
                "impact": "Critical",
                "mitigation": "Inspect magic bytes, sanitize paths, and isolate execution in unprivileged sandboxes."
            })
            checklist.append("Store uploaded files outside web server root or on object storage (AWS S3) with restricted IAM.")

        # Rule 4: Server-Side Request Forgery (SSRF) in Webhooks
        if any(k in text for k in ["webhook", "dispatcher", "outgoing", "http post", "url", "user-supplied url"]):
            risk_score += 25
            vulns.append({
                "id": "SEC-VULN-04",
                "title": "Server-Side Request Forgery (SSRF) via Unvalidated Webhook Endpoints",
                "severity": "HIGH",
                "owasp_category": "A10:2021-Server-Side Request Forgery (SSRF)",
                "description": "Allowing users to specify arbitrary target URLs for webhook dispatches without blocking private IP ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.1, 169.254.169.254) allows attackers to probe internal cloud metadata and intranet services.",
                "affected_component": "Webhook Dispatcher",
                "remediation": "Resolve destination DNS and verify target IP addresses are public, non-reserved IP ranges before establishing outbound HTTP connections.",
                "code_snippet": (
                    "import ipaddress, socket, urllib.parse\n\n"
                    "def validate_webhook_url(url: str):\n"
                    "    parsed = urllib.parse.urlparse(url)\n"
                    "    if parsed.scheme not in ['http', 'https']:\n"
                    "        raise ValueError('Invalid URL protocol')\n"
                    "    ip = socket.gethostbyname(parsed.hostname)\n"
                    "    ip_obj = ipaddress.ip_address(ip)\n"
                    "    if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:\n"
                    "        raise ValueError('Target IP resolves to a restricted private subnet (SSRF Protection)')"
                )
            })
            stride.append({
                "category": "Elevation of Privilege",
                "threat": "Intranet scanning and AWS IMDSv1 credential theft via SSRF",
                "impact": "High",
                "mitigation": "Implement IP blocklisting for RFC-1918 / link-local addresses and proxy outbound webhooks."
            })

        # Rule 5: Raw SQL / Command Execution
        if any(k in text for k in ["raw-query", "sql", "database", "analytics", "debug"]):
            risk_score += 35
            vulns.append({
                "id": "SEC-VULN-05",
                "title": "Raw SQL Injection Vulnerability via Debug Endpoints",
                "severity": "CRITICAL",
                "owasp_category": "A03:2021-Injection",
                "description": "Exposing endpoints that execute user-supplied SQL queries enables complete database extraction, data corruption, and potential privilege escalation.",
                "affected_component": "Admin API / Database Layer",
                "remediation": "Remove raw query endpoints from production. Use parameterized queries or ORM models with strict Role-Based Access Control (RBAC).",
                "code_snippet": (
                    "# Use Parameterized Queries only\n"
                    "cursor.execute(\n"
                    "    'SELECT id, username, email FROM users WHERE organization_id = :org_id AND status = :status',\n"
                    "    {'org_id': org_id, 'status': 'active'}\n"
                    ")"
                )
            })
            stride.append({
                "category": "Tampering",
                "threat": "Direct database modification and exfiltration through SQL Injection",
                "impact": "Critical",
                "mitigation": "Disable debug endpoints in production and strictly enforce parameterized database access."
            })

        # Default fallback vulnerability if nothing triggered
        if not vulns:
            vulns.append({
                "id": "SEC-VULN-00",
                "title": "Missing Explicit Rate Limiting and Input Validation Schema",
                "severity": "MEDIUM",
                "owasp_category": "A04:2021-Insecure Design",
                "description": "Endpoint lacks explicit rate limiting headers and strict input validation filters, leaving it vulnerable to brute force and resource exhaustion.",
                "affected_component": "API-Gateway",
                "remediation": "Apply token-bucket rate limiting (e.g., Redis rate-limiter) and strict Pydantic model validation.",
                "code_snippet": (
                    "from fastapi_limiter.depends import RateLimiter\n\n"
                    "@app.post('/api/resource', dependencies=[Depends(RateLimiter(times=20, seconds=60))])\n"
                    "async def create_resource(data: ResourceSchema):\n"
                    "    return {'status': 'ok'}"
                )
            })
            stride.append({
                "category": "Denial of Service",
                "threat": "Resource exhaustion and endpoint flooding",
                "impact": "Medium",
                "mitigation": "Implement Redis-backed rate limiting per IP / API token."
            })

        checklist.extend([
            "Enforce TLS 1.3 encryption for all in-transit communications.",
            "Verify all API endpoints are covered by automated integration security tests.",
            "Ensure audit logging captures principal identity, timestamp, IP address, and operation outcome."
        ])

        # Clamp risk score
        risk_score = min(max(risk_score, 15), 95)
        verdict = "REJECT" if risk_score >= 70 else ("CONDITIONALLY_APPROVED" if risk_score >= 40 else "APPROVED")

        return {
            "executive_summary": (
                f"Security evaluation for '{title}' identified {len(vulns)} key vulnerability areas with an overall risk score of {risk_score}/100. "
                f"Architecture status is {verdict}. Immediate attention required for {sum(1 for v in vulns if v['severity'] in ['CRITICAL', 'HIGH'])} high-risk findings."
            ),
            "overall_risk_score": risk_score,
            "overall_verdict": verdict,
            "stride_threat_model": stride,
            "vulnerabilities": vulns,
            "security_checklist": list(set(checklist)),
            "analyzed_by": "SecureScan Security Engine (Rule-Based & STRIDE Matrix)"
        }


# =====================================================================
# 3. Report Generator (Markdown & Formatted CLI Output)
# =====================================================================

class ReportGenerator:
    @staticmethod
    def generate_markdown(scan_data: Dict[str, Any]) -> str:
        """Generate structured GitHub-flavored Markdown security audit report."""
        t_id = scan_data.get("ticket_id", "N/A")
        title = scan_data.get("title", "Security Assessment")
        risk_score = scan_data.get("risk_score", 0)
        verdict = scan_data.get("verdict", "IN REVIEW")
        created_at = scan_data.get("created_at", datetime.datetime.now().isoformat())
        summary = scan_data.get("summary", "")
        vulns = scan_data.get("vulnerabilities", [])
        stride = scan_data.get("stride_threat_model", [])
        checklist = scan_data.get("security_checklist", [])

        # Verdict badge color
        badge = "🔴 CRITICAL RISK" if risk_score >= 70 else ("🟡 MODERATE RISK" if risk_score >= 40 else "🟢 LOW RISK")

        md = f"""# 🛡️ SecureScan-AI: Security Architecture Review Report

**Ticket ID:** `{t_id}`  
**Feature Title:** {title}  
**Date Generated:** {created_at}  
**Risk Score:** `{risk_score}/100` ({badge})  
**Security Verdict:** **{verdict}**  

---

## 📋 Executive Summary
{summary}

---

## 🎯 STRIDE Threat Model Assessment
| Category | Threat Scenario | Impact | Mitigation Strategy |
| :--- | :--- | :--- | :--- |
"""
        for item in stride:
            md += f"| **{item.get('category')}** | {item.get('threat')} | `{item.get('impact')}` | {item.get('mitigation')} |\n"

        md += "\n---\n\n## ⚠️ Identified Vulnerabilities & Remediation\n"

        for v in vulns:
            sev = v.get("severity", "INFO")
            sev_badge = f"🔴 {sev}" if sev in ["CRITICAL", "HIGH"] else (f"🟡 {sev}" if sev == "MEDIUM" else f"🟢 {sev}")
            md += f"""
### [{v.get('id')}] {v.get('title')}
- **Severity:** **{sev_badge}**
- **OWASP Category:** `{v.get('owasp_category', 'N/A')}`
- **Affected Component:** `{v.get('affected_component', 'N/A')}`

#### Description
{v.get('description')}

#### Recommended Remediation
{v.get('remediation')}

"""
            if v.get("code_snippet"):
                md += f"```python\n{v.get('code_snippet')}\n```\n"

        md += "\n---\n\n## ✅ Pre-Deployment Security Checklist\n"
        for item in checklist:
            md += f"- [ ] {item}\n"

        md += f"\n\n*Report automatically generated by SecureScan-AI ({scan_data.get('analyzed_by', 'Engine')})*\n"
        return md

    @staticmethod
    def print_cli_summary(scan_data: Dict[str, Any]):
        """Render beautiful colored terminal report."""
        print(f"\n{CYAN}{BOLD}{'='*70}{RESET}")
        print(f"{CYAN}{BOLD}               🛡️  SECURESCAN-AI SECURITY AUDIT REPORT  🛡️{RESET}")
        print(f"{CYAN}{BOLD}{'='*70}{RESET}")
        
        t_id = scan_data.get("ticket_id", "N/A")
        title = scan_data.get("title", "")
        risk_score = scan_data.get("risk_score", 0)
        verdict = scan_data.get("verdict", "")

        risk_color = RED if risk_score >= 70 else (YELLOW if risk_score >= 40 else GREEN)

        print(f" {BOLD}Ticket:{RESET}          {CYAN}{t_id}{RESET} - {title}")
        print(f" {BOLD}Risk Score:{RESET}      {risk_color}{BOLD}{risk_score} / 100{RESET}")
        print(f" {BOLD}Verdict:{RESET}         {risk_color}{BOLD}{verdict}{RESET}")
        print(f" {BOLD}Evaluated By:{RESET}    {DIM}{scan_data.get('analyzed_by', 'Engine')}{RESET}")
        print(f"{CYAN}{'-'*70}{RESET}")

        print(f"\n{BOLD}[*] Executive Summary:{RESET}")
        print(f"  {scan_data.get('summary')}\n")

        print(f"{BOLD}[*] Identified Vulnerabilities ({len(scan_data.get('vulnerabilities', []))}):{RESET}")
        for v in scan_data.get("vulnerabilities", []):
            sev = v.get("severity", "INFO")
            s_color = RED if sev in ["CRITICAL", "HIGH"] else (YELLOW if sev == "MEDIUM" else GREEN)
            print(f"  {s_color}[{sev}]{RESET} {BOLD}{v.get('id')}: {v.get('title')}{RESET}")
            print(f"      {DIM}OWASP:{RESET} {v.get('owasp_category')} | {DIM}Component:{RESET} {v.get('affected_component')}")
            print(f"      {CYAN}Remedy:{RESET} {v.get('remediation')}")

        print(f"\n{BOLD}[*] STRIDE Threat Model Items ({len(scan_data.get('stride_threat_model', []))}):{RESET}")
        for s in scan_data.get("stride_threat_model", []):
            print(f"  {MAGENTA}• [{s.get('category')}]{RESET} {s.get('threat')} ({DIM}Mitigation: {s.get('mitigation')}{RESET})")

        print(f"\n{GREEN}{BOLD}[+] Scan complete! Report saved to database.{RESET}\n")


# =====================================================================
# 4. Orchestration Pipeline
# =====================================================================

def execute_security_review(ticket_id: Optional[str] = None, custom_title: Optional[str] = None, custom_desc: Optional[str] = None) -> Dict[str, Any]:
    """Complete end-to-end security review pipeline."""
    jira_client = JiraClient()
    engine = SecurityReviewEngine()

    if ticket_id:
        print(f"\n{CYAN}{BOLD}[*] Step 1: Connecting to Jira & Fetching '{ticket_id}'...{RESET}")
        ticket_data = jira_client.fetch_ticket(ticket_id)
    else:
        print(f"\n{CYAN}{BOLD}[*] Step 1: Ingesting Custom Specification...{RESET}")
        ticket_data = {
            "ticket_id": "CUSTOM-SPEC",
            "title": custom_title or "Custom Architectural Spec",
            "description": custom_desc or "No description provided.",
            "components": ["Custom-App"],
            "source": "Direct Submission"
        }

    print(f"  {GREEN}✓{RESET} Ingested spec: {BOLD}{ticket_data['title']}{RESET} ({ticket_data.get('source')})")

    print(f"{CYAN}{BOLD}[*] Step 2: Running AI Security Review & Threat Modeling...{RESET}")
    analysis = engine.analyze(ticket_data)
    print(f"  {GREEN}✓{RESET} Threat modeling and vulnerability classification complete.")

    vulns = analysis.get("vulnerabilities", [])
    sev_counts = {
        "CRITICAL": sum(1 for v in vulns if v.get("severity") == "CRITICAL"),
        "HIGH": sum(1 for v in vulns if v.get("severity") == "HIGH"),
        "MEDIUM": sum(1 for v in vulns if v.get("severity") == "MEDIUM"),
        "LOW": sum(1 for v in vulns if v.get("severity") == "LOW"),
        "INFO": sum(1 for v in vulns if v.get("severity") == "INFO")
    }

    scan_record = {
        "ticket_id": ticket_data["ticket_id"],
        "title": ticket_data["title"],
        "description": ticket_data["description"],
        "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "risk_score": analysis.get("overall_risk_score", 50),
        "verdict": analysis.get("overall_verdict", "CONDITIONALLY_APPROVED"),
        "summary": analysis.get("executive_summary", ""),
        "severity_counts": sev_counts,
        "stride_threat_model": analysis.get("stride_threat_model", []),
        "vulnerabilities": vulns,
        "security_checklist": analysis.get("security_checklist", []),
        "analyzed_by": analysis.get("analyzed_by", "SecureScan-AI")
    }

    print(f"{CYAN}{BOLD}[*] Step 3: Generating Markdown Artifact Report...{RESET}")
    scan_record["markdown_report"] = ReportGenerator.generate_markdown(scan_record)
    print(f"  {GREEN}✓{RESET} Markdown artifact built.")

    print(f"{CYAN}{BOLD}[*] Step 4: Persisting Results to Database...{RESET}")
    scan_id = storage.save_scan(scan_record)
    scan_record["id"] = scan_id
    print(f"  {GREEN}✓{RESET} Saved record with ID: {BOLD}{scan_id}{RESET}")

    return scan_record


# =====================================================================
# 5. FastAPI Web Application Server
# =====================================================================

try:
    from fastapi import FastAPI, HTTPException
    from fastapi.middleware.cors import CORSMiddleware
    from fastapi.staticfiles import StaticFiles
    from fastapi.responses import FileResponse
    from pydantic import BaseModel

    api = FastAPI(
        title="SecureScan-AI API",
        description="Automated Security Review & Threat Modeling Agent",
        version="2.0.0"
    )

    api.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    class JiraScanRequest(BaseModel):
        command: Optional[str] = None
        ticket_id: Optional[str] = None

    class CustomScanRequest(BaseModel):
        title: str
        description: str
        components: Optional[List[str]] = []

    @api.get("/api/health")
    def health_check():
        jira_client = JiraClient()
        llm_engine = SecurityReviewEngine()
        return {
            "status": "online",
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "jira_configured": jira_client.is_configured,
            "llm_configured": llm_engine.is_configured,
            "llm_model": llm_engine.model_name,
            "database_mode": "MongoDB" if storage.use_mongo else "SQLite Local",
            "storage_path": storage.sqlite_path if not storage.use_mongo else "MongoDB Cluster"
        }

    @api.post("/api/scan/jira")
    def api_scan_jira(req: JiraScanRequest):
        ticket_id = req.ticket_id
        if not ticket_id and req.command:
            # Extract ticket using regex
            match = re.search(r'\b([A-Z]+-\d+)\b', req.command.upper())
            if match:
                ticket_id = match.group(1)
            else:
                ticket_id = "SEC-101" # Default demo ticket

        if not ticket_id:
            raise HTTPException(status_code=400, detail="No Jira ticket ID provided or found in command.")

        result = execute_security_review(ticket_id=ticket_id)
        return result

    @api.post("/api/scan/custom")
    def api_scan_custom(req: CustomScanRequest):
        if not req.description.strip():
            raise HTTPException(status_code=400, detail="Specification description cannot be empty.")
        result = execute_security_review(custom_title=req.title, custom_desc=req.description)
        return result

    @api.get("/api/scans")
    def api_list_scans(limit: int = 20):
        return storage.list_scans(limit=limit)

    @api.get("/api/scans/{scan_id}")
    def api_get_scan(scan_id: str):
        record = storage.get_scan(scan_id)
        if not record:
            raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")
        return record

    # Serve static frontend dashboard
    frontend_dir = Path(__file__).parent.parent / "frontend"
    if frontend_dir.exists() and (frontend_dir / "index.html").exists():
        api.mount("/static", StaticFiles(directory=str(frontend_dir)), name="static")

        @api.get("/")
        async def serve_index():
            return FileResponse(frontend_dir / "index.html")

except ImportError:
    api = None


# =====================================================================
# 6. Command Line Interface (CLI) Entrypoint
# =====================================================================

def parse_command_for_ticket(command_str: str) -> Optional[str]:
    print(f"\n{CYAN}{BOLD}[*] Parsing Command:{RESET} '{command_str}'")
    ticket_pattern = r'\b([A-Z]+-\d+)\b'
    match = re.search(ticket_pattern, command_str.upper())
    if not match:
        print(f"{RED}[-] Error: No valid Jira Ticket ID found in command.{RESET}")
        print(f"{YELLOW}[!] Example: 'perform security review for SEC-101'{RESET}")
        return None
    ticket_id = match.group(1)
    print(f"{GREEN}[+] Extracted Ticket ID:{RESET} {BOLD}{ticket_id}{RESET}")
    return ticket_id


def start_server(host: str = "0.0.0.0", port: int = 8000):
    if api is None:
        print(f"{RED}[-] Error: FastAPI dependencies not available. Run 'pip install -r requirements.txt'{RESET}")
        sys.exit(1)
    try:
        import uvicorn
        print(f"\n{GREEN}{BOLD}[+] Starting SecureScan-AI Web Server on http://{host}:{port}{RESET}")
        print(f"{CYAN}Open http://localhost:{port} in your browser for the Web Dashboard.{RESET}\n")
        uvicorn.run(api, host=host, port=port)
    except ImportError:
        print(f"{RED}[-] Error: uvicorn is not installed. Please run 'pip install -r requirements.txt'.{RESET}")
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(
        description="SecureScan-AI: Automated AI Security Architecture Review Agent"
    )
    parser.add_argument("-c", "--command", type=str, help="Natural language command (e.g. 'perform security review for SEC-101')")
    parser.add_argument("-t", "--ticket", type=str, help="Direct Jira ticket ID (e.g. 'PROJ-123')")
    parser.add_argument("-f", "--file", type=str, help="Path to local code or specification file to review")
    parser.add_argument("-s", "--serve", action="store_true", help="Launch FastAPI Web Dashboard & REST API server")
    parser.add_argument("--port", type=int, default=int(os.getenv("SERVER_PORT", 8000)), help="Port for web server (default: 8000)")
    parser.add_argument("--host", type=str, default=os.getenv("SERVER_HOST", "0.0.0.0"), help="Host for web server (default: 0.0.0.0)")
    parser.add_argument("-i", "--interactive", action="store_true", help="Start interactive CLI review mode")

    args = parser.parse_args()

    if args.serve:
        start_server(host=args.host, port=args.port)
        return

    ticket_id = None
    if args.ticket:
        ticket_id = args.ticket
    elif args.command:
        ticket_id = parse_command_for_ticket(args.command)
        if not ticket_id:
            sys.exit(1)
    elif args.file:
        file_path = Path(args.file)
        if not file_path.exists():
            print(f"{RED}[-] File not found: {args.file}{RESET}")
            sys.exit(1)
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
        res = execute_security_review(custom_title=file_path.name, custom_desc=content)
        ReportGenerator.print_cli_summary(res)
        return
    elif args.interactive:
        print(f"\n{CYAN}{BOLD}=== SecureScan-AI Interactive Mode ==={RESET}")
        choice = input("Enter Jira Ticket ID (or press Enter for sample 'SEC-101'): ").strip()
        ticket_id = choice if choice else "SEC-101"
    else:
        # Default fallback if no arguments provided: guide user
        print(f"{CYAN}{BOLD}SecureScan-AI Agent{RESET}")
        print(f"Usage examples:")
        print(f"  python app.py -c 'perform security review for SEC-101'")
        print(f"  python app.py -t PROJ-123")
        print(f"  python app.py --serve")
        print(f"  python app.py -i\n")
        print(f"{YELLOW}[*] Running demonstration security review for SEC-101...{RESET}")
        ticket_id = "SEC-101"

    result = execute_security_review(ticket_id=ticket_id)
    ReportGenerator.print_cli_summary(result)


if __name__ == "__main__":
    main()
