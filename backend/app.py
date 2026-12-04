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

try:
    from .database import ScanStorage
except ImportError:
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

    def _build_adf_comment(self, scan_record: Dict[str, Any], include_ac: bool = True) -> Dict[str, Any]:
        """Build an Atlassian Document Format (ADF) comment payload for Jira."""
        def text_node(txt: str, bold: bool = False) -> Dict[str, Any]:
            node: Dict[str, Any] = {"type": "text", "text": txt}
            if bold:
                node["marks"] = [{"type": "strong"}]
            return node

        def paragraph(*parts: Dict[str, Any]) -> Dict[str, Any]:
            return {"type": "paragraph", "content": list(parts)}

        def bullet_list(items: List[str]) -> Dict[str, Any]:
            return {
                "type": "bulletList",
                "content": [
                    {"type": "listItem", "content": [paragraph(text_node(str(item)))]}
                    for item in items
                ]
            }

        vulns = scan_record.get("vulnerabilities", []) or []
        ac_list = scan_record.get("security_acceptance_criteria", []) or []
        content: List[Dict[str, Any]] = [
            paragraph(text_node("SecureScan-AI Security Architecture Review", bold=True)),
            paragraph(
                text_node(f"Risk Score: {scan_record.get('risk_score', 0)}/100  |  Verdict: {scan_record.get('verdict', 'IN REVIEW')}", bold=True)
            ),
            paragraph(text_node(scan_record.get("summary", ""))),
        ]

        if vulns:
            content.append(paragraph(text_node("Identified Vulnerabilities:", bold=True)))
            content.append(bullet_list([
                f"[{v.get('severity', 'INFO')}] {v.get('id', 'VULN')}: {v.get('title', '')} — {v.get('remediation', '')}"
                for v in vulns[:8]
            ]))

        if include_ac and ac_list:
            content.append(paragraph(text_node("Security Acceptance Criteria (Given / When / Then):", bold=True)))
            content.append(bullet_list(ac_list[:8]))

        return {"body": {"type": "doc", "version": 1, "content": content}}

    def post_comment(self, ticket_id: str, scan_record: Dict[str, Any], include_ac: bool = True) -> Dict[str, Any]:
        """Post a security review & acceptance criteria comment to a Jira ticket."""
        ticket_id = ticket_id.strip().upper()
        payload = self._build_adf_comment(scan_record, include_ac=include_ac)
        if not self.is_configured:
            return {
                "status": "simulated",
                "ticket_id": ticket_id,
                "message": "Jira credentials are not configured; generated Jira ADF comment preview.",
                "preview": payload
            }

        try:
            import requests
            from requests.auth import HTTPBasicAuth
            api_endpoint = f"{self.url}/rest/api/3/issue/{ticket_id}/comment"
            auth = HTTPBasicAuth(self.user, self.token)
            headers = {"Accept": "application/json", "Content-Type": "application/json"}
            response = requests.post(api_endpoint, json=payload, headers=headers, auth=auth, timeout=12)
            if response.status_code in (200, 201):
                res_json = response.json()
                return {
                    "status": "posted",
                    "ticket_id": ticket_id,
                    "comment_id": res_json.get("id"),
                    "message": f"Successfully posted security review & acceptance criteria to {ticket_id}."
                }
            return {
                "status": "error",
                "ticket_id": ticket_id,
                "http_status": response.status_code,
                "message": f"Jira returned HTTP {response.status_code}: {response.text[:200]}"
            }
        except Exception as e:
            return {
                "status": "simulated",
                "ticket_id": ticket_id,
                "message": f"Jira unreachable ({e}). Generated comment preview locally.",
                "preview": payload
            }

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

Return a valid JSON object strictly matching this schema (use an integer 0-100 for overall_risk_score and integer risk_weight points per vulnerability; keep threat_diagram labels quoted like A["Label (info)"]):
{{
  "executive_summary": "High-level security evaluation (2-3 sentences)",
  "overall_risk_score": 75,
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
      "risk_weight": 25,
      "owasp_category": "A01:2021-Broken Access Control (or relevant OWASP Top 10)",
      "description": "Detailed explanation of the vulnerability and attack vector",
      "affected_component": "Component name",
      "remediation": "Step-by-step remediation guide",
      "code_snippet": "// Secure implementation code example\\n..."
    }}
  ],
  "exploit_chain": [
    {{
      "step": 1,
      "phase": "Initial Access / Execution / Credential Access / Lateral Movement / Exfiltration",
      "title": "Short step title",
      "description": "How an attacker exploits this step in sequence",
      "targeted_vuln": "SEC-VULN-1"
    }}
  ],
  "threat_diagram": "flowchart LR\\n  node_client([\\"Untrusted Client\\"]) -->|Input| node_api[\\"API Service\\"]\\n  node_api --> node_db[(\\"Database\\")]",
  "security_acceptance_criteria": [
    "Given ..., When ..., Then ..."
  ],
  "security_checklist": [
    "Checklist item 1",
    "Checklist item 2"
  ]
}}
"""
        print(f"\n{MAGENTA}{BOLD}⚡ [LLM INFERENCE REQUEST]{RESET} Model: {self.model_name} | Endpoint: {self.base_url}")
        print(f"  {DIM}→ Sending prompt ({len(prompt)} chars) for ticket '{ticket_id}'...{RESET}")
        start_t = time.time()

        messages = [
            {"role": "system", "content": "You are SecureScan-AI, an elite cyber security architect. You respond ONLY with clean, valid JSON."},
            {"role": "user", "content": prompt}
        ]
        try:
            response = client.chat.completions.create(
                model=self.model_name,
                messages=messages,
                temperature=0.2,
                response_format={"type": "json_object"}
            )
        except Exception as first_err:
            if "json_validate_failed" in str(first_err) or "400" in str(first_err):
                print(f"  {YELLOW}⚠ [LLM RETRY]{RESET} Retrying without strict json_object validator...")
                response = client.chat.completions.create(
                    model=self.model_name,
                    messages=messages,
                    temperature=0.2
                )
            else:
                raise

        elapsed = time.time() - start_t
        raw_content = response.choices[0].message.content
        if raw_content:
            data = self._parse_llm_json(raw_content)
            if not isinstance(data, dict):
                return None
            data = self._sanitize_llm_payload(data, title, components)
            data["analyzed_by"] = f"LLM ({self.model_name})"
            print(f"  {GREEN}✓ [LLM RESPONSE]{RESET} Completed in {elapsed:.2f}s | Identified {len(data.get('vulnerabilities', []))} vulnerabilities, {len(data.get('stride_threat_model', []))} STRIDE threats | Verdict: {data.get('overall_verdict')} (Risk Score: {data.get('overall_risk_score')}/100)")
            return data
        return None

    def _parse_llm_json(self, raw_content: str) -> Optional[Dict[str, Any]]:
        """Extract and parse a JSON object from LLM text output."""
        cleaned = raw_content.strip()
        if cleaned.startswith("```json"):
            cleaned = cleaned[7:]
        elif cleaned.startswith("```"):
            cleaned = cleaned[3:]
        if cleaned.endswith("```"):
            cleaned = cleaned[:-3]
        cleaned = cleaned.strip()
        try:
            return json.loads(cleaned, strict=False)
        except json.JSONDecodeError:
            start = cleaned.find("{")
            end = cleaned.rfind("}")
            if start != -1 and end > start:
                return json.loads(cleaned[start:end + 1], strict=False)
            raise

    def _sanitize_mermaid_diagram(
        self, raw_diagram: Any, title: str, components: List[str], vulns: List[Dict[str, Any]]
    ) -> str:
        """Sanitize LLM-generated Mermaid syntax or fall back to a guaranteed-valid diagram."""
        if not isinstance(raw_diagram, str) or not raw_diagram.strip():
            return self._build_threat_diagram(title, components, vulns)

        text = raw_diagram.strip()
        text = re.sub(r'^```(?:mermaid)?\s*', '', text, flags=re.IGNORECASE)
        text = re.sub(r'\s*```$', '', text)
        text = text.replace("\\n", "\n").strip()

        lines = [ln.rstrip() for ln in text.splitlines() if ln.strip()]
        if not lines or not re.match(r'^(flowchart|graph)\s+(LR|RL|TD|TB|BT)\b', lines[0]):
            return self._build_threat_diagram(title, components, vulns)

        # Quote unquoted square-bracket labels that contain special chars like () or : or /
        def quote_sq(match: re.Match) -> str:
            inner = match.group(1).strip()
            if inner.startswith('"') and inner.endswith('"'):
                return f'[{inner}]'
            if inner.startswith('(') or inner.startswith('['):
                return match.group(0)
            safe_inner = inner.replace('"', "'")
            return f'["{safe_inner}"]'

        sanitized_lines = [lines[0]]
        for ln in lines[1:]:
            fixed = re.sub(r'\[([^\]"]+)\]', quote_sq, ln)
            sanitized_lines.append(fixed)

        joined = "\n".join(sanitized_lines)
        if "-->" not in joined and "-.->" not in joined and "==>" not in joined:
            return self._build_threat_diagram(title, components, vulns)
        return joined

    def _sanitize_llm_payload(self, data: Dict[str, Any], title: str, components: List[str]) -> Dict[str, Any]:
        """Coerce LLM response fields into strict expected types so downstream code never crashes."""
        try:
            score = int(data.get("overall_risk_score", 50))
        except (TypeError, ValueError):
            score = 50
        score = min(max(score, 0), 100)
        data["overall_risk_score"] = score

        verdict = str(data.get("overall_verdict", "")).upper().strip()
        if verdict not in ("REJECT", "CONDITIONALLY_APPROVED", "APPROVED"):
            verdict = "REJECT" if score >= 70 else ("CONDITIONALLY_APPROVED" if score >= 40 else "APPROVED")
        elif score >= 70 and verdict != "REJECT":
            verdict = "REJECT"
        data["overall_verdict"] = verdict

        # Coerce vulnerabilities to list of dicts
        raw_vulns = data.get("vulnerabilities", [])
        if isinstance(raw_vulns, str):
            try:
                raw_vulns = json.loads(raw_vulns)
            except Exception:
                raw_vulns = [raw_vulns] if raw_vulns.strip() else []
        if isinstance(raw_vulns, dict):
            raw_vulns = [raw_vulns]
        if not isinstance(raw_vulns, list):
            raw_vulns = []

        clean_vulns: List[Dict[str, Any]] = []
        for idx, v in enumerate(raw_vulns, start=1):
            if isinstance(v, dict):
                v = dict(v)
                v["id"] = str(v.get("id") or f"SEC-VULN-{idx:02d}")
                v["title"] = str(v.get("title") or f"Security Finding {idx}")
                v["severity"] = str(v.get("severity") or "MEDIUM").upper()
                v["owasp_category"] = str(v.get("owasp_category") or "A04:2021-Insecure Design")
                v["description"] = str(v.get("description") or "")
                v["affected_component"] = str(v.get("affected_component") or "General")
                v["remediation"] = str(v.get("remediation") or "Apply input validation and least-privilege controls.")
                clean_vulns.append(v)
            elif isinstance(v, str) and v.strip():
                clean_vulns.append({
                    "id": f"SEC-VULN-{idx:02d}",
                    "title": v.strip()[:90],
                    "severity": "MEDIUM",
                    "owasp_category": "A04:2021-Insecure Design",
                    "description": v.strip(),
                    "affected_component": "General",
                    "remediation": "Review and remediate this finding."
                })
        data["vulnerabilities"] = clean_vulns

        # Coerce stride_threat_model to list of dicts
        raw_stride = data.get("stride_threat_model", [])
        if not isinstance(raw_stride, list):
            raw_stride = [raw_stride] if isinstance(raw_stride, dict) else []
        clean_stride: List[Dict[str, Any]] = []
        for s in raw_stride:
            if isinstance(s, dict):
                clean_stride.append(s)
            elif isinstance(s, str) and s.strip():
                clean_stride.append({
                    "category": "Tampering",
                    "threat": s.strip(),
                    "impact": "Medium",
                    "mitigation": "Enforce defense-in-depth validation."
                })
        data["stride_threat_model"] = clean_stride

        # Coerce exploit_chain to list of dicts
        raw_chain = data.get("exploit_chain", [])
        if not isinstance(raw_chain, list):
            raw_chain = []
        clean_chain: List[Dict[str, Any]] = []
        for idx, step in enumerate(raw_chain, start=1):
            if isinstance(step, dict):
                clean_chain.append(step)
            elif isinstance(step, str) and step.strip():
                clean_chain.append({
                    "step": idx,
                    "phase": "Exploitation",
                    "title": f"Step {idx}",
                    "description": step.strip(),
                    "targeted_vuln": clean_vulns[0]["id"] if clean_vulns else "SEC-VULN-01"
                })
        data["exploit_chain"] = clean_chain

        # Coerce string lists
        for list_key in ("security_acceptance_criteria", "security_checklist"):
            val = data.get(list_key, [])
            if isinstance(val, str):
                val = [val]
            elif not isinstance(val, list):
                val = []
            data[list_key] = [str(x) for x in val if str(x).strip()]

        data["threat_diagram"] = self._sanitize_mermaid_diagram(
            data.get("threat_diagram"), title, components, clean_vulns
        )
        return data

    def _normalize_risk_weights(self, vulns: List[Dict[str, Any]], risk_score: int) -> List[Dict[str, Any]]:
        """Ensure every vulnerability carries a proportional integer risk_weight for live simulation."""
        dict_vulns = [v for v in (vulns or []) if isinstance(v, dict)]
        if not dict_vulns:
            return dict_vulns
        sev_defaults = {"CRITICAL": 30, "HIGH": 22, "MEDIUM": 14, "LOW": 6, "INFO": 3}
        reducible = max(risk_score - 15, len(dict_vulns) * 5)
        raw_weights = []
        for v in dict_vulns:
            w = v.get("risk_weight")
            try:
                w_int = int(w) if w is not None else 0
            except (TypeError, ValueError):
                w_int = 0
            if w_int <= 0:
                w_int = sev_defaults.get(str(v.get("severity", "MEDIUM")).upper(), 12)
            raw_weights.append(w_int)
        total_raw = sum(raw_weights) or 1
        for v, rw in zip(dict_vulns, raw_weights):
            v["risk_weight"] = max(3, round((rw / total_raw) * reducible))
        return dict_vulns

    def _build_exploit_chain(self, vulns: List[Dict[str, Any]], title: str) -> List[Dict[str, Any]]:
        """Build a realistic multi-step attacker exploit chain from identified vulnerabilities."""
        dict_vulns = [v for v in (vulns or []) if isinstance(v, dict)]
        phase_map = {
            "A01": "Privilege Escalation",
            "A02": "Credential Access",
            "A03": "Execution / Injection",
            "A04": "Initial Access",
            "A05": "Defense Evasion",
            "A07": "Session Hijacking",
            "A10": "Lateral Movement / SSRF",
        }
        chain = []
        ordered = sorted(
            dict_vulns,
            key=lambda v: {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}.get(str(v.get("severity", "")).upper(), 4)
        )
        for idx, v in enumerate(ordered[:4], start=1):
            owasp_prefix = str(v.get("owasp_category", "A04"))[:3]
            phase = phase_map.get(owasp_prefix, "Exploitation")
            chain.append({
                "step": idx,
                "phase": phase,
                "title": f"Exploit {v.get('id', f'VULN-{idx}')}: {v.get('title', 'Weakness')}",
                "description": (
                    f"Targeting {v.get('affected_component', 'application component')}, an attacker leverages "
                    f"{str(v.get('title', 'this flaw')).lower()} to advance deeper into '{title}'."
                ),
                "targeted_vuln": v.get("id", f"SEC-VULN-{idx}")
            })
        if chain:
            chain.append({
                "step": len(chain) + 1,
                "phase": "Impact / Exfiltration",
                "title": "Unauthorized Data Access or Service Compromise",
                "description": f"Chaining the above weaknesses enables full compromise of sensitive assets in '{title}'.",
                "targeted_vuln": ordered[0].get("id", "SEC-VULN-01")
            })
        return chain

    def _build_threat_diagram(self, title: str, components: List[str], vulns: List[Dict[str, Any]]) -> str:
        """Generate a guaranteed-valid Mermaid.js architecture & threat-vector diagram."""
        def clean_label(s: str) -> str:
            cleaned = re.sub(r'[^A-Za-z0-9 ._:/-]', ' ', str(s))
            cleaned = re.sub(r'\s+', ' ', cleaned).strip()
            return cleaned[:40] or "Component"

        comp_nodes = [clean_label(c) for c in (components or ["API-Gateway", "Core-Service"])[:4]]
        lines = [
            "flowchart LR",
            '  node_client(["Untrusted Client"])',
            f'  node_entry["{clean_label(title)}"]',
            "  node_client -->|Input| node_entry",
        ]
        for idx, comp in enumerate(comp_nodes, start=1):
            lines.append(f'  comp_{idx}["{comp}"]')
            lines.append(f"  node_entry --> comp_{idx}")

        dict_vulns = [v for v in (vulns or []) if isinstance(v, dict)]
        for idx, v in enumerate(dict_vulns[:4], start=1):
            vid = clean_label(v.get("id", f"V{idx}"))
            vtitle = clean_label(v.get("title", "Risk"))
            target_idx = ((idx - 1) % len(comp_nodes)) + 1
            lines.append(f'  vuln_{idx}["{vid} - {vtitle}"]')
            lines.append(f"  node_client -.->|Threat| vuln_{idx}")
            lines.append(f"  vuln_{idx} -.-> comp_{target_idx}")
            lines.append(f"  style vuln_{idx} fill:#3b0d14,stroke:#ef4444,color:#fecaca")

        return "\n".join(lines)

    def _heuristic_security_analysis(self, ticket_id: str, title: str, desc: str, components: List[str]) -> Dict[str, Any]:
        """Deep deterministic rule-based threat model and vulnerability classifier."""
        text = f"{title} {desc}".lower()
        vulns = []
        stride = []
        checklist = []
        acceptance_criteria = []
        risk_score = 30 # Baseline

        # Rule 1: Authentication & Token Leakage in URLs
        if any(k in text for k in ["token", "jwt", "password reset", "oauth", "sso", "url query", "redirect"]):
            risk_score += 25
            vulns.append({
                "id": "SEC-VULN-01",
                "title": "Sensitive Authentication Token Transmitted via URL Query Parameters",
                "severity": "HIGH",
                "risk_weight": 25,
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
            acceptance_criteria.append(
                "Given an authentication or password-reset flow, When tokens are exchanged between client and server, Then tokens MUST travel in Authorization headers or POST bodies and NEVER in URL query parameters."
            )

        # Rule 2: Insecure Cookie Flags (Missing HttpOnly / SameSite / Secure)
        if any(k in text for k in ["cookie", "session", "spa", "localstorage", "local cookie"]):
            risk_score += 20
            vulns.append({
                "id": "SEC-VULN-02",
                "title": "Missing HttpOnly and SameSite Attributes on Session Cookies",
                "severity": "HIGH",
                "risk_weight": 20,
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
            acceptance_criteria.append(
                "Given a user login creates a session cookie, When the Set-Cookie header is inspected, Then HttpOnly, Secure, and SameSite=Lax (or Strict) flags MUST all be present."
            )

        # Rule 3: File Upload Vulnerabilities & Path Traversal / Zip Slip
        if any(k in text for k in ["file", "upload", "s3", "archive", "zip", "imagemagick", "/tmp"]):
            risk_score += 30
            vulns.append({
                "id": "SEC-VULN-03",
                "title": "Unrestricted File Upload & Path Traversal (Zip Slip / Command Injection)",
                "severity": "CRITICAL",
                "risk_weight": 30,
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
            acceptance_criteria.append(
                "Given a file or archive upload request, When the server inspects file contents, Then it MUST validate magic bytes against an allowlist, enforce max file size, rename with a server-side UUID, and reject archive paths containing '..'."
            )

        # Rule 4: Server-Side Request Forgery (SSRF) in Webhooks
        if any(k in text for k in ["webhook", "dispatcher", "outgoing", "http post", "user-supplied url", "callback url", "ssrf", "fetch url"]):
            risk_score += 25
            vulns.append({
                "id": "SEC-VULN-04",
                "title": "Server-Side Request Forgery (SSRF) via Unvalidated Webhook Endpoints",
                "severity": "HIGH",
                "risk_weight": 25,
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
            acceptance_criteria.append(
                "Given a user-supplied outbound webhook or callback URL, When DNS resolves to loopback, RFC-1918 private, or 169.254.169.254 metadata IPs, Then the server MUST block the request with HTTP 400."
            )

        # Rule 5: Raw SQL / Command Execution
        if any(k in text for k in ["raw-query", "sql", "database", "analytics", "debug", "cursor.execute", "select * from"]):
            risk_score += 35
            vulns.append({
                "id": "SEC-VULN-05",
                "title": "Raw SQL Injection Vulnerability via Unparameterized Queries or Debug Endpoints",
                "severity": "CRITICAL",
                "risk_weight": 35,
                "owasp_category": "A03:2021-Injection",
                "description": "Exposing endpoints or building queries with interpolated SQL strings enables complete database extraction, data corruption, and potential privilege escalation.",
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
            acceptance_criteria.append(
                "Given any database query accepting user-controlled parameters, When executed against the database, Then bind variables/prepared statements MUST be used with zero string interpolation."
            )

        # Rule 6: Hardcoded Secrets / API Keys (Code & Config Scan)
        if re.search(r'(api_key|secret_key|password|aws_secret|private_key|gsk_|sk-[a-z0-9]{10,}|ghp_[a-z0-9]{10,})\s*[:=]\s*["\'][^"\']{6,}["\']', text):
            risk_score += 30
            vulns.append({
                "id": "SEC-VULN-06",
                "title": "Hardcoded Credentials or API Secrets in Source Code",
                "severity": "CRITICAL",
                "risk_weight": 30,
                "owasp_category": "A07:2021-Identification and Authentication Failures",
                "description": "Embedding API keys, passwords, or signing secrets directly in source files exposes credentials to anyone with repository or artifact access.",
                "affected_component": "Configuration / Source Code",
                "remediation": "Move all secrets to environment variables or a secret manager (AWS Secrets Manager, HashiCorp Vault) and rotate exposed credentials immediately.",
                "code_snippet": (
                    "import os\n\n"
                    "API_KEY = os.environ['SERVICE_API_KEY']  # Fail fast if unset, never hardcode"
                )
            })
            stride.append({
                "category": "Information Disclosure",
                "threat": "Credential compromise via source repository leakage",
                "impact": "Critical",
                "mitigation": "Load secrets exclusively from runtime environment/vault and enforce pre-commit secret scanning."
            })
            acceptance_criteria.append(
                "Given source code or configuration files committed to version control, When secret scanning runs in CI, Then zero hardcoded tokens, passwords, or private keys MUST be present."
            )

        # Rule 7: Dangerous Code Execution / Deserialization / Shell Injection
        if any(k in text for k in ["eval(", "exec(", "pickle.loads", "yaml.load(", "shell=true", "os.system("]):
            risk_score += 30
            vulns.append({
                "id": "SEC-VULN-07",
                "title": "Remote Code Execution Risk via Unsafe Eval, Deserialization, or Shell=True",
                "severity": "CRITICAL",
                "risk_weight": 30,
                "owasp_category": "A03:2021-Injection",
                "description": "Using `eval()`, `exec()`, `pickle.loads()`, `yaml.load()`, or `subprocess(..., shell=True)` allows attackers to execute arbitrary OS commands or Python code.",
                "affected_component": "Runtime Execution Layer",
                "remediation": "Replace `eval`/`pickle` with `json.loads` or `ast.literal_eval`, use `yaml.safe_load`, and pass argument arrays to `subprocess.run(..., shell=False)`.",
                "code_snippet": (
                    "import subprocess, yaml\n\n"
                    "data = yaml.safe_load(raw_yaml)\n"
                    "subprocess.run(['git', 'status'], shell=False, check=True)"
                )
            })
            stride.append({
                "category": "Elevation of Privilege",
                "threat": "Arbitrary command execution on application host",
                "impact": "Critical",
                "mitigation": "Eliminate shell invocation and unsafe deserialization from all request handlers."
            })
            acceptance_criteria.append(
                "Given external payloads or CLI invocations, When parsed or executed by the backend, Then unsafe eval/pickle/shell=True calls MUST NOT be used."
            )

        # Rule 8: Insecure TLS / Weak Cryptography / Wildcard CORS
        if any(k in text for k in ["verify=false", "allow_origins=[\"*\"]", "allow_origins=['*']", "md5(", "sha1("]):
            risk_score += 18
            vulns.append({
                "id": "SEC-VULN-08",
                "title": "Insecure TLS Verification, Weak Hashing, or Permissive Wildcard CORS",
                "severity": "MEDIUM",
                "risk_weight": 18,
                "owasp_category": "A05:2021-Security Misconfiguration",
                "description": "Disabling TLS certificate checks (`verify=False`), using broken hashes (`MD5`/`SHA1`), or permitting wildcard CORS with credentials widens MITM and cross-origin attack surfaces.",
                "affected_component": "HTTP Client / API Middleware",
                "remediation": "Enable TLS certificate verification (`verify=True`), use SHA-256/Argon2 for hashing, and restrict CORS `allow_origins` to explicit trusted domains.",
                "code_snippet": (
                    "app.add_middleware(\n"
                    "    CORSMiddleware,\n"
                    "    allow_origins=['https://app.example.com'],\n"
                    "    allow_credentials=True,\n"
                    "    allow_methods=['GET', 'POST'],\n"
                    ")"
                )
            })
            stride.append({
                "category": "Information Disclosure",
                "threat": "Man-in-the-middle interception or unauthorized cross-origin API reads",
                "impact": "Medium",
                "mitigation": "Enforce strict TLS certificate validation and explicit CORS origin allowlists."
            })
            acceptance_criteria.append(
                "Given outbound HTTPS requests and API CORS headers, When inspected in staging/production, Then TLS verification MUST be enabled and CORS origins MUST be explicitly allowlisted."
            )

        # Rule 9: DOM XSS / Unsafe HTML Injection
        if any(k in text for k in ["innerhtml", "dangerouslysetinnerhtml", "document.write(", "v-html"]):
            risk_score += 20
            vulns.append({
                "id": "SEC-VULN-09",
                "title": "Cross-Site Scripting (DOM XSS) via Unsanitized HTML Injection",
                "severity": "HIGH",
                "risk_weight": 20,
                "owasp_category": "A03:2021-Injection",
                "description": "Writing dynamic data directly into `innerHTML` or `dangerouslySetInnerHTML` without escaping or DOMPurify sanitization enables arbitrary JavaScript execution in user browsers.",
                "affected_component": "Frontend UI Rendering",
                "remediation": "Use `textContent` for plain text or sanitize HTML with DOMPurify and enforce a strict Content-Security-Policy (CSP).",
                "code_snippet": (
                    "// Prefer textContent over innerHTML\n"
                    "element.textContent = untrustedInput;\n"
                    "// Or sanitize HTML: element.innerHTML = DOMPurify.sanitize(untrustedHtml);"
                )
            })
            stride.append({
                "category": "Spoofing",
                "threat": "Client-side script execution and token theft via DOM XSS",
                "impact": "High",
                "mitigation": "Encode untrusted output with textContent/DOMPurify and deploy Content-Security-Policy."
            })
            acceptance_criteria.append(
                "Given user-controlled strings rendered in the UI, When injected into the DOM, Then characters '<', '>', '&', and quotes MUST be escaped or rendered via textContent."
            )

        # Default fallback vulnerability if nothing triggered
        if not vulns:
            vulns.append({
                "id": "SEC-VULN-00",
                "title": "Missing Explicit Rate Limiting and Input Validation Schema",
                "severity": "MEDIUM",
                "risk_weight": 15,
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
            acceptance_criteria.append(
                "Given repeated requests to public endpoints, When threshold exceeds 20 requests/minute per client, Then the API MUST return HTTP 429 Too Many Requests."
            )

        checklist.extend([
            "Enforce TLS 1.3 encryption for all in-transit communications.",
            "Verify all API endpoints are covered by automated integration security tests.",
            "Ensure audit logging captures principal identity, timestamp, IP address, and operation outcome."
        ])
        acceptance_criteria.append(
            "Given any protected endpoint or sensitive state change, When executed, Then an immutable audit log MUST record actor ID, timestamp, and action outcome without logging secrets."
        )

        # Clamp risk score
        risk_score = min(max(risk_score, 15), 95)
        verdict = "REJECT" if risk_score >= 70 else ("CONDITIONALLY_APPROVED" if risk_score >= 40 else "APPROVED")
        self._normalize_risk_weights(vulns, risk_score)

        return {
            "executive_summary": (
                f"Security evaluation for '{title}' identified {len(vulns)} key vulnerability areas with an overall risk score of {risk_score}/100. "
                f"Architecture status is {verdict}. Immediate attention required for {sum(1 for v in vulns if v['severity'] in ['CRITICAL', 'HIGH'])} high-risk findings."
            ),
            "overall_risk_score": risk_score,
            "overall_verdict": verdict,
            "stride_threat_model": stride,
            "vulnerabilities": vulns,
            "exploit_chain": self._build_exploit_chain(vulns, title),
            "threat_diagram": self._build_threat_diagram(title, components, vulns),
            "security_acceptance_criteria": acceptance_criteria,
            "security_checklist": list(dict.fromkeys(checklist)),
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

        exploit_chain = scan_data.get("exploit_chain", [])
        if exploit_chain:
            md += "\n---\n\n## 🕸️ Attacker's POV: Multi-Step Exploit Chain\n"
            for step in exploit_chain:
                md += f"{step.get('step', '-')}. **[{step.get('phase', 'Attack')}] {step.get('title', '')}** (`{step.get('targeted_vuln', '')}`): {step.get('description', '')}\n"

        threat_diagram = scan_data.get("threat_diagram")
        if threat_diagram:
            md += f"\n---\n\n## 🗺️ Threat Model Architecture Diagram\n```mermaid\n{threat_diagram}\n```\n"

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
                md += f"```\n{v.get('code_snippet')}\n```\n"

        ac_items = scan_data.get("security_acceptance_criteria", [])
        if ac_items:
            md += "\n---\n\n## 🛡️ Security Acceptance Criteria (Shift-Left)\n"
            for ac in ac_items:
                md += f"- {ac}\n"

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

def fetch_github_target(repo_url: str) -> Dict[str, Any]:
    """Fetch source files or PR diff from a GitHub URL (supports optional GITHUB_TOKEN)."""
    import urllib.parse
    import requests

    raw_input = repo_url.strip()
    if raw_input and "://" not in raw_input and raw_input.startswith(("github.com/", "www.github.com/", "raw.githubusercontent.com/")):
        raw_input = f"https://{raw_input}"

    parsed = urllib.parse.urlparse(raw_input)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("Invalid GitHub URL. Example: https://github.com/owner/repo")

    headers = {"Accept": "application/vnd.github+json", "User-Agent": "SecureScan-AI"}
    gh_token = os.getenv("GITHUB_TOKEN", "").strip()
    if gh_token and not gh_token.startswith("your"):
        headers["Authorization"] = f"Bearer {gh_token}"

    def _raise_gh_status(resp: Any, context: str):
        if resp.status_code == 404:
            raise ValueError(
                f"{context} returned HTTP 404. Verify the URL exists and is public "
                "(private repositories require GITHUB_TOKEN in .env)."
            )
        if resp.status_code == 403:
            raise ValueError(
                f"{context} returned HTTP 403 (rate-limited or access denied). "
                "Add GITHUB_TOKEN in .env to increase GitHub API limits."
            )
        raise ValueError(f"{context} returned HTTP {resp.status_code}")

    if parsed.netloc == "raw.githubusercontent.com":
        resp = requests.get(raw_input, headers=headers, timeout=10)
        if resp.status_code != 200:
            _raise_gh_status(resp, "GitHub raw URL")
        return {
            "title": f"GitHub File: {parsed.path.split('/')[-1]}",
            "description": resp.text[:14000],
            "components": ["GitHub-Source"],
            "ticket_id": "GH-FILE"
        }

    if "github.com" not in parsed.netloc:
        raise ValueError("Only github.com or raw.githubusercontent.com URLs are supported.")

    parts = [p for p in parsed.path.strip("/").split("/") if p]
    if len(parts) < 2:
        raise ValueError("GitHub URL must include owner and repository (e.g. https://github.com/owner/repo).")

    owner, repo = parts[0], parts[1].removesuffix(".git")
    # Pull Request URL: /owner/repo/pull/123
    if len(parts) >= 4 and parts[2] == "pull" and parts[3].isdigit():
        pr_num = parts[3]
        pr_res = requests.get(f"https://api.github.com/repos/{owner}/{repo}/pulls/{pr_num}", headers=headers, timeout=10)
        files_res = requests.get(f"https://api.github.com/repos/{owner}/{repo}/pulls/{pr_num}/files", headers=headers, timeout=10)
        if files_res.status_code != 200:
            _raise_gh_status(files_res, f"GitHub PR '{owner}/{repo}#{pr_num}'")
        pr_title = pr_res.json().get("title", f"PR #{pr_num}") if pr_res.status_code == 200 else f"PR #{pr_num}"
        chunks = [f"Pull Request #{pr_num}: {pr_title}"]
        changed_files = []
        for f in files_res.json()[:10]:
            fname = f.get("filename", "unknown")
            changed_files.append(fname)
            patch = f.get("patch", "")
            chunks.append(f"--- FILE: {fname} ({f.get('status', 'modified')}) ---\n{patch[:2500]}")
        return {
            "title": f"{owner}/{repo} PR #{pr_num}: {pr_title}",
            "description": "\n\n".join(chunks)[:15000],
            "components": changed_files[:4] or [repo],
            "ticket_id": f"PR-{pr_num}"
        }

    # Blob file URL: /owner/repo/blob/branch/path/to/file
    if len(parts) >= 5 and parts[2] == "blob":
        branch = parts[3]
        file_path = "/".join(parts[4:])
        raw_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{file_path}"
        resp = requests.get(raw_url, headers=headers, timeout=10)
        if resp.status_code != 200:
            _raise_gh_status(resp, f"GitHub file '{file_path}'")
        return {
            "title": f"{owner}/{repo}: {file_path}",
            "description": f"--- FILE: {file_path} ---\n{resp.text[:14000]}",
            "components": [file_path.split("/")[-1]],
            "ticket_id": "GH-FILE"
        }

    # Repository root or /tree/<branch>[/subpath]
    branch_ref = None
    subpath = ""
    if len(parts) >= 4 and parts[2] == "tree":
        branch_ref = parts[3]
        if len(parts) > 4:
            subpath = "/".join(parts[4:])

    api_url = f"https://api.github.com/repos/{owner}/{repo}/contents"
    if subpath:
        api_url = f"{api_url}/{subpath}"
    params = {"ref": branch_ref} if branch_ref else None

    contents_res = requests.get(api_url, headers=headers, params=params, timeout=10)
    if contents_res.status_code != 200:
        _raise_gh_status(contents_res, f"GitHub Repo '{owner}/{repo}'")

    entries = contents_res.json()
    if isinstance(entries, dict):
        entries = [entries]

    code_exts = (".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".java", ".rb", ".php", ".rs", ".yml", ".yaml", ".json", ".sql", ".sh", ".md", "dockerfile")
    snippets: List[str] = []
    comp_names: List[str] = []
    subdirs: List[str] = []

    def _collect_files(dir_entries: List[Dict[str, Any]]):
        for entry in dir_entries:
            if len(snippets) >= 6:
                break
            etype = entry.get("type")
            name = entry.get("name", "")
            path = entry.get("path", name)
            if etype == "file" and entry.get("download_url"):
                if name.lower().endswith(code_exts) or name.lower() == "dockerfile":
                    try:
                        file_resp = requests.get(entry["download_url"], headers=headers, timeout=8)
                        if file_resp.status_code == 200:
                            snippets.append(f"--- FILE: {path} ---\n{file_resp.text[:2500]}")
                            comp_names.append(name)
                    except Exception:
                        continue
            elif etype == "dir" and len(subdirs) < 4:
                subdirs.append(path)

    _collect_files(entries)

    # Recurse 1 level into subdirectories if fewer than 4 files were found at top level
    for sd in subdirs:
        if len(snippets) >= 6:
            break
        try:
            sub_res = requests.get(
                f"https://api.github.com/repos/{owner}/{repo}/contents/{sd}",
                headers=headers,
                params=params,
                timeout=8
            )
            if sub_res.status_code == 200 and isinstance(sub_res.json(), list):
                _collect_files(sub_res.json())
        except Exception:
            continue

    if not snippets:
        raise ValueError(f"No readable source or config files found in '{owner}/{repo}'.")

    return {
        "title": f"GitHub Repository: {owner}/{repo}" + (f" ({subpath})" if subpath else ""),
        "description": "\n\n".join(snippets)[:15000],
        "components": comp_names[:4] or [repo],
        "ticket_id": f"GH-{repo[:12].upper()}"
    }


def execute_security_review(
    ticket_id: Optional[str] = None,
    custom_title: Optional[str] = None,
    custom_desc: Optional[str] = None,
    custom_components: Optional[List[str]] = None,
    custom_ticket_id: Optional[str] = None
) -> Dict[str, Any]:
    """Complete end-to-end security review pipeline."""
    jira_client = JiraClient()
    engine = SecurityReviewEngine()

    if ticket_id:
        print(f"\n{CYAN}{BOLD}[*] Step 1: Connecting to Jira & Fetching '{ticket_id}'...{RESET}")
        ticket_data = jira_client.fetch_ticket(ticket_id)
    else:
        print(f"\n{CYAN}{BOLD}[*] Step 1: Ingesting Custom Specification...{RESET}")
        ticket_data = {
            "ticket_id": custom_ticket_id or "CUSTOM-SPEC",
            "title": custom_title or "Custom Architectural Spec",
            "description": custom_desc or "No description provided.",
            "components": custom_components or ["Custom-App"],
            "source": "Direct Submission"
        }

    print(f"  {GREEN}✓{RESET} Ingested spec: {BOLD}{ticket_data['title']}{RESET} ({ticket_data.get('source')})")

    print(f"{CYAN}{BOLD}[*] Step 2: Running AI Security Review & Threat Modeling...{RESET}")
    analysis = engine.analyze(ticket_data)
    print(f"  {GREEN}✓{RESET} Threat modeling and vulnerability classification complete.")

    vulns = [v for v in (analysis.get("vulnerabilities", []) or []) if isinstance(v, dict)]
    risk_score = analysis.get("overall_risk_score", 50)
    vulns = engine._normalize_risk_weights(vulns, risk_score)
    exploit_chain = [s for s in (analysis.get("exploit_chain") or []) if isinstance(s, dict)] or engine._build_exploit_chain(vulns, ticket_data["title"])
    threat_diagram = engine._sanitize_mermaid_diagram(
        analysis.get("threat_diagram"), ticket_data["title"], ticket_data.get("components", []), vulns
    )
    acceptance_criteria = analysis.get("security_acceptance_criteria") or [
        "Given untrusted user input, When processed by the service, Then strict schema validation and authorization checks MUST be enforced."
    ]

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
        "risk_score": risk_score,
        "verdict": analysis.get("overall_verdict", "CONDITIONALLY_APPROVED"),
        "summary": analysis.get("executive_summary", ""),
        "severity_counts": sev_counts,
        "stride_threat_model": analysis.get("stride_threat_model", []),
        "vulnerabilities": vulns,
        "exploit_chain": exploit_chain,
        "threat_diagram": threat_diagram,
        "security_acceptance_criteria": acceptance_criteria,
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

    class UploadedCodeFile(BaseModel):
        filename: str
        content: str

    class CodeScanRequest(BaseModel):
        title: Optional[str] = None
        repo_url: Optional[str] = None
        files: Optional[List[UploadedCodeFile]] = []

    class JiraCommentRequest(BaseModel):
        ticket_id: str
        scan_id: Optional[str] = None
        include_ac: bool = True

    class JiraRewriteACRequest(BaseModel):
        ticket_id: Optional[str] = None
        scan_id: Optional[str] = None
        title: Optional[str] = None
        description: Optional[str] = None
        post_to_jira: bool = False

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
        result = execute_security_review(
            custom_title=req.title,
            custom_desc=req.description,
            custom_components=req.components
        )
        return result

    @api.post("/api/scan/code")
    def api_scan_code(req: CodeScanRequest):
        sections = []
        components = []
        title = (req.title or "").strip()
        ticket_label = "CODE-SCAN"

        if req.repo_url and req.repo_url.strip():
            try:
                gh = fetch_github_target(req.repo_url.strip())
                title = title or gh["title"]
                ticket_label = gh["ticket_id"]
                components.extend(gh["components"])
                sections.append(gh["description"])
            except Exception as e:
                raise HTTPException(status_code=400, detail=f"GitHub fetch failed: {e}")

        if req.files:
            for f in req.files[:10]:
                fname = os.path.basename(f.filename or "uploaded_file")
                components.append(fname)
                sections.append(f"--- UPLOADED FILE: {fname} ---\n{(f.content or '')[:4000]}")
            if not title:
                title = f"Code Security Scan ({', '.join(components[:3])})"

        if not sections:
            raise HTTPException(status_code=400, detail="Provide a GitHub repo/PR URL or upload at least one source file.")

        combined_desc = "\n\n".join(sections)[:16000]
        result = execute_security_review(
            custom_title=title or "Uploaded Source Code Review",
            custom_desc=combined_desc,
            custom_components=list(dict.fromkeys(components))[:6],
            custom_ticket_id=ticket_label
        )
        return result

    @api.post("/api/jira/comment")
    def api_jira_comment(req: JiraCommentRequest):
        if not req.ticket_id.strip():
            raise HTTPException(status_code=400, detail="Ticket ID is required.")
        scan_record = storage.get_scan(req.scan_id) if req.scan_id else None
        if not scan_record:
            scan_record = execute_security_review(ticket_id=req.ticket_id)
        jira_client = JiraClient()
        return jira_client.post_comment(req.ticket_id, scan_record, include_ac=req.include_ac)

    @api.post("/api/jira/rewrite-ac")
    def api_jira_rewrite_ac(req: JiraRewriteACRequest):
        scan_record = storage.get_scan(req.scan_id) if req.scan_id else None
        if not scan_record:
            if req.ticket_id:
                scan_record = execute_security_review(ticket_id=req.ticket_id)
            elif req.description:
                scan_record = execute_security_review(custom_title=req.title or "Feature Spec", custom_desc=req.description)
            else:
                raise HTTPException(status_code=400, detail="Provide scan_id, ticket_id, or description.")

        ac_list = scan_record.get("security_acceptance_criteria", [])
        post_result = None
        if req.post_to_jira and req.ticket_id:
            post_result = JiraClient().post_comment(req.ticket_id, scan_record, include_ac=True)

        return {
            "ticket_id": req.ticket_id or scan_record.get("ticket_id"),
            "security_acceptance_criteria": ac_list,
            "jira_post_status": post_result
        }

    @api.get("/api/scans")
    def api_list_scans(limit: int = 50, q: Optional[str] = None):
        return storage.list_scans(limit=limit, query=q)

    @api.get("/api/scans/compare")
    def api_compare_scans(base: str, target: str):
        base_scan = storage.get_scan(base)
        target_scan = storage.get_scan(target)
        if not base_scan or not target_scan:
            raise HTTPException(status_code=404, detail="One or both scan IDs were not found.")

        def vuln_key(v: Dict[str, Any]) -> str:
            return f"{v.get('id', '')}::{v.get('title', '').strip().lower()}"

        base_vulns = {vuln_key(v): v for v in base_scan.get("vulnerabilities", [])}
        target_vulns = {vuln_key(v): v for v in target_scan.get("vulnerabilities", [])}

        resolved = [v for k, v in base_vulns.items() if k not in target_vulns]
        introduced = [v for k, v in target_vulns.items() if k not in base_vulns]
        unchanged = [v for k, v in target_vulns.items() if k in base_vulns]

        base_score = int(base_scan.get("risk_score", 0))
        target_score = int(target_scan.get("risk_score", 0))
        return {
            "base": {
                "id": base_scan.get("id"),
                "ticket_id": base_scan.get("ticket_id"),
                "title": base_scan.get("title"),
                "risk_score": base_score,
                "verdict": base_scan.get("verdict"),
                "created_at": base_scan.get("created_at"),
            },
            "target": {
                "id": target_scan.get("id"),
                "ticket_id": target_scan.get("ticket_id"),
                "title": target_scan.get("title"),
                "risk_score": target_score,
                "verdict": target_scan.get("verdict"),
                "created_at": target_scan.get("created_at"),
            },
            "risk_delta": target_score - base_score,
            "resolved_vulnerabilities": resolved,
            "introduced_vulnerabilities": introduced,
            "unchanged_vulnerabilities": unchanged,
        }

    @api.get("/api/scans/{scan_id}")
    def api_get_scan(scan_id: str):
        record = storage.get_scan(scan_id)
        if not record:
            raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")
        return record

    @api.delete("/api/scans/{scan_id}")
    def api_delete_scan(scan_id: str):
        deleted = storage.delete_scan(scan_id)
        if not deleted:
            raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")
        return {"status": "deleted", "id": scan_id}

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
