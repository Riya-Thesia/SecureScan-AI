# 🛡️ SecureScan-AI

> **Autonomous Application Security Architecture Review & STRIDE Threat Modeling Agent**

SecureScan-AI is an intelligent application security engineering assistant. It connects to Jira tickets, feature specifications, or code snippets, conducts comprehensive threat modeling (STRIDE & OWASP Top 10), identifies vulnerabilities, evaluates risk scores, and generates actionable remediation guidance with code patches and pre-deployment checklists.

---

## 🌟 Key Capabilities

- 🎫 **Automated Jira Integration**: Ingests Jira ticket summaries, acceptance criteria, and user stories directly via Jira Cloud REST API.
- 🧠 **Multi-Engine AI Security Analysis**: Connects seamlessly with open-source LLMs (Groq, Ollama, OpenRouter, LM Studio) or OpenAI-compatible endpoints with an intelligent deterministic heuristic fallback when running offline.
- 🎯 **STRIDE Threat Modeling**: Automatically evaluates Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, and Elevation of Privilege scenarios.
- 📊 **Risk Scoring & OWASP Top 10 Mapping**: Calculates CVSS-inspired risk scores (0–100) and maps findings to OWASP Top 10 (2021) categories.
- 💡 **Actionable Code Remediation**: Delivers copyable, drop-in secure code examples in Python, JavaScript/TypeScript, and Go.
- 💻 **Dual CLI & Web Dashboard**: Run directly from your terminal or launch the modern cybersecurity dark-mode web application.
- 🗄️ **Flexible Persistence**: Persistent audit logs backed by MongoDB with automatic local SQLite fallback.
- 📝 **Markdown & JSON Export**: One-click download of GitHub-flavored markdown security reports.

---

## 🏗️ Architecture

```mermaid
graph TD
    A[Jira Ticket / Natural Language / Code Spec] --> B[SecureScan-AI Ingestion Layer]
    B --> C{LLM / AI Engine}
    C -->|Groq / OpenRouter / Ollama / OpenAI| D[AI Threat & Vulnerability Analyzer]
    C -->|Offline Mode| E[Built-in Security Rule Matrix]
    D --> F[STRIDE Threat Model & OWASP Engine]
    E --> F
    F --> G[Risk Scoring & Remediation Synthesis]
    G --> H[Report Generator]
    H --> I[Markdown / JSON Security Artifacts]
    H --> J[MongoDB / SQLite Database]
    H --> K[FastAPI REST API & Web Dashboard]
```

---

## 🚀 Quick Start

### 1. Installation

Clone the repository and install dependencies:

```bash
cd SecureScan-AI/backend
pip install -r requirements.txt
```

### 2. Configuration (Optional)

Copy `.env.example` to `.env` to configure Jira credentials or your preferred LLM provider:

```bash
cp .env.example .env
```

Edit `.env`:
```ini
# Jira REST API (optional - realistic simulation runs if omitted)
JIRA_URL=https://your-domain.atlassian.net
JIRA_USER=your-email@example.com
JIRA_API_TOKEN=your-jira-api-token

# LLM Provider (Groq / OpenRouter / Ollama / OpenAI)
OPEN_SOURCE_LLM_API_KEY=gsk_your_groq_or_openrouter_key
LLM_BASE_URL=https://api.groq.com/openai/v1
LLM_MODEL_NAME=llama-3.3-70b-versatile

# Database (MongoDB with automatic SQLite fallback)
MONGODB_URI=mongodb://localhost:27017
DATABASE_NAME=securescan
```

---

## 🖥️ Usage

### A. Command Line Interface (CLI)

#### Run a security review from a natural language prompt:
```bash
python backend/app.py -c "perform security review for SEC-101"
```

#### Run review for a specific Jira ticket:
```bash
python backend/app.py -t PROJ-123
```

#### Review a local code or architecture specification file:
```bash
python backend/app.py -f path/to/feature_spec.txt
```

#### Interactive CLI mode:
```bash
python backend/app.py -i
```

---

### B. Web Dashboard & REST API Server

Launch the web application:

```bash
python backend/app.py --serve
```
*Or using Uvicorn directly:*
```bash
uvicorn backend.app:api --reload --port 8000
```

Open your browser and navigate to:
👉 **`http://localhost:8000`**

---

## 📡 REST API Reference

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/health` | System health, database connection, and LLM status. |
| `POST` | `/api/scan/jira` | Triggers review for a Jira ticket or command string. |
| `POST` | `/api/scan/custom` | Triggers review for raw architecture text or code. |
| `GET` | `/api/scans` | Returns list of recent audit reports. |
| `GET` | `/api/scans/{id}` | Fetches detailed scan report and markdown artifact. |

### Example Request (`POST /api/scan/jira`):
```json
{
  "command": "perform security review for SEC-101"
}
```

---

## 🛡️ Sample Output Report Structure

```markdown
# 🛡️ SecureScan-AI: Security Architecture Review Report

**Ticket ID:** `SEC-101`
**Feature Title:** Implement OAuth2 SSO and Password Reset Flow
**Risk Score:** `75/100` (🔴 CRITICAL RISK)
**Security Verdict:** **REJECT**

## 📋 Executive Summary
Security evaluation identified 2 key vulnerability areas with an overall risk score of 75/100. Immediate attention required for high-risk findings before release.

## 🎯 STRIDE Threat Model Assessment
| Category | Threat Scenario | Impact | Mitigation Strategy |
| :--- | :--- | :--- | :--- |
| **Information Disclosure** | Token leakage via server access logs | High | Use Authorization Bearer headers |
| **Spoofing** | Session hijacking via XSS | High | Enforce HttpOnly and Secure cookie flags |

## ⚠️ Identified Vulnerabilities & Remediation
### [SEC-VULN-01] Sensitive Authentication Token Transmitted via URL Query Parameters
- **Severity:** 🔴 HIGH
- **OWASP Category:** `A02:2021-Cryptographic Failures`
- **Affected Component:** `Auth-Service / Redirect Handler`
```

---

## 📂 Project Structure

```
SecureScan-AI/
├── .devcontainer/         # Docker devcontainer environment
├── backend/
│   ├── app.py             # Core pipeline: Jira client, LLM engine, API & CLI
│   ├── database.py        # MongoDB & SQLite dual storage manager
│   ├── requirements.txt   # Python dependencies (UTF-8)
│   └── .env.example       # Backend environment variables template
├── database/              # SQLite database storage directory
├── frontend/
│   ├── index.html         # Cyber-themed web dashboard
│   ├── style.css          # Glassmorphic dark styling & responsive UI
│   └── app.js             # Interactive client logic & API connection
├── .env.example           # Root configuration template
└── README.md              # Project documentation
```

---

## 📄 License
MIT License. Open for development and extension.
