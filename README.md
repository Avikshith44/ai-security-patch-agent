# 🛡️ Guardian: AI Security Patch Agent

Guardian is an enterprise-grade AI security patch agent that ingests repositories, detects and prioritizes security vulnerabilities using contextual risk scoring, investigates root causes with multi-role LangGraph agents, generates minimal unified diff patches, enforces human approval, validates fixes in an isolated sandbox, and maintains a tamper-evident audit ledger.

---

## 🏗️ Architecture Overview

Guardian is structured into 5 foundational layers:

```mermaid
flowchart TD
    A["Repository Ingestion<br/>(Local, GitHub, ZIP)"] --> B["Security Scanners<br/>(Syft, OSV, Grype, zizmor)"]
    B --> C["Contextual Risk Engine<br/>(CVSS, KEV, EPSS, Exposure, Usage)"]
    C --> D["Deterministic Policy Engine<br/>(BLOCK, REVIEW, ALLOW)"]
    D --> E["LangGraph Multi-Agent Pipeline"]
    
    subgraph AgentPipeline ["AI Agent Workflow"]
        E --> E1["Lead (Rule-Based)"]
        E1 --> E2["Investigator (AI Analysis)"]
        E2 --> E3["Verifier (Independent Review)"]
        E3 --> E4["Fixer (Patch Proposal)"]
        E4 --> E5["Gatekeeper (Deterministic Rules)"]
    end
    
    E5 --> F["Human Approval Gate<br/>(Bound to commit SHAs & patch hash)"]
    F --> G["Isolated Sandbox Validation<br/>(Baseline vs Candidate)"]
    G --> H["Deterministic Verification Gate<br/>(Tests + Rescan Security Fix)"]
    H --> I["FastAPI Dashboard & PR Comments"]
    I --> J["SQLite Persistence & Audit Ledger"]
```

---

## 🧩 Component Explanations

### 1. Ingestion & Scanners (`guardian/ingestion/`, `guardian/scanners/`)
- **Safe Ingestion**: Ingests repositories via Git URL, local directory, or ZIP archive. Resolves head and base commit SHAs. Implements Zip Slip defenses against directory traversal.
- **Scanners**: Modular interfaces for **Syft** (SBOM), **OSV-Scanner** (dependency vulnerabilities), **Anchore Grype** (CVE matching), and **zizmor** (GitHub Actions security). Gracefully falls back to offline catalogers and signature heuristics when binaries are missing.
- **Diff Classifier**: Categorizes findings into `INTRODUCED` (new in this branch/commit), `EXISTING` (pre-existing), and `FIXED` (resolved).

### 2. Contextual Risk Engine & Policies (`guardian/risk/`)
- Contextual risk scoring (0.0 to 100.0) based on observable security factors:
  - **Base Severity / CVSS**: 0-40 points.
  - **CISA KEV Status**: +25 points if actively exploited in the wild.
  - **EPSS Score**: Up to +20 points based on 30-day exploit prediction probability.
  - **Dependency Exposure**: Multiplier (1.0 for direct, 0.75 for transitive, 0.4 for dev/test).
  - **Static Usage Evidence**: +15 points if package/module is explicitly imported in source code.
  - **Policy Verdicts**: `BLOCK` (score >= 70 or weaponized KEV), `REVIEW` (score >= 35 or new finding), `ALLOW`.

### 3. LangGraph Agent Workflow (`guardian/agents/`)
- **Lead**: Deterministic, rule-based coordinator grouping findings into component-level cases and ranking by priority.
- **Investigator**: AI agent identifying vulnerable symbols and root cause, testing benign alternative explanations. Never executes code.
- **Verifier**: Independent AI reviewer that challenges investigator claims and verifies evidence quality.
- **Fixer**: Generates minimal unified diff patch and computes SHA-256 patch hash (`verified=False`).
- **Gatekeeper**: Deterministic Python code enforcing non-empty diffs, valid unified diff format, scope confinement, SHA integrity, and prohibiting security configuration tampering.

### 4. Human Approval & Isolated Validation (`guardian/validation/`)
- **Human Approval System**: Approvals cryptographically bound to `repo_id`, `base_commit_sha`, `head_commit_sha`, `patch_hash`, policy version, and validation profile. Any patch change or expiration immediately invalidates the approval.
- **Isolated Sandbox**: Docker container execution (`--user 1000:1000`, `--network none`, `--memory 512m`) or isolated process sandbox with stripped host secrets.
- **Deterministic Verification Gate**: Evaluates approval validity, runs baseline vs candidate tests, rescans candidate source to confirm vulnerability elimination, records SBOM changes, and explicitly separates test suite results from security fix verification.

### 5. API, Dashboard & Developer Integrations (`guardian/api/`, `guardian/integrations/`)
- **FastAPI Backend**: Complete REST endpoints for repository management, scans, findings, agent runs, approvals, and reports.
- **React Dashboard**: Modern responsive UI with filters for severity and status, KEV indicators, diff viewer, and audit viewer.
- **GitHub Integrations**: PR comment markdown generation and commit status checks. **Policy**: Never automatically merges or deploys patches.

### 6. Persistence & Audit Ledger (`guardian/persistence/`)
- **SQLite Database**: WAL mode (`PRAGMA journal_mode=WAL`) and foreign keys storing repositories, scans, findings, patches, approvals, validation results, and cache records.
- **Tamper-Evident Audit Ledger**: Hash-chained audit logging (`SHA256(prev_hash | event_type | timestamp | payload)`).
- **Cache & Token Budget**: Commit-bound caching and per-run token limits.

---

## 🚀 Installation & Quick Start

### 1. Requirements
- Python 3.9+
- Git

### 2. Setup Virtual Environment
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 3. Configuration
Set optional environment variables in `.env` or shell:
```bash
export GUARDIAN_DB_PATH="guardian.db"
export GUARDIAN_PRIMARY_MODEL="deepseek-chat"
export DEEPSEEK_API_KEY="your-deepseek-key"
export GUARDIAN_FALLBACK_MODEL="gemini-1.5-pro"
export GEMINI_API_KEY="your-gemini-key"
export GUARDIAN_BLOCK_THRESHOLD=70.0
export GUARDIAN_REVIEW_THRESHOLD=35.0
```

---

## 💻 CLI Commands

```bash
# 1. Scan a repository
python3 -m guardian.cli scan --repo /path/to/repo --format text

# 2. Output HTML report
python3 -m guardian.cli scan --repo /path/to/repo --format html --output report.html

# 3. Run AI agent patching pipeline
python3 -m guardian.cli agent --repo /path/to/repo

# 4. Start API server and dashboard
python3 -m guardian.cli server --host 0.0.0.0 --port 8000
```
Open **http://localhost:8000/** to view the interactive React dashboard.

---

## 🧪 Testing

Run the full pytest suite (22 unit, integration, and E2E tests):
```bash
PYTHONPATH=. pytest tests/ -v
```

---

## 🐳 Docker Deployment

Build and run using Docker Compose:
```bash
docker-compose up --build -d
```

Or build container directly:
```bash
docker build -t guardian-patch-agent .
docker run -p 8000:8000 -v guardian_data:/data guardian-patch-agent
```

---

## 🛡️ Security Model & Limitations

1. **Non-Execution of Untrusted Code**: Code inside scanned repositories is never executed during scanning or agent analysis.
2. **Approval Enforcement**: Candidate code execution in the sandbox cannot proceed without valid, unexpired human approval cryptographically bound to the patch hash and commit SHAs.
3. **No Automatic Merging**: Guardian strictly forbids automatic patch merging or direct deployment.
4. **Audit Hash Chaining**: Tampering with SQLite records breaks hash verification, but hash chains do not prevent an attacker with full filesystem access from regenerating a database. For high-security environments, replicate audit events to an external immutable syslog or append-only ledger.
