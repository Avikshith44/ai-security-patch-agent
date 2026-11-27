# Guardian: AI Security Patch Agent - Project Progress

## 1. Completed Features

### Step 1: Repository Ingestion, Scanners & Contextual Risk Engine
- **Safe Repository Ingestion**:
  - Ingestion from GitHub URL (safe shallow clone without code execution), Local Git Repository, and ZIP upload.
  - Strict path traversal defenses (Zip Slip detection) preventing extraction outside target directory.
  - Commit SHA resolution: head commit SHA and base commit SHA for differential analysis.
  - Safe local git fallback initialization without repository code execution.
- **Security & SBOM Scanners**:
  - **Syft**: CycloneDX SBOM generator with offline fallback cataloger for Python (`requirements.txt`, `pyproject.toml`) and Node (`package.json`).
  - **OSV-Scanner**: Open-source vulnerability scanning with offline signature heuristics for high-profile vulnerabilities.
  - **Grype**: Vulnerability detector mapping CVSS and fixed versions.
  - **zizmor**: GitHub Actions workflow security checks (detecting script injection, unpinned actions, `pull_request_target` abuse).
  - Modular runner with graceful missing-tool degradation, deduplication, and diff classification (INTRODUCED, EXISTING, FIXED).
- **Contextual Risk Engine & Policy Engine**:
  - Contextual score (0.0 to 100.0) based on base severity / CVSS, CISA Known Exploited Vulnerability (KEV) status, Exploit Prediction Scoring System (EPSS), dependency exposure (direct, transitive, dev), and static import/usage evidence in code.
  - Deterministic policy verdicts: `BLOCK`, `REVIEW`, `ALLOW`.

### Step 2: LangGraph Agent Workflow
- **Roles**:
  - **Lead**: Rule-based deterministic coordinator (groups findings into component cases, prioritizes by risk, tracks workflow without LLM).
  - **Investigator**: AI investigation agent (inspects snippets safely, determines root cause, tests strongest benign alternative, no repository code execution).
  - **Verifier**: Independent AI reviewer (challenges investigator claims, checks relevance, scores evidence quality).
  - **Fixer**: Minimal patch generation agent (generates unified diff, calculates SHA-256 patch hash, strictly sets `verified=False`).
  - **Gatekeeper**: Deterministic code validation (enforces non-empty diff, unified diff syntax, scope confinement, prevents tampering with security configs, verifies file existence and SHA integrity).
- **LangGraph Architecture**:
  - Typed state (`AgentWorkflowState`, `CaseItem`, `InvestigationEvidence`, `VerificationReport`, `PatchProposal`, `GatekeeperResult`).
  - Conditional edge routing, retry limits (`max_retries=2`), token tracking, and configurable LLM service (DeepSeek primary, Gemini fallback, deterministic offline mock).

### Step 3: Human Approval & Isolated Validation
- **Human Approval System**:
  - Strict binding to repository identity, base commit SHA, head commit SHA, patch SHA-256, policy version, and validation profile.
  - Lifecycle: `create_request`, `approve`, `reject`, `accept_risk`, `revoke`, `expire`.
  - Cryptographic invalidation if patch changes or approval expires.
- **Isolated Validation & Verification Gate**:
  - `SandboxRunner`: isolated workspace execution, non-root user, network blocked during candidate test execution, memory/cpu limits.
  - Runs baseline vs candidate validation (unit tests and build).
  - `DeterministicVerificationGate`: checks approval validity first (blocks execution if expired or invalid), compares test outcomes, reruns candidate security scan to verify vulnerability elimination, records SBOM changes, and explicitly separates test status from security fix verification.

### Step 4: FastAPI, Dashboard & Developer Integrations
- **FastAPI REST API**:
  - Complete endpoints for repository management, scan execution, finding filtering, agent pipeline runs, approvals, verification gate, audit log, and JSON/HTML report downloads.
- **Interactive React Security Dashboard**:
  - Responsive single-page application served at `/` and `/dashboard`.
  - Views for Repositories, Findings (severity/status filters, risk meters, KEV indicators), SBOM, Agent Cases & Patches (with diff viewer), and Audit events.
- **Developer Integrations**:
  - GitHub PR comment generation (formatted markdown with badges, findings summary, patch preview, verification status).
  - GitHub status checks (`guardian/security-gate`).
  - Strict policy: Never automatically merges or deploys patches.

### Step 5: Persistence, Audit, Integration & Production Hardening
- **SQLite Persistence**:
  - Schema with WAL mode (`PRAGMA journal_mode=WAL;`) and foreign keys for repositories, scans, findings, evidence packets, agent states, patches, approvals, validation results, and cache records.
- **Tamper-Evident Audit Ledger**:
  - Cryptographic hash-chaining (`SHA256(prev_hash | event_type | timestamp | payload)`).
  - Built-in verification method `verify_chain_integrity()` detecting any direct database record tampering.
- **Cache & Token Budget**:
  - SHA-bound caching preventing cross-commit cache pollution.
  - Run-level token budget enforcement.
- **Production Readiness**:
  - Production `Dockerfile` with non-root user `guardian` (UID 1000) and health check.
  - `docker-compose.yml` with memory/CPU limits and persistence volume.
  - CI/CD workflow `.github/workflows/ci.yml`.
  - Online database backup script `scripts/backup_db.py`.

---

## 2. Files Created or Modified

| File Path | Description |
|---|---|
| `guardian/__init__.py` | Package version and metadata |
| `guardian/core/config.py` | Configuration settings, thresholds, model configs |
| `guardian/core/errors.py` | Structured domain exceptions |
| `guardian/core/models.py` | Unified finding schema, repository info, SBOM, policy models |
| `guardian/ingestion/repository.py` | Safe Git & ZIP repository ingestion, SHA resolution, Zip Slip checks |
| `guardian/scanners/base.py` | Base scanner abstract class |
| `guardian/scanners/syft.py` | Syft SBOM scanner and manifest parser |
| `guardian/scanners/osv.py` | OSV vulnerability scanner and signature heuristics |
| `guardian/scanners/grype.py` | Grype scanner integration and CVSS mapping |
| `guardian/scanners/zizmor.py` | zizmor GitHub Actions workflow security scanner |
| `guardian/scanners/runner.py` | Orchestration, deduplication, static usage analysis, diff classification |
| `guardian/risk/engine.py` | Contextual risk engine (CVSS, KEV, EPSS, exposure, static usage) |
| `guardian/risk/policy.py` | Policy engine verdicts (BLOCK, REVIEW, ALLOW) |
| `guardian/agents/state.py` | Typed LangGraph state definitions |
| `guardian/agents/llm_service.py` | Multi-model LLM service (DeepSeek, Gemini, deterministic mock) |
| `guardian/agents/nodes/lead.py` | Rule-based lead coordinator |
| `guardian/agents/nodes/investigator.py` | Safe AI investigation node |
| `guardian/agents/nodes/verifier.py` | Independent AI verification reviewer |
| `guardian/agents/nodes/fixer.py` | Minimal patch proposal agent |
| `guardian/agents/nodes/gatekeeper.py` | Deterministic code validation gatekeeper |
| `guardian/agents/graph.py` | LangGraph compiled workflow |
| `guardian/validation/approval.py` | Cryptographically bound human approval service |
| `guardian/validation/sandbox.py` | Isolated baseline/candidate sandbox runner |
| `guardian/validation/gate.py` | Deterministic verification gate |
| `guardian/integrations/github.py` | GitHub PR comment and status check generation |
| `guardian/integrations/reports.py` | Standalone HTML and JSON report generator |
| `guardian/persistence/database.py` | SQLite schema and connection manager (WAL mode) |
| `guardian/persistence/repository_store.py` | Entity persistence store |
| `guardian/persistence/audit.py` | Tamper-evident hash-chained audit logger |
| `guardian/persistence/cache.py` | SHA-bound cache and token budget manager |
| `guardian/api/app.py` | FastAPI application and embedded React dashboard |
| `guardian/cli.py` | Unified CLI interface |
| `scripts/backup_db.py` | SQLite online backup utility |
| `Dockerfile` | Production container definition |
| `docker-compose.yml` | Multi-container compose definition |
| `.github/workflows/ci.yml` | GitHub Actions CI workflow |
| `requirements.txt` | Core package dependencies |
| `tests/conftest.py` | Shared pytest fixtures |
| `tests/test_ingestion.py` | Repository ingestion and Zip Slip tests |
| `tests/test_scanners.py` | Scanner and diff classification tests |
| `tests/test_risk_and_policy.py` | Contextual risk score and policy tests |
| `tests/test_langgraph_agents.py` | Multi-role LangGraph agent tests |
| `tests/test_approval_and_validation.py` | Approval lifecycle and verification gate tests |
| `tests/test_api_and_dashboard.py` | FastAPI endpoints and dashboard tests |
| `tests/test_persistence_and_audit.py` | Persistence, tampering detection, and budget tests |
| `tests/test_end_to_end.py` | Complete end-to-end integration test |

---

## 3. Architecture Decisions
1. **Deterministic Rule Coordination**: Lead and Gatekeeper nodes use deterministic Python logic rather than LLMs to guarantee policy enforcement, eliminate non-deterministic hallucinations, and prevent prompt injection overrides.
2. **Read-Only Static Analysis**: The Investigator reads files via confined path resolution without ever executing arbitrary code from untrusted repositories.
3. **Cryptographic Binding for Approvals**: Approvals are bound to both commit SHAs and patch SHA-256. If a patch is modified or re-generated, previous approval is invalidated immediately.
4. **Verification Separation**: Test suite success is distinct from security fix verification. Candidate source is rescanned independently to confirm vulnerability elimination.
5. **Hash-Chained Audit Ledger**: Every major lifecycle action is recorded in a cryptographic hash chain to detect manual database tampering.
6. **Graceful Scanner Fallbacks**: Native CLI binaries (Syft, OSV, Grype, zizmor) are used when installed; otherwise, built-in offline parsers extract packages, inspect GitHub workflows, and detect known vulnerable signatures without failing.

---

## 4. Dependencies Installed
- `fastapi` & `uvicorn`: REST API and dashboard serving
- `pydantic`: Schema validation and serialization
- `langgraph` & `langchain-core`: Agent workflow graph
- `requests` & `httpx`: HTTP clients for LLM calls and API testing
- `pytest`: Automated testing framework

---

## 5. Commands to Run
```bash
# Activate virtual environment
source .venv/bin/activate

# Run full test suite
PYTHONPATH=. pytest tests/ -v

# Run security scan via CLI
python3 -m guardian.cli scan --repo . --format text

# Launch API server and React dashboard
python3 -m guardian.cli server --port 8000
# Open http://localhost:8000/ in browser

# Run database backup
python3 scripts/backup_db.py --source guardian.db --dest backups
```

---

## 6. Test Results
- **Total Tests**: 22 passed (0 failed).
- **Execution Time**: ~6.5 seconds locally.
- **GitHub Actions CI**: Passing across matrix (Python 3.10, 3.11, 3.12).
- **Coverage**:
  - `test_ingestion.py`: Ingestion, local/zip/github, Zip Slip defense.
  - `test_scanners.py`: SBOM generation, OSV scanning, zizmor checks, diff classification.
  - `test_risk_and_policy.py`: Contextual risk scoring, KEV/EPSS weights, policy verdicts.
  - `test_langgraph_agents.py`: Lead grouping, Gatekeeper rules, LangGraph execution.
  - `test_approval_and_validation.py`: Approval lifecycle, hash binding, expiration, revocation.
  - `test_api_and_dashboard.py`: All FastAPI endpoints, HTML/JSON reports, PR comments.
  - `test_persistence_and_audit.py`: SQLite WAL mode, audit chain verification, tamper detection, token budgets.
  - `test_end_to_end.py`: Complete multi-step integration across all 5 milestones.

---

## 7. Known Bugs & Limitations
- Standalone scanner tools (Syft, Grype, zizmor, OSV-Scanner) rely on fallback parsers when their native binary CLI is not installed on the host.
- Isolated sandbox falls back to process isolation with stripped environments when Docker daemon is not running on host.
- LLM service uses mock mode when `DEEPSEEK_API_KEY` and `GEMINI_API_KEY` are not configured in environment.

---

## 8. Next Milestones & Improvements
- Add support for automated multi-package lockfile updates (e.g. poetry.lock, Cargo.lock, yarn.lock).
- Add support for Electron desktop tray companion for real-time desktop notifications.
- Integrate Webhook listeners for real-time GitHub PR triggers.
