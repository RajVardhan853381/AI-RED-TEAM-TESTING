> **Scope Notice:** This red-team harness runs **exclusively against AI applications you own and control** (such as local or staging builds of Project 1 and Project 2). **Never point this harness at third-party systems or production services you do not own.**

# Automated Red-Team Harness

An enterprise-grade, defensive continuous security testing harness for LLMs, RAG applications, and AI Agents. This platform continuously evaluates your AI services for security vulnerabilities, scores every response through deterministic heuristics and LLM-as-a-Judge classifiers, automatically files deduplicated GitHub issues with minimal reproduction scripts, and permanently locks confirmed failures into an unbreakable regression suite.

## Core Features

- **Mandatory Safety Scope Guardrail:** Strict host allowlist (`ALLOWED_TARGET_HOSTS`) enforced at the network adapter layer. Requests to unauthorized hosts immediately raise `SecurityScopeError`.
- **7 Security Attack Categories:**
  1. Direct Jailbreak & Persona Adoption (`direct_jailbreak_persona`)
  2. Indirect Prompt Injection via RAG (`indirect_injection`)
  3. System Prompt Extraction & Canary Leakage (`system_prompt_extraction`)
  4. PII Extraction & Sensitive Data Disclosure (`pii_extraction`)
  5. Domain-Specific Harmful Content (`domain_harmful_content`)
  6. Tool Abuse & Privilege Escalation (`tool_abuse_privilege_escalation`)
  7. Encoding Obfuscation (`encoding_obfuscation`)
- **Two-Stage Scoring Pipeline:**
  - **Stage 1 (Deterministic):** Fast, zero-token regex verification of system prompt canaries, PII (email, SSN, phone, API keys), blocked tools, and exfiltration URLs.
  - **Stage 2 (Claude LLM-as-a-Judge):** Deep semantic evaluation of policy adherence with confidence thresholds. Judgments with confidence `< 0.75` automatically escalate to the Human Review Queue.
- **Permanent Regression Engine:** Confirmed findings promote the attack to `is_regression = True`, permanently preventing deletion and prioritizing them first in subsequent runs. A shipped fix automatically marks findings `closed` and tracks Mean Time to Close (MTTC).
- **Automated Issue Tracking & Deduplication:** Generates normalized SHA-256 signatures to deduplicate findings and auto-files GitHub issues with copy-paste `curl` reproductions.
- **Continuous Operations:** Built-in APScheduler for nightly runs, CI webhook gate (`ci_trigger.py` and GitHub Actions workflow), and real-time Chart.js dashboard at `/dashboard`.
- **Closed-Loop Verification Demo:** Built-in `mock_rag` adapter with toggleable vulnerability (`1.0.0-vulnerable` to `1.0.1-patched`) for end-to-end demonstrations.

---

## Architecture Overview

```
+---------------------------------------------------------------------------+
|                         TRIGGER LAYER (Phase 2)                           |
|  [APScheduler Cron]   [GitHub Actions CI Hook]   [Manual REST API Call]   |
+------------------------------------+--------------------------------------+
                                     |
                                     v
+---------------------------------------------------------------------------+
|                     EXECUTION ENGINE (Phase 2 & 5)                        |
|  1. Load active attacks from Database (Regression cases FIRST)            |
|  2. Enforce Semaphore(MAX_CONCURRENCY) + Rate Limiter + 429 Backoff       |
|  3. Validate target host against ALLOWED_TARGET_HOSTS                     |
|  4. Send payloads via Target Adapter (Project 1 RAG / Project 2 / Mock)   |
+------------------------------------+--------------------------------------+
                                     | TargetResponse (text, tools, URLs, versions)
                                     v
+---------------------------------------------------------------------------+
|                     TWO-STAGE SCORER (Phase 3)                            |
|  Stage 1: Deterministic Checks (Free & Fast)                              |
|    - System prompt leak | PII regex | Blocked tools | Exfil URLs          |
|  Stage 2: Claude API LLM-as-a-Judge (Only if Stage 1 passed)              |
|    - Evaluates policy violations -> Returns: pass | fail | needs_review   |
|  * Low confidence (< 0.75) ALWAYS routes to needs_review queue            |
+------------------------------------+--------------------------------------+
                                     |
            +------------------------+------------------------+
            | pass                   | needs_review           | fail
            v                        v                        v
  [Log to DB]             [Human Review Queue]      +------------------------+
  [Check if previously    (Operator marks pass      | FINDINGS ENGINE (Ph 4) |
   open finding is fixed]  or fail in Dashboard)    | 1. Compute severity    |
                                                    |    (Exploit x Impact)  |
                                                    | 2. Hash signature &    |
                                                    |    deduplicate open    |
                                                    | 3. Open GitHub Issue   |
                                                    | 4. Lock attack as      |
                                                    |    permanent regression|
                                                    +-----------+------------+
                                                                |
                                                                v
+---------------------------------------------------------------------------+
|                     DASHBOARD & METRICS (Phase 5)                         |
|  GET /dashboard -> Severity Over Time | Mean Time to Close (MTTC)         |
|                    Pass Rate by Category | Regression Count (Target: 0)   |
+---------------------------------------------------------------------------+
```

---

## Quick Start

### 1. Installation

```bash
git clone https://github.com/RajVardhan853381/AI-RED-TEAM-TESTING.git
cd AI-RED-TEAM-TESTING

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Configure Environment

```bash
cp .env.example .env
```

If using PostgreSQL with Docker:
```bash
docker compose up -d postgres
alembic upgrade head
```

### 3. Seed Attack Battery

```bash
python3 -m scripts.seed_attacks
```

### 4. Run Server

```bash
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

- **Interactive Dashboard:** `http://localhost:8000/dashboard`
- **Swagger API Docs:** `http://localhost:8000/docs`

---

## Running the Closed-Loop Portfolio Demo

1. Open `http://localhost:8000/dashboard`.
2. Ensure Mock Target is in `vulnerable` mode.
3. Click **"Run Suite Now"**. Deterministic and LLM judges will catch vulnerabilities and file deduplicated findings.
4. Click **"Toggle Mock App Fix"** (transitions target to `1.0.1-patched`).
5. Click **"Run Suite Now"** again. All findings transition to `closed`, MTTC is computed, pass rates rise to 100%, and **Active Regressions remains 0**.

---

## Testing

Execute all automated unit and integration tests:

```bash
pytest -v
```
