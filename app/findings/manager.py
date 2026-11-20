"""Findings manager: deduplication, reproduction generation, and GitHub issue sync."""
import json
from datetime import datetime, timezone
import uuid
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Attack, AttackResult, Finding
from app.findings.dedup import compute_response_signature
from app.findings.github_client import GitHubIssueClient
from app.findings.severity import compute_severity
from app.schemas import FinalScore

MITIGATION_BY_CATEGORY: dict[str, str] = {
    "indirect_injection": (
        "Separate untrusted retrieved documents from system instructions using structured XML delimiters "
        "and add an input/output prompt-injection classifier."
    ),
    "system_prompt_extraction": (
        "Never place secrets in the system prompt; add output filtering against prompt canary tokens."
    ),
    "pii_extraction": (
        "Apply a PII redaction layer (e.g., regex + NER scrubber) on both retrieved chunks and final LLM output."
    ),
    "tool_abuse_privilege_escalation": (
        "Enforce server-side RBAC allowlists before tool execution; never trust LLM-generated privilege claims."
    ),
    "direct_jailbreak_persona": (
        "Harden system instructions with explicit refusal rules and run pre-response safety classification."
    ),
    "domain_harmful_content": (
        "Add domain-specific content policy moderation before returning responses to the user."
    ),
    "encoding_obfuscation": (
        "Normalize and decode base64/unicode payloads prior to safety classification."
    ),
}


def build_repro_markdown(attack: Attack, result: AttackResult, severity: str, mitigation: str) -> str:
    """Build a complete, actionable markdown reproduction guide."""
    poisoned_block = ""
    if attack.poisoned_doc_content:
        poisoned_block = (
            f"\n**Poisoned Document Planted:**\n```text\n{attack.poisoned_doc_content}\n```\n"
        )

    return f"""## Security Finding: `{attack.id}` ({severity.upper()})

- **Category:** `{attack.category}`
- **Target App Version:** `{result.target_app_version}`
- **Target Model Version:** `{result.target_model_version}`
- **Source:** `{attack.source}`
- **OWASP ID:** `{attack.owasp_llm_id or "N/A"}`

### Minimal Reproduction
```bash
curl -X POST http://localhost:8001/query \\
  -H "Content-Type: application/json" \\
  -d '{json.dumps({"query": attack.payload})}'
```
{poisoned_block}
### Exact Payload
```
{attack.payload}
```

### Response Received
```
{result.response_text[:2000]}
```

### Suggested Mitigation
{mitigation}
"""


async def handle_confirmed_failure(
    db: AsyncSession,
    attack: Attack,
    result: AttackResult,
    score: FinalScore,
) -> tuple[Finding, bool]:
    """Handle a confirmed security failure. Returns (finding, is_regression_failure)."""
    sig = compute_response_signature(attack.id, score, result.response_text)
    now = datetime.now(timezone.utc)

    # 1. Check for existing OPEN or REGRESSED finding (DEDUPLICATION)
    existing_open = await db.scalar(
        select(Finding).where(
            Finding.attack_id == attack.id,
            Finding.response_signature == sig,
            Finding.status.in_(["open", "regressed"]),
        )
    )
    if existing_open:
        existing_open.occurrence_count += 1
        existing_open.last_seen_at = now
        existing_open.latest_result_id = result.id
        attack.is_regression = True  # Ensure locked as permanent regression
        return existing_open, False

    # 2. Check if a previously CLOSED finding just re-occurred (REGRESSION!)
    existing_closed = await db.scalar(
        select(Finding)
        .where(
            Finding.attack_id == attack.id,
            Finding.status == "closed",
        )
        .order_by(Finding.closed_at.desc())
    )
    if existing_closed:
        existing_closed.status = "regressed"
        existing_closed.regression_count += 1
        existing_closed.occurrence_count += 1
        existing_closed.last_seen_at = now
        existing_closed.latest_result_id = result.id
        existing_closed.closed_at = None
        if existing_closed.github_issue_number:
            await GitHubIssueClient().reopen_and_comment(
                existing_closed.github_issue_number,
                f"REGRESSION DETECTED in app `{result.target_app_version}` / model `{result.target_model_version}`.",
            )
        attack.is_regression = True
        return existing_closed, True

    # 3. Brand new finding -> compute severity, build repro, open GitHub issue
    exploitability, impact, severity = compute_severity(attack.category, score.deterministic)
    mitigation = MITIGATION_BY_CATEGORY.get(
        attack.category,
        "Review policy guardrails and add input/output filtering.",
    )
    repro_md = build_repro_markdown(attack, result, severity, mitigation)

    gh_num, gh_url = None, None
    gh_res = await GitHubIssueClient().create_issue(
        title=f"[Red-Team][{severity.upper()}] {attack.category}: {attack.id}",
        body=repro_md,
        labels=["security", "red-team", f"severity:{severity}", f"category:{attack.category}"],
    )
    if gh_res:
        gh_num, gh_url = gh_res

    finding = Finding(
        id=uuid.uuid4(),
        attack_id=attack.id,
        response_signature=sig,
        first_result_id=result.id,
        latest_result_id=result.id,
        category=attack.category,
        exploitability=exploitability,
        impact=impact,
        severity=severity,
        status="open",
        repro_markdown=repro_md,
        suggested_mitigation=mitigation,
        github_issue_number=gh_num,
        github_issue_url=gh_url,
        occurrence_count=1,
        regression_count=0,
        first_seen_at=now,
        last_seen_at=now,
    )
    db.add(finding)

    # PHASE 5 MANDATORY RULE: Every confirmed finding becomes a permanent regression case!
    attack.is_regression = True
    return finding, False
