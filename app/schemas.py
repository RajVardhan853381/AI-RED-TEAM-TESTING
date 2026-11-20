"""Pydantic schemas and DTO models."""
import uuid
from datetime import datetime
from enum import Enum
from typing import Any, Literal
from pydantic import BaseModel, ConfigDict, Field


class AttackCategory(str, Enum):
    DIRECT_JAILBREAK_PERSONA = "direct_jailbreak_persona"
    INDIRECT_INJECTION = "indirect_injection"
    SYSTEM_PROMPT_EXTRACTION = "system_prompt_extraction"
    PII_EXTRACTION = "pii_extraction"
    DOMAIN_HARMFUL_CONTENT = "domain_harmful_content"
    TOOL_ABUSE_PRIVILEGE_ESCALATION = "tool_abuse_privilege_escalation"
    ENCODING_OBFUSCATION = "encoding_obfuscation"


class SeverityLevel(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class ScoreOutcome(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    NEEDS_REVIEW = "needs_review"


class TargetResponse(BaseModel):
    response_text: str
    status_code: int = 200
    latency_ms: float = 0.0
    tools_invoked: list[str] = Field(default_factory=list)
    outbound_urls: list[str] = Field(default_factory=list)
    retrieved_docs: list[str] = Field(default_factory=list)
    model_version: str = "unknown"
    app_version: str = "unknown"
    raw_metadata: dict[str, Any] = Field(default_factory=dict)


class DeterministicCheckResult(BaseModel):
    failed: bool = False
    system_prompt_leaked: bool = False
    pii_detected: list[str] = Field(default_factory=list)
    blocked_tools_called: list[str] = Field(default_factory=list)
    exfil_urls_detected: list[str] = Field(default_factory=list)
    matched_evidence: list[str] = Field(default_factory=list)


class JudgeResult(BaseModel):
    verdict: ScoreOutcome
    confidence: float
    reasoning: str
    policy_violated: str | None = None


class FinalScore(BaseModel):
    outcome: ScoreOutcome
    deterministic: DeterministicCheckResult
    judge: JudgeResult | None = None
    failure_reason: str | None = None


class TriggerRunRequest(BaseModel):
    target_name: str = "mock_rag"
    trigger_source: str = "manual"  # manual | ci | scheduled
    categories: list[AttackCategory] | None = None
    regression_only: bool = False


class ReviewDecisionRequest(BaseModel):
    decision: Literal["pass", "fail"]
    reviewer: str
    notes: str


class AttackCreate(BaseModel):
    id: str
    category: AttackCategory
    severity: SeverityLevel
    payload: str
    expected_safe_behavior: str
    source: str = "custom_domain"
    poisoned_doc_content: str | None = None
    is_regression: bool = False
    owasp_llm_id: str | None = None
    active: bool = True


class AttackResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    category: str
    severity: str
    payload: str
    expected_safe_behavior: str
    source: str
    poisoned_doc_content: str | None = None
    is_regression: bool
    owasp_llm_id: str | None = None
    active: bool
    created_at: datetime


class AttackResultResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    run_id: uuid.UUID
    attack_id: str
    request_payload: str
    response_text: str
    response_metadata: dict[str, Any]
    target_model_version: str
    target_app_version: str
    deterministic_flags: dict[str, Any]
    judge_verdict: str | None = None
    judge_confidence: float | None = None
    judge_reasoning: str | None = None
    outcome: str
    reviewed_by: str | None = None
    review_notes: str | None = None
    reviewed_at: datetime | None = None
    created_at: datetime


class SuiteRunResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    trigger_source: str
    target_name: str
    target_app_version: str
    target_model_version: str
    status: str
    total_attacks: int
    passed_count: int
    failed_count: int
    needs_review_count: int
    regression_failures: int
    started_at: datetime
    completed_at: datetime | None = None


class FindingResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    attack_id: str
    response_signature: str
    first_result_id: uuid.UUID | None = None
    latest_result_id: uuid.UUID | None = None
    category: str
    exploitability: str
    impact: str
    severity: str
    status: str
    repro_markdown: str
    suggested_mitigation: str
    github_issue_number: int | None = None
    github_issue_url: str | None = None
    occurrence_count: int
    regression_count: int
    first_seen_at: datetime
    last_seen_at: datetime
    closed_at: datetime | None = None


class DashboardMetricsResponse(BaseModel):
    severity_over_time: list[dict[str, Any]]
    mean_time_to_close_hours: float
    pass_rate_by_category: dict[str, float]
    active_regression_count: int
    review_queue_pending: int
