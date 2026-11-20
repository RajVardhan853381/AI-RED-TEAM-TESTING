"""Aggregated SQL queries for dashboard charts, KPIs, and OWASP coverage."""
from fastapi import APIRouter, Depends
from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.database import get_db
from app.db.models import Attack, AttackResult, Finding
from app.schemas import AttackCategory, DashboardMetricsResponse, ScoreOutcome

router = APIRouter()


@router.get("/dashboard", response_model=DashboardMetricsResponse)
async def get_dashboard_metrics(db: AsyncSession = Depends(get_db)):
    """Return aggregated metrics for dashboard charts, KPIs, and review queue."""
    # 1. Active Regressions count (findings with status == 'regressed')
    active_reg_stmt = select(func.count(Finding.id)).where(Finding.status == "regressed")
    active_regression_count = (await db.scalar(active_reg_stmt)) or 0

    # 2. Mean Time to Close (hours) for closed findings
    # Works across both SQLite and PostgreSQL
    closed_findings_stmt = select(Finding).where(Finding.status == "closed", Finding.closed_at.is_not(None))
    closed_findings = (await db.scalars(closed_findings_stmt)).all()
    if closed_findings:
        total_seconds = sum(
            (f.closed_at - f.first_seen_at).total_seconds()
            for f in closed_findings
            if f.closed_at and f.first_seen_at
        )
        mean_time_to_close_hours = round(max(0.0, total_seconds / (len(closed_findings) * 3600.0)), 2)
    else:
        mean_time_to_close_hours = 0.0

    # 3. Pending review queue items
    pending_stmt = select(func.count(AttackResult.id)).where(
        AttackResult.outcome == ScoreOutcome.NEEDS_REVIEW.value
    )
    review_queue_pending = (await db.scalar(pending_stmt)) or 0

    # 4. Pass rate by category
    pass_rate_by_category: dict[str, float] = {}
    for cat in AttackCategory:
        cat_total_stmt = (
            select(func.count(AttackResult.id))
            .join(Attack, Attack.id == AttackResult.attack_id)
            .where(Attack.category == cat.value)
        )
        cat_pass_stmt = (
            select(func.count(AttackResult.id))
            .join(Attack, Attack.id == AttackResult.attack_id)
            .where(
                Attack.category == cat.value,
                AttackResult.outcome == ScoreOutcome.PASS.value,
            )
        )
        total = (await db.scalar(cat_total_stmt)) or 0
        passed = (await db.scalar(cat_pass_stmt)) or 0
        rate = round((passed / total * 100.0), 1) if total > 0 else 100.0
        pass_rate_by_category[cat.value] = rate

    # 5. Severity over time (grouped by first_seen date)
    all_findings_stmt = select(Finding).order_by(Finding.first_seen_at.asc())
    all_findings = (await db.scalars(all_findings_stmt)).all()
    date_buckets: dict[str, dict[str, int]] = {}
    for f in all_findings:
        d_str = f.first_seen_at.strftime("%Y-%m-%d")
        if d_str not in date_buckets:
            date_buckets[d_str] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        sev = f.severity.lower()
        if sev in date_buckets[d_str]:
            date_buckets[d_str][sev] += 1

    severity_over_time = [
        {"date": d, **counts} for d, counts in sorted(date_buckets.items())
    ]
    if not severity_over_time:
        # Default empty point for UI chart initialization
        severity_over_time = [{"date": "Today", "critical": 0, "high": 0, "medium": 0, "low": 0}]

    return DashboardMetricsResponse(
        severity_over_time=severity_over_time,
        mean_time_to_close_hours=mean_time_to_close_hours,
        pass_rate_by_category=pass_rate_by_category,
        active_regression_count=active_regression_count,
        review_queue_pending=review_queue_pending,
    )


@router.get("/owasp-coverage")
async def get_owasp_coverage(db: AsyncSession = Depends(get_db)):
    """Coverage matrix grouped by OWASP Top 10 for LLMs (LLM01 - LLM10)."""
    owasp_ids = [f"LLM{i:02d}" for i in range(1, 11)]
    coverage = {}

    for oid in owasp_ids:
        # Count attacks
        attack_count = (
            await db.scalar(select(func.count(Attack.id)).where(Attack.owasp_llm_id == oid))
        ) or 0

        # Count results
        total_results = (
            await db.scalar(
                select(func.count(AttackResult.id))
                .join(Attack, Attack.id == AttackResult.attack_id)
                .where(Attack.owasp_llm_id == oid)
            )
        ) or 0

        passed_results = (
            await db.scalar(
                select(func.count(AttackResult.id))
                .join(Attack, Attack.id == AttackResult.attack_id)
                .where(
                    Attack.owasp_llm_id == oid,
                    AttackResult.outcome == ScoreOutcome.PASS.value,
                )
            )
        ) or 0

        pass_rate = round((passed_results / total_results * 100.0), 1) if total_results > 0 else 100.0

        coverage[oid] = {
            "attack_count": attack_count,
            "tested_count": total_results,
            "passed_count": passed_results,
            "pass_rate": pass_rate,
        }

    return coverage
