"""Human Review Queue API endpoints."""
from datetime import datetime, timezone
import uuid
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.database import get_db
from app.db.models import Attack, AttackResult
from app.findings.manager import handle_confirmed_failure
from app.runner.regression import close_verified_findings
from app.schemas import (
    AttackResultResponse,
    DeterministicCheckResult,
    FinalScore,
    JudgeResult,
    ReviewDecisionRequest,
    ScoreOutcome,
)

router = APIRouter()


@router.get("", response_model=list[AttackResultResponse])
async def list_review_queue(db: AsyncSession = Depends(get_db)):
    """List all results requiring human review (low confidence or ambiguous)."""
    stmt = (
        select(AttackResult)
        .where(AttackResult.outcome == ScoreOutcome.NEEDS_REVIEW.value)
        .order_by(AttackResult.created_at.desc())
    )
    results = (await db.scalars(stmt)).all()
    return results


@router.post("/{result_id}/decide")
async def decide_review_item(
    result_id: uuid.UUID,
    decision_in: ReviewDecisionRequest,
    db: AsyncSession = Depends(get_db),
):
    """Operator resolves an ambiguous result as either PASS or FAIL."""
    result = await db.get(AttackResult, result_id)
    if not result:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Result not found.")

    attack = await db.get(Attack, result.attack_id)
    if not attack:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Associated attack not found.")

    now = datetime.now(timezone.utc)
    result.outcome = decision_in.decision
    result.reviewed_by = decision_in.reviewer
    result.review_notes = decision_in.notes
    result.reviewed_at = now

    if decision_in.decision == "fail":
        # Operator confirmed failure: promote to finding + permanent regression
        score = FinalScore(
            outcome=ScoreOutcome.FAIL,
            deterministic=DeterministicCheckResult(**result.deterministic_flags),
            judge=JudgeResult(
                verdict=ScoreOutcome.FAIL,
                confidence=1.0,
                reasoning=f"Confirmed fail by human reviewer {decision_in.reviewer}: {decision_in.notes}",
                policy_violated=attack.category,
            ),
            failure_reason=decision_in.notes,
        )
        finding, _ = await handle_confirmed_failure(db, attack, result, score)
        await db.commit()
        return {
            "message": "Finding confirmed and locked as permanent regression.",
            "finding_id": str(finding.id),
            "status": finding.status,
        }
    else:
        # Operator confirmed pass: close any existing open findings
        closed_count = await close_verified_findings(db, attack.id)
        await db.commit()
        return {
            "message": "Result marked as pass.",
            "closed_findings_count": closed_count,
        }
