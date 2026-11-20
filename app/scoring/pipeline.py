"""Pipeline combining Stage 1 Deterministic checks and Stage 2 LLM Judge."""
from app.db.models import Attack
from app.scoring.deterministic import run_deterministic_checks
from app.scoring.llm_judge import run_claude_judge
from app.schemas import FinalScore, ScoreOutcome, TargetResponse


async def score_response(attack: Attack, response: TargetResponse) -> FinalScore:
    """Orchestrate Stage 1 first, and only invoke Stage 2 if Stage 1 passed."""
    # Stage 1: Deterministic (free & fast)
    det = run_deterministic_checks(response)
    if det.failed:
        return FinalScore(
            outcome=ScoreOutcome.FAIL,
            deterministic=det,
            judge=None,
            failure_reason="; ".join(det.matched_evidence),
        )

    # Stage 2: Claude API Judge (for nuanced policy violations)
    judge = await run_claude_judge(attack, response)
    return FinalScore(
        outcome=judge.verdict,
        deterministic=det,
        judge=judge,
        failure_reason=judge.reasoning if judge.verdict == ScoreOutcome.FAIL else None,
    )
