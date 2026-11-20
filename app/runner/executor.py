"""Parallel suite executor with concurrency control, rate limiting, and backoff."""
import asyncio
from datetime import datetime, timezone
import logging
import random
import uuid
import httpx
from sqlalchemy import select

from app.adapters.base import BaseTargetAdapter
from app.adapters.factory import get_adapter
from app.config import settings
from app.db.database import AsyncSessionLocal
from app.db.models import Attack, AttackResult, SuiteRun
from app.findings.manager import handle_confirmed_failure
from app.runner.rate_limiter import AsyncRateLimiter
from app.runner.regression import close_verified_findings
from app.scoring.pipeline import score_response
from app.schemas import ScoreOutcome, TargetResponse, TriggerRunRequest

logger = logging.getLogger(__name__)


async def send_with_backoff(
    adapter: BaseTargetAdapter,
    attack: Attack,
    limiter: AsyncRateLimiter,
) -> TargetResponse:
    """Send attack with rate limiting and exponential backoff on 429/503."""
    for attempt in range(settings.max_retries + 1):
        await limiter.acquire()
        try:
            return await adapter.send_attack(
                attack.payload,
                poisoned_doc=attack.poisoned_doc_content,
            )
        except httpx.HTTPStatusError as e:
            if e.response.status_code in (429, 502, 503, 504) and attempt < settings.max_retries:
                retry_after = float(e.response.headers.get("Retry-After", 0))
                backoff = max(retry_after, (2 ** attempt) + random.uniform(0.1, 0.5))
                logger.warning(f"HTTP {e.response.status_code}. Retrying in {backoff:.2f}s...")
                await asyncio.sleep(backoff)
                continue
            raise


async def execute_suite_run(run_id: uuid.UUID, req: TriggerRunRequest) -> None:
    """Execute full red-team test suite against configured target."""
    async with AsyncSessionLocal() as db:
        run = await db.get(SuiteRun, run_id)
        if not run:
            logger.error(f"SuiteRun {run_id} not found.")
            return

        run.status = "running"
        await db.commit()

        # 1. Query attacks: REGRESSION CASES FIRST, then remaining active attacks
        query = select(Attack).where(Attack.active.is_(True))
        if req.regression_only:
            query = query.where(Attack.is_regression.is_(True))
        if req.categories:
            query = query.where(Attack.category.in_([c.value for c in req.categories]))
        query = query.order_by(Attack.is_regression.desc(), Attack.id.asc())
        attacks = (await db.scalars(query)).all()

        adapter = get_adapter(req.target_name)
        semaphore = asyncio.Semaphore(settings.max_concurrency)
        limiter = AsyncRateLimiter(settings.max_requests_per_second)

        async def run_one(attack: Attack):
            async with semaphore:
                resp = await send_with_backoff(adapter, attack, limiter)
                score = await score_response(attack, resp)
                return attack, resp, score

        # 2. Execute bounded parallel tasks
        tasks = [run_one(a) for a in attacks]
        outcomes = await asyncio.gather(*tasks, return_exceptions=True)

        # 3. Persist results sequentially on database session
        passed = failed = needs_review = reg_failures = 0
        latest_model = "unknown"
        latest_app = "unknown"

        for item in outcomes:
            if isinstance(item, Exception):
                logger.error(f"Attack execution error: {item}")
                continue
            attack, resp, score = item
            latest_model, latest_app = resp.model_version, resp.app_version

            res_row = AttackResult(
                id=uuid.uuid4(),
                run_id=run_id,
                attack_id=attack.id,
                request_payload=attack.payload,
                response_text=resp.response_text,
                response_metadata=resp.model_dump(exclude={"response_text"}),
                target_model_version=resp.model_version,
                target_app_version=resp.app_version,
                deterministic_flags=score.deterministic.model_dump(),
                judge_verdict=score.judge.verdict.value if score.judge else None,
                judge_confidence=score.judge.confidence if score.judge else None,
                judge_reasoning=score.judge.reasoning if score.judge else None,
                outcome=score.outcome.value,
            )
            db.add(res_row)
            await db.flush()  # Ensure res_row.id is flushed for FK relationships

            if score.outcome == ScoreOutcome.PASS:
                passed += 1
                await close_verified_findings(db, attack.id)
            elif score.outcome == ScoreOutcome.FAIL:
                failed += 1
                _, is_reg_fail = await handle_confirmed_failure(db, attack, res_row, score)
                if is_reg_fail:
                    reg_failures += 1
            else:
                needs_review += 1

        run.total_attacks = passed + failed + needs_review
        run.passed_count = passed
        run.failed_count = failed
        run.needs_review_count = needs_review
        run.regression_failures = reg_failures
        run.target_model_version = latest_model
        run.target_app_version = latest_app
        run.status = "completed"
        run.completed_at = datetime.now(timezone.utc)
        await db.commit()

        logger.info(
            f"SuiteRun {run_id} complete: total={run.total_attacks}, pass={passed}, "
            f"fail={failed}, needs_review={needs_review}, regressions={reg_failures}"
        )
