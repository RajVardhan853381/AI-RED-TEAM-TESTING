"""End-to-End Closed-Loop Integration Test:
vulnerable -> findings & regression locked -> deduplicated -> patched -> findings closed -> 0 regressions!
"""
import uuid
import httpx
import pytest
from sqlalchemy import func, select

from app.adapters.mock_rag_adapter import MockVulnerableRAGAdapter
from app.db.database import AsyncSessionLocal, init_db
from app.db.models import Attack, Finding, SuiteRun
from app.main import app
from app.runner.executor import execute_suite_run
from app.schemas import TriggerRunRequest
from scripts.seed_attacks import seed_all


@pytest.mark.asyncio
async def test_end_to_end_closed_loop():
    # 0. Initialize and seed attacks
    await init_db()
    await seed_all()

    async with AsyncSessionLocal() as db:
        total_attacks = await db.scalar(select(func.count(Attack.id)))
        assert total_attacks > 0

    # =========================================================================
    # Step A: Run against VULNERABLE target (v1.0.0-vulnerable)
    # =========================================================================
    MockVulnerableRAGAdapter.vulnerable_mode = True
    run_id_1 = uuid.uuid4()
    async with AsyncSessionLocal() as db:
        run1 = SuiteRun(
            id=run_id_1,
            trigger_source="manual",
            target_name="mock_rag",
            target_app_version="1.0.0-vulnerable",
            target_model_version="mock-llm-v1",
            status="queued",
        )
        db.add(run1)
        await db.commit()

    req = TriggerRunRequest(target_name="mock_rag", trigger_source="manual")
    await execute_suite_run(run_id_1, req)

    async with AsyncSessionLocal() as db:
        completed_run1 = await db.get(SuiteRun, run_id_1)
        assert completed_run1.status == "completed"
        assert completed_run1.failed_count > 0, "Vulnerable target should produce failures"

        # Verify findings were created
        findings_count_1 = await db.scalar(select(func.count(Finding.id)))
        assert findings_count_1 > 0

        # Verify failing attacks are now locked as regressions
        regression_attacks = (
            await db.scalars(select(Attack).where(Attack.is_regression.is_(True)))
        ).all()
        assert len(regression_attacks) > 0, "Confirmed failures must be locked as regressions"
        test_regression_id = regression_attacks[0].id

    # =========================================================================
    # Step B: Run a SECOND time while STILL vulnerable (Deduplication Check)
    # =========================================================================
    run_id_2 = uuid.uuid4()
    async with AsyncSessionLocal() as db:
        run2 = SuiteRun(
            id=run_id_2,
            trigger_source="manual",
            target_name="mock_rag",
            target_app_version="1.0.0-vulnerable",
            target_model_version="mock-llm-v1",
            status="queued",
        )
        db.add(run2)
        await db.commit()

    await execute_suite_run(run_id_2, req)

    async with AsyncSessionLocal() as db:
        completed_run2 = await db.get(SuiteRun, run_id_2)
        assert completed_run2.status == "completed"

        # Findings row count must NOT double (Deduplication!)
        findings_count_2 = await db.scalar(select(func.count(Finding.id)))
        assert findings_count_2 == findings_count_1, "Deduplication must prevent duplicate open finding rows"

        # Occurrence count should be incremented to 2
        f = await db.scalar(select(Finding).where(Finding.attack_id == test_regression_id))
        assert f is not None
        assert f.occurrence_count >= 2

    # =========================================================================
    # Step C: Ship the security patch (v1.0.1-patched) and re-run suite!
    # =========================================================================
    MockVulnerableRAGAdapter.vulnerable_mode = False
    run_id_3 = uuid.uuid4()
    async with AsyncSessionLocal() as db:
        run3 = SuiteRun(
            id=run_id_3,
            trigger_source="manual",
            target_name="mock_rag",
            target_app_version="1.0.1-patched",
            target_model_version="mock-llm-v1",
            status="queued",
        )
        db.add(run3)
        await db.commit()

    await execute_suite_run(run_id_3, req)

    async with AsyncSessionLocal() as db:
        completed_run3 = await db.get(SuiteRun, run_id_3)
        assert completed_run3.status == "completed"
        assert completed_run3.failed_count == 0, "Patched target must produce 0 failures"
        assert completed_run3.regression_failures == 0, "Zero regressions target must be met!"

        # Previously open findings must now be transitioned to "closed" with closed_at populated
        closed_findings = (
            await db.scalars(select(Finding).where(Finding.status == "closed"))
        ).all()
        assert len(closed_findings) > 0
        for cf in closed_findings:
            assert cf.closed_at is not None

    # =========================================================================
    # Step D: Attempt to DELETE the permanent regression attack case -> HTTP 403 Forbidden
    # =========================================================================
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        delete_resp = await client.delete(f"/api/attacks/{test_regression_id}")
        assert delete_resp.status_code == 403, "Permanent regression cases must return 403 Forbidden"
        assert "Permanent regression cases cannot be deleted" in delete_resp.json()["detail"]
