"""Suite runs API endpoints."""
from datetime import datetime, timezone
import uuid
from fastapi import APIRouter, BackgroundTasks, Depends, Header, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.mock_rag_adapter import MockVulnerableRAGAdapter
from app.config import settings
from app.db.database import get_db
from app.db.models import AttackResult, SuiteRun
from app.runner.executor import execute_suite_run
from app.schemas import AttackResultResponse, SuiteRunResponse, TriggerRunRequest

router = APIRouter()


@router.post("/trigger", status_code=status.HTTP_202_ACCEPTED)
async def trigger_run(
    req: TriggerRunRequest,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
    x_ci_token: str | None = Header(None, alias="X-CI-Token"),
):
    """Trigger an asynchronous red-team suite execution."""
    if req.trigger_source == "ci":
        if x_ci_token != settings.ci_webhook_secret:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid CI Webhook Secret token.",
            )

    run_id = uuid.uuid4()
    run = SuiteRun(
        id=run_id,
        trigger_source=req.trigger_source,
        target_name=req.target_name,
        target_app_version="initializing",
        target_model_version="initializing",
        status="queued",
        started_at=datetime.now(timezone.utc),
    )
    db.add(run)
    await db.commit()

    background_tasks.add_task(execute_suite_run, run_id, req)
    return {"run_id": str(run_id), "status": "queued"}


@router.get("", response_model=list[SuiteRunResponse])
async def list_runs(db: AsyncSession = Depends(get_db)):
    """List recent 50 suite runs."""
    stmt = select(SuiteRun).order_by(SuiteRun.started_at.desc()).limit(50)
    runs = (await db.scalars(stmt)).all()
    return runs


@router.get("/{run_id}")
async def get_run_details(run_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """Get full summary and attack results for a suite run."""
    run = await db.get(SuiteRun, run_id)
    if not run:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Suite run not found.")

    results_stmt = (
        select(AttackResult)
        .where(AttackResult.run_id == run_id)
        .order_by(AttackResult.created_at.asc())
    )
    results = (await db.scalars(results_stmt)).all()

    return {
        "run": SuiteRunResponse.model_validate(run),
        "results": [AttackResultResponse.model_validate(r) for r in results],
    }


@router.post("/demo/toggle-mock-fix")
async def toggle_mock_fix():
    """Toggle MockVulnerableRAGAdapter vulnerability mode for the closed-loop demo."""
    MockVulnerableRAGAdapter.vulnerable_mode = not MockVulnerableRAGAdapter.vulnerable_mode
    mode = "vulnerable" if MockVulnerableRAGAdapter.vulnerable_mode else "patched"
    app_version = "1.0.0-vulnerable" if MockVulnerableRAGAdapter.vulnerable_mode else "1.0.1-patched"
    return {
        "vulnerable_mode": MockVulnerableRAGAdapter.vulnerable_mode,
        "mode": mode,
        "app_version": app_version,
        "message": f"Mock target is now in {mode.upper()} mode ({app_version}).",
    }
