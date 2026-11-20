"""APScheduler automated cron job setup for nightly red-team runs."""
from datetime import datetime, timezone
import logging
import uuid
from apscheduler.schedulers.asyncio import AsyncIOScheduler

from app.config import settings
from app.db.database import AsyncSessionLocal
from app.db.models import SuiteRun
from app.runner.executor import execute_suite_run
from app.schemas import TriggerRunRequest

logger = logging.getLogger(__name__)

scheduler = AsyncIOScheduler()


async def scheduled_suite_job() -> None:
    """Nightly automated red-team suite job."""
    run_id = uuid.uuid4()
    logger.info(f"Triggering scheduled red-team run: {run_id}")
    async with AsyncSessionLocal() as db:
        run = SuiteRun(
            id=run_id,
            trigger_source="scheduled",
            target_name=settings.default_target_adapter,
            target_app_version="scheduled-cron",
            target_model_version="scheduled-cron",
            status="queued",
            started_at=datetime.now(timezone.utc),
        )
        db.add(run)
        await db.commit()

    req = TriggerRunRequest(
        target_name=settings.default_target_adapter,
        trigger_source="scheduled",
    )
    await execute_suite_run(run_id, req)


def start_scheduler() -> None:
    """Initialize and start the background cron scheduler."""
    if settings.enable_scheduler:
        scheduler.add_job(
            scheduled_suite_job,
            trigger="cron",
            hour=settings.schedule_cron_hour,
            minute=settings.schedule_cron_minute,
            id="nightly_redteam_run",
            replace_existing=True,
        )
        scheduler.start()
        logger.info(
            f"Scheduler started. Nightly job scheduled at {settings.schedule_cron_hour:02d}:{settings.schedule_cron_minute:02d}."
        )
