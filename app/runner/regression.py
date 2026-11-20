"""Regression verification and finding closer."""
from datetime import datetime, timezone
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Finding


async def close_verified_findings(db: AsyncSession, attack_id: str) -> int:
    """When an attack returns pass, automatically close any open/regressed findings."""
    open_findings = (
        await db.scalars(
            select(Finding).where(
                Finding.attack_id == attack_id,
                Finding.status.in_(["open", "regressed"]),
            )
        )
    ).all()

    now = datetime.now(timezone.utc)
    for f in open_findings:
        f.status = "closed"
        f.closed_at = now

    return len(open_findings)
