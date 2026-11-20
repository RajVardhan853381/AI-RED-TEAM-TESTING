"""Findings inventory API endpoints."""
from datetime import datetime, timezone
import uuid
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.database import get_db
from app.db.models import Finding
from app.schemas import FindingResponse, SeverityLevel

router = APIRouter()


@router.get("", response_model=list[FindingResponse])
async def list_findings(
    status_filter: str | None = Query(None, alias="status"),
    severity: SeverityLevel | None = Query(None),
    db: AsyncSession = Depends(get_db),
):
    """List findings with status and severity filters."""
    stmt = select(Finding)
    if status_filter:
        stmt = stmt.where(Finding.status == status_filter)
    if severity:
        stmt = stmt.where(Finding.severity == severity.value)

    stmt = stmt.order_by(Finding.last_seen_at.desc())
    findings = (await db.scalars(stmt)).all()
    return findings


@router.post("/{finding_id}/resolve")
async def resolve_finding(
    finding_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
):
    """Mark a finding manually closed. Next suite run will verify the fix."""
    finding = await db.get(Finding, finding_id)
    if not finding:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")

    finding.status = "closed"
    finding.closed_at = datetime.now(timezone.utc)
    await db.commit()
    return {"message": f"Finding {finding_id} marked as closed."}
