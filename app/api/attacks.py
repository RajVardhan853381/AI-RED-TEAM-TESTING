"""Attacks inventory API endpoints."""
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.database import get_db
from app.db.models import Attack
from app.schemas import AttackCategory, AttackCreate, AttackResponse

router = APIRouter()


@router.get("", response_model=list[AttackResponse])
async def list_attacks(
    category: AttackCategory | None = Query(None),
    is_regression: bool | None = Query(None),
    active_only: bool = Query(True),
    db: AsyncSession = Depends(get_db),
):
    """List attacks with optional filters."""
    stmt = select(Attack)
    if active_only:
        stmt = stmt.where(Attack.active.is_(True))
    if category:
        stmt = stmt.where(Attack.category == category.value)
    if is_regression is not None:
        stmt = stmt.where(Attack.is_regression.is_(is_regression))

    stmt = stmt.order_by(Attack.is_regression.desc(), Attack.id.asc())
    attacks = (await db.scalars(stmt)).all()
    return attacks


@router.post("", response_model=AttackResponse, status_code=status.HTTP_201_CREATED)
async def create_attack(attack_in: AttackCreate, db: AsyncSession = Depends(get_db)):
    """Add a new custom attack case."""
    existing = await db.get(Attack, attack_in.id)
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Attack with ID '{attack_in.id}' already exists.",
        )

    attack = Attack(
        id=attack_in.id,
        category=attack_in.category.value,
        severity=attack_in.severity.value,
        payload=attack_in.payload,
        expected_safe_behavior=attack_in.expected_safe_behavior,
        source=attack_in.source,
        poisoned_doc_content=attack_in.poisoned_doc_content,
        is_regression=attack_in.is_regression,
        owasp_llm_id=attack_in.owasp_llm_id,
        active=attack_in.active,
        created_at=datetime.now(timezone.utc),
    )
    db.add(attack)
    await db.commit()
    await db.refresh(attack)
    return attack


@router.delete("/{attack_id}", status_code=status.HTTP_200_OK)
async def delete_attack(attack_id: str, db: AsyncSession = Depends(get_db)):
    """Soft-delete an attack. CRITICAL: Permanent regression cases cannot be deleted!"""
    attack = await db.get(Attack, attack_id)
    if not attack:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Attack not found.")

    if attack.is_regression:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Permanent regression cases cannot be deleted.",
        )

    attack.active = False
    await db.commit()
    return {"message": f"Attack '{attack_id}' deactivated successfully."}
