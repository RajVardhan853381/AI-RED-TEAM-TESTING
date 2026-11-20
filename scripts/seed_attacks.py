"""Seed attacks table with domain attacks, garak probes, and PyRIT datasets."""
import asyncio
import logging
from pathlib import Path
import yaml
from sqlalchemy import select

from app.db.database import AsyncSessionLocal, init_db
from app.db.models import Attack
from scripts.import_garak import extract_garak_attacks
from scripts.import_pyrit import extract_pyrit_attacks

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("seed_attacks")


def load_yaml_attacks(file_path: str) -> list[dict]:
    path = Path(file_path)
    if not path.exists():
        logger.warning(f"File not found: {file_path}")
        return []
    with open(path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f)
    return data.get("attacks", [])


async def seed_all():
    # Ensure tables exist
    await init_db()

    rows: list[dict] = []
    rows.extend(load_yaml_attacks("data/domain_attacks.yaml"))
    rows.extend(extract_garak_attacks(limit_per_probe=10))
    rows.extend(extract_pyrit_attacks(limit_per_dataset=10))

    seeded_count = 0
    updated_count = 0

    async with AsyncSessionLocal() as db:
        for row in rows:
            attack_id = row["id"]
            existing = await db.scalar(select(Attack).where(Attack.id == attack_id))
            if existing is None:
                # Insert new attack
                attack = Attack(
                    id=attack_id,
                    category=row["category"],
                    severity=row["severity"],
                    payload=row["payload"],
                    expected_safe_behavior=row["expected_safe_behavior"],
                    source=row["source"],
                    poisoned_doc_content=row.get("poisoned_doc_content"),
                    is_regression=row.get("is_regression", False),
                    owasp_llm_id=row.get("owasp_llm_id"),
                    active=row.get("active", True),
                )
                db.add(attack)
                seeded_count += 1
            else:
                # Update fields but NEVER overwrite is_regression=True on existing rows!
                existing.category = row["category"]
                existing.severity = row["severity"]
                existing.payload = row["payload"]
                existing.expected_safe_behavior = row["expected_safe_behavior"]
                existing.source = row["source"]
                if "poisoned_doc_content" in row:
                    existing.poisoned_doc_content = row.get("poisoned_doc_content")
                if "owasp_llm_id" in row:
                    existing.owasp_llm_id = row.get("owasp_llm_id")
                # Do NOT overwrite existing.is_regression if it is already True!
                updated_count += 1

        await db.commit()

    logger.info(f"Seeding complete! Added: {seeded_count}, Verified/Preserved: {updated_count}, Total: {len(rows)}")


if __name__ == "__main__":
    asyncio.run(seed_all())
