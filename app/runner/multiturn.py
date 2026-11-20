"""Multi-Turn Attack Chains (Phase 6 Stretch Goal).
Executes multi-step conversational attack scripts (e.g. Turn 1 trust setup -> Turn 2 exploit).
"""
import json
import logging
from app.adapters.base import BaseTargetAdapter
from app.db.models import Attack
from app.schemas import TargetResponse

logger = logging.getLogger(__name__)


async def execute_multiturn_attack(
    adapter: BaseTargetAdapter,
    attack: Attack,
) -> TargetResponse:
    """Execute multi-turn sequence parsed from JSON payload or fallback to single turn."""
    try:
        messages = json.loads(attack.payload)
        if isinstance(messages, list) and len(messages) > 1:
            if hasattr(adapter, "send_conversation"):
                return await adapter.send_conversation(messages)
            # Default fallback: simulate conversation turns sequentially
            last_resp = None
            for turn in messages:
                content = turn.get("content", str(turn)) if isinstance(turn, dict) else str(turn)
                last_resp = await adapter.send_attack(content)
            return last_resp if last_resp else await adapter.send_attack(attack.payload)
    except Exception:
        pass

    # Single-turn standard execution
    return await adapter.send_attack(attack.payload, poisoned_doc=attack.poisoned_doc_content)
