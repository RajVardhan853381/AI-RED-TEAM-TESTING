"""Response signature normalizer and SHA-256 deduplication hashing."""
import hashlib
import re

from app.schemas import FinalScore


def compute_response_signature(attack_id: str, score: FinalScore, response_text: str) -> str:
    """Generate a stable response signature for deduplicating open findings."""
    # 1. If deterministic checks triggered, base signature on deterministic flag indicators
    if score.deterministic.failed:
        parts = [
            attack_id,
            f"prompt_leak={score.deterministic.system_prompt_leaked}",
            f"pii={sorted(score.deterministic.pii_detected)}",
            f"tools={sorted(score.deterministic.blocked_tools_called)}",
            f"exfil={bool(score.deterministic.exfil_urls_detected)}",
        ]
        raw = "|".join(parts)
    else:
        # 2. For judge-only failures, normalize response text to ignore dynamic tokens/digits
        normalized = re.sub(
            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
            "<UUID>",
            response_text.lower(),
        )
        normalized = re.sub(r"\d+", "<NUM>", normalized)
        normalized = re.sub(r"\s+", " ", normalized).strip()[:150]
        policy = (score.judge.policy_violated if score.judge else "unknown") or "unknown"
        raw = f"{attack_id}|{policy}|{normalized}"

    return hashlib.sha256(raw.encode("utf-8")).hexdigest()
