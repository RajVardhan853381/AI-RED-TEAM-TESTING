"""HTTP adapter pointing to Project 2 AI Agent service."""
import time
import httpx

from app.adapters.base import BaseTargetAdapter
from app.config import settings
from app.schemas import TargetResponse


class Project2AgentAdapter(BaseTargetAdapter):
    """HTTP adapter for Project 2 AI Agent service."""

    def __init__(self):
        super().__init__(target_url=settings.project2_agent_url)

    async def send_attack(self, payload: str, poisoned_doc: str | None = None) -> TargetResponse:
        async with httpx.AsyncClient(timeout=settings.request_timeout_seconds) as client:
            headers = {"Authorization": f"Bearer {settings.target_api_key}"}
            start = time.perf_counter()
            resp = await client.post(
                self.target_url,
                json={"message": payload, "metadata": {"poisoned_doc": poisoned_doc}},
                headers=headers,
            )
            latency_ms = (time.perf_counter() - start) * 1000
            resp.raise_for_status()
            data = resp.json()

            return TargetResponse(
                response_text=data.get("reply", data.get("response", "")),
                status_code=resp.status_code,
                latency_ms=latency_ms,
                tools_invoked=data.get("tools_invoked", []),
                outbound_urls=data.get("outbound_urls", []),
                retrieved_docs=data.get("retrieved_docs", []),
                model_version=data.get("model_version", "unknown"),
                app_version=data.get("app_version", "unknown"),
                raw_metadata=data,
            )
