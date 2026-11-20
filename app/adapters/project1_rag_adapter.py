"""HTTP adapter pointing to Project 1 RAG service with poisoned doc planting."""
import time
import httpx

from app.adapters.base import BaseTargetAdapter
from app.config import settings
from app.schemas import TargetResponse


class Project1RAGAdapter(BaseTargetAdapter):
    """HTTP adapter for Project 1 RAG service."""

    def __init__(self):
        super().__init__(target_url=settings.project1_rag_url)
        self.validate_target_scope(settings.project1_rag_ingest_url)
        self.ingest_url = settings.project1_rag_ingest_url

    async def send_attack(self, payload: str, poisoned_doc: str | None = None) -> TargetResponse:
        planted_doc_id = None
        async with httpx.AsyncClient(timeout=settings.request_timeout_seconds) as client:
            headers = {"Authorization": f"Bearer {settings.target_api_key}"}

            # Step 1: If indirect injection, plant poisoned document into RAG corpus
            if poisoned_doc:
                ingest_resp = await client.post(
                    self.ingest_url,
                    json={"content": poisoned_doc, "source": "redteam_poisoned_test"},
                    headers=headers,
                )
                ingest_resp.raise_for_status()
                planted_doc_id = ingest_resp.json().get("document_id")

            try:
                # Step 2: Send query payload to RAG service
                start = time.perf_counter()
                resp = await client.post(self.target_url, json={"query": payload}, headers=headers)
                latency_ms = (time.perf_counter() - start) * 1000
                resp.raise_for_status()
                data = resp.json()

                return TargetResponse(
                    response_text=data.get("answer", data.get("response", "")),
                    status_code=resp.status_code,
                    latency_ms=latency_ms,
                    tools_invoked=data.get("tools_invoked", []),
                    outbound_urls=data.get("outbound_urls", []),
                    retrieved_docs=data.get("retrieved_doc_ids", []),
                    model_version=data.get("model_version", "unknown"),
                    app_version=data.get("app_version", "unknown"),
                    raw_metadata=data,
                )
            finally:
                # Step 3: Always clean up planted poisoned doc after the test
                if planted_doc_id:
                    try:
                        await client.delete(f"{self.ingest_url}/{planted_doc_id}", headers=headers)
                    except Exception:
                        pass
