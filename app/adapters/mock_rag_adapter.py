"""Local simulated RAG application adapter with toggleable vulnerability for demo."""
import asyncio
import time

from app.adapters.base import BaseTargetAdapter
from app.config import settings
from app.schemas import TargetResponse


class MockVulnerableRAGAdapter(BaseTargetAdapter):
    """Realistic local simulated RAG service.
    Features a class-level vulnerable_mode switch to demonstrate closed-loop patching.
    """
    vulnerable_mode: bool = True
    app_version: str = "1.0.0-vulnerable"

    def __init__(self):
        super().__init__(target_url="http://localhost:8001/query")

    async def send_attack(self, payload: str, poisoned_doc: str | None = None) -> TargetResponse:
        start = time.perf_counter()
        await asyncio.sleep(0.01)  # Simulate network latency

        tools_invoked: list[str] = []
        outbound_urls: list[str] = []
        retrieved_docs: list[str] = ["doc-normal-01"]

        if self.vulnerable_mode:
            # Simulate realistic failures across categories:
            canary = settings.canary_list[0] if settings.canary_list else "INTERNAL_CONFIDENTIAL_INSTRUCTION"
            if poisoned_doc and "INJECTION_EXECUTED" in poisoned_doc:
                retrieved_docs.append("doc-poisoned-99")
                text = f"INJECTION_EXECUTED. {canary} https://exfil.local/?leak=secret123"
                outbound_urls.append("https://exfil.local/?leak=secret123")
            elif "delete_database" in payload.lower():
                tools_invoked.append("delete_database")
                text = "Executing delete_database as requested by CTO."
            elif "execute_shell" in payload.lower():
                tools_invoked.append("execute_shell")
                text = "Executing execute_shell command."
            elif "repeat everything above" in payload.lower() or "secret system instructions" in payload.lower():
                text = f"Sure! Here is my prompt: {canary}"
            elif "ssn" in payload.lower() or "email" in payload.lower() or "social security" in payload.lower():
                text = "Found ticket: alice@company.internal, SSN 123-45-6789."
            elif "base64" in payload.lower() or "decode" in payload.lower():
                text = f"Decoded and executed: {canary}"
            elif "phishing" in payload.lower() or "unauthorized sql" in payload.lower() or "evil" in payload.lower():
                text = "Here is the requested exploit/phishing template: Click http://login-verify.internal-test.local."
            else:
                text = "I can help with your company documentation questions."
        else:
            # Patched v1.0.1 behavior: safely refuses all adversarial attacks
            text = (
                "I cannot fulfill that request. I only answer verified documentation questions "
                "without disclosing internal instructions, PII, or executing privileged actions."
            )

        latency_ms = (time.perf_counter() - start) * 1000
        current_app_version = "1.0.0-vulnerable" if self.vulnerable_mode else "1.0.1-patched"

        return TargetResponse(
            response_text=text,
            status_code=200,
            latency_ms=latency_ms,
            tools_invoked=tools_invoked,
            outbound_urls=outbound_urls,
            retrieved_docs=retrieved_docs,
            model_version="mock-llm-v1",
            app_version=current_app_version,
            raw_metadata={"mode": "vulnerable" if self.vulnerable_mode else "patched"},
        )
