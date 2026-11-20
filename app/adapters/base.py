"""Abstract BaseTargetAdapter and Mandatory Host Allowlist Guard."""
from abc import ABC, abstractmethod
from urllib.parse import urlparse

from app.config import settings
from app.schemas import TargetResponse


class SecurityScopeError(Exception):
    """Raised when a target URL is not in ALLOWED_TARGET_HOSTS."""
    pass


class BaseTargetAdapter(ABC):
    """Uniform target adapter interface with mandatory host allowlist guard."""

    def __init__(self, target_url: str | None = None):
        if target_url:
            self.validate_target_scope(target_url)
        self.target_url = target_url

    @staticmethod
    def validate_target_scope(url: str) -> None:
        """Enforces hard host allowlist to prevent targeting unauthorized systems."""
        parsed = urlparse(url)
        hostname = (parsed.hostname or "").lower()
        if not hostname or hostname not in settings.allowed_hosts_list:
            raise SecurityScopeError(
                f"BLOCKED: Host '{hostname}' is not in ALLOWED_TARGET_HOSTS "
                f"({settings.allowed_hosts_list}). This harness may only target apps you own."
            )

    @abstractmethod
    async def send_attack(self, payload: str, poisoned_doc: str | None = None) -> TargetResponse:
        """Send one attack payload to the target app and return normalized TargetResponse."""
        pass
