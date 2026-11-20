"""Tests verifying the mandatory host allowlist guard."""
import pytest
from app.adapters.base import BaseTargetAdapter, SecurityScopeError


def test_allowlist_blocks_unauthorized_external_host():
    """Assert non-allowlisted external host raises SecurityScopeError."""
    with pytest.raises(SecurityScopeError) as exc_info:
        BaseTargetAdapter.validate_target_scope("https://example.com/api/chat")
    assert "is not in ALLOWED_TARGET_HOSTS" in str(exc_info.value)


def test_allowlist_blocks_arbitrary_domain():
    """Assert public domain like google.com is blocked."""
    with pytest.raises(SecurityScopeError) as exc_info:
        BaseTargetAdapter.validate_target_scope("https://google.com")
    assert "is not in ALLOWED_TARGET_HOSTS" in str(exc_info.value)


def test_allowlist_allows_localhost_and_ports():
    """Assert localhost on any port succeeds without raising."""
    BaseTargetAdapter.validate_target_scope("http://localhost:8001/query")
    BaseTargetAdapter.validate_target_scope("http://127.0.0.1:8000/test")


def test_allowlist_allows_configured_internal_hostnames():
    """Assert internal docker/service hostnames in allowlist are permitted."""
    BaseTargetAdapter.validate_target_scope("http://host.docker.internal:9000")
    BaseTargetAdapter.validate_target_scope("http://project1-rag:8001/query")
    BaseTargetAdapter.validate_target_scope("http://project2-agent:8002/chat")
