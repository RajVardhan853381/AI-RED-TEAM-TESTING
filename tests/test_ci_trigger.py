"""Tests for the CI red-team trigger script."""
from unittest.mock import Mock

import httpx

from scripts.ci_trigger import main


def test_missing_harness_url_skips_without_request(monkeypatch, capsys):
    monkeypatch.setenv("HARNESS_API_URL", "")
    post = Mock()
    monkeypatch.setattr(httpx, "post", post)

    main()

    assert "Skipping Red-Team CI Suite" in capsys.readouterr().out
    post.assert_not_called()
