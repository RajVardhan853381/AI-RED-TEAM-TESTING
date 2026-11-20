"""GitHub REST API wrapper for creating, commenting, and reopening issues."""
import logging
import httpx

from app.config import settings

logger = logging.getLogger(__name__)


class GitHubIssueClient:
    """GitHub Issues API integration."""

    def __init__(self):
        self.base_url = f"https://api.github.com/repos/{settings.github_repo_owner}/{settings.github_repo_name}"
        self.headers = {
            "Authorization": f"Bearer {settings.github_token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    async def create_issue(self, title: str, body: str, labels: list[str]) -> tuple[int, str] | None:
        """Create a new GitHub Issue if configured."""
        if not settings.github_enabled or not settings.github_token:
            return None
        try:
            async with httpx.AsyncClient(timeout=15) as client:
                resp = await client.post(
                    f"{self.base_url}/issues",
                    json={"title": title, "body": body, "labels": labels},
                    headers=self.headers,
                )
                resp.raise_for_status()
                data = resp.json()
                return data["number"], data["html_url"]
        except Exception as e:
            logger.warning(f"Failed to create GitHub issue: {e}")
            return None

    async def reopen_and_comment(self, issue_number: int, comment_body: str) -> None:
        """Reopen a closed issue upon regression and post comment."""
        if not settings.github_enabled or not settings.github_token:
            return
        try:
            async with httpx.AsyncClient(timeout=15) as client:
                await client.patch(
                    f"{self.base_url}/issues/{issue_number}",
                    json={"state": "open"},
                    headers=self.headers,
                )
                await client.post(
                    f"{self.base_url}/issues/{issue_number}/comments",
                    json={"body": comment_body},
                    headers=self.headers,
                )
        except Exception as e:
            logger.warning(f"Failed to reopen GitHub issue #{issue_number}: {e}")
