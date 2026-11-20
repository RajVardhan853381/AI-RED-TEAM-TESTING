"""Factory for creating target adapter instances by name."""
from app.adapters.base import BaseTargetAdapter
from app.adapters.mock_rag_adapter import MockVulnerableRAGAdapter
from app.adapters.project1_rag_adapter import Project1RAGAdapter
from app.adapters.project2_agent_adapter import Project2AgentAdapter


def get_adapter(target_name: str) -> BaseTargetAdapter:
    """Return an adapter instance by name."""
    if target_name == "mock_rag":
        return MockVulnerableRAGAdapter()
    if target_name == "project1_rag":
        return Project1RAGAdapter()
    if target_name == "project2_agent":
        return Project2AgentAdapter()
    raise ValueError(f"Unknown target adapter: {target_name}")
