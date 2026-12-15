"""Phase 0 health endpoint smoke test."""

from app.main import app
from fastapi.testclient import TestClient


def test_health_endpoint() -> None:
    """Health endpoint returns ok and analyzer status."""
    client = TestClient(app)
    resp = client.get("/api/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["version"] == "1.0.0"
    assert "bandit" in data["analyzers"]
    assert "semgrep" in data["analyzers"]
    assert data["analyzers"]["ast"] == "1.0"
    assert data["llm_provider"] == "none"
