"""Integration test suite for IDGuard root test runner."""

from app import create_app


def test_root_health_check_integration():
    """Verify application initializes cleanly in testing mode and health responds."""
    app = create_app("testing")
    client = app.test_client()
    response = client.get("/api/health")
    assert response.status_code == 200
    data = response.get_json()
    assert data["status"] == "healthy"
    assert data["service"] == "idguard-api"

