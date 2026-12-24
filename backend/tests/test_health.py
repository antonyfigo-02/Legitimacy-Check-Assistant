def test_health_check_endpoint(client):
    """Test that the health endpoint returns 200 and expected payload."""
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.is_json

    data = response.get_json()
    assert data["status"] == "healthy"
    assert data["service"] == "idguard-api"
    assert data["version"] == "1.0.0"
    assert "timestamp" in data
    assert data["environment"] == "testing"
    assert "modules" in data

    # Verify all 5 core workflow stages are tracked in the health output
    expected_modules = ["prevent", "detect", "alert", "protect", "recover"]
    for module in expected_modules:
        assert module in data["modules"]
        assert data["modules"][module] == "operational"


def test_404_error_handler(client):
    """Test that nonexistent endpoints return structured JSON 404 error."""
    response = client.get("/api/unknown-endpoint")
    assert response.status_code == 404
    assert response.is_json

    data = response.get_json()
    assert data["error"] == "Not Found"
    assert data["status_code"] == 404

