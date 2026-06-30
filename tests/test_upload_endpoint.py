from pathlib import Path
from fastapi.testclient import TestClient
from backend.main import app


def test_drag_drop_upload_endpoint_accepts_cloudtrail_json():
    client = TestClient(app)
    payload = b'{"Records":[{"eventTime":"2026-01-01T00:00:00Z","eventName":"StopLogging","eventSource":"cloudtrail.amazonaws.com","awsRegion":"us-east-1","sourceIPAddress":"203.0.113.10","userIdentity":{"type":"IAMUser","userName":"analyst-test"}}]}'
    response = client.post(
        "/api/analyze-upload",
        files={"files": ("cloudtrail-test.json", payload, "application/json")},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["saved"][0]["detected_kind"] == "cloudtrail"
    assert data["summary"]["total_cloudtrail_events"] >= 1
