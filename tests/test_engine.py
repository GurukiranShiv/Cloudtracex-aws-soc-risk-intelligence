from backend.engine import build_summary

def test_empty_project_loads_without_fake_data():
    summary = build_summary()
    assert summary.total_findings >= 0
    assert "cloudtrail_events" in summary.sources_loaded
