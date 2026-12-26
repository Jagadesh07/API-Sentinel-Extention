from pathlib import Path
from fastapi.testclient import TestClient
from backend.app.main import app
from backend.app import storage

client = TestClient(app)
ROOT = Path(__file__).parents[2]


def test_api_pipeline_routes():
    v1_path = str(ROOT / "demo-project/api-v1/openapi.json")
    v2_path = str(ROOT / "demo-project/api-v2/openapi.json")
    src_dir = str(ROOT / "demo-project/frontend")

    # 1. /api/discover
    res = client.post("/api/discover", json={"spec_path": v1_path})
    assert res.status_code == 200
    disc_data = res.json()
    assert disc_data["total_endpoints"] >= 3

    # 2. /api/analyze-spec
    res = client.post("/api/analyze-spec", json={"spec_path": v2_path})
    assert res.status_code == 200
    spec_data = res.json()
    assert spec_data["total_findings"] >= 1

    # 3. /api/generate-inputs
    res = client.post("/api/generate-inputs", json={"spec_path": v1_path, "max_cases_per_endpoint": 5})
    assert res.status_code == 200
    inputs_data = res.json()
    assert inputs_data["total_test_cases"] >= 3

    # 4. /api/dependencies
    res = client.post("/api/dependencies", json={"spec_path": v1_path})
    assert res.status_code == 200
    deps_data = res.json()
    assert deps_data["total_dependencies"] >= 1

    # 5. /api/sequences
    res = client.post("/api/sequences", json={"spec_path": v1_path})
    assert res.status_code == 200
    seq_data = res.json()
    assert seq_data["total_sequences"] >= 1

    # 6. /api/drift
    res = client.post("/api/drift", json={"old_spec_path": v1_path, "new_spec_path": v2_path, "source_dir": src_dir})
    assert res.status_code == 200
    drift_data = res.json()
    assert drift_data["summary"]["total_changes"] >= 1

    # 7. /api/full-scan
    res = client.post("/api/full-scan", json={
        "old_spec_path": v1_path,
        "new_spec_path": v2_path,
        "source_dir": src_dir,
        "run_runtime_tests": False
    })
    assert res.status_code == 200
    full_report = res.json()
    assert "scan_id" in full_report
    assert full_report["summary"]["total_findings"] >= 1
    assert full_report["api_inventory"]
    assert full_report["recommendations"]

    # 8. /api/history/filter
    res = client.get("/api/history/filter?severity=HIGH")
    assert res.status_code == 200
    filtered = res.json()
    assert isinstance(filtered, list)

    # 9. /api/scans/{scan_id}
    scan_id = full_report["scan_id"]
    res = client.get(f"/api/scans/{scan_id}")
    assert res.status_code == 200
    loaded_report = res.json()
    assert loaded_report["id"] == scan_id
