from pathlib import Path
from backend.app.analyzers import contract_findings, load_spec, security_findings, source_consumers
from backend.app.main import ScanRequest, scan

ROOT = Path(__file__).parents[2]

def test_contract_changes_are_detected():
    findings = contract_findings(load_spec(str(ROOT / "demo-project/api-v1/openapi.json")), load_spec(str(ROOT / "demo-project/api-v2/openapi.json")))
    assert any(item["title"] == "Endpoint removed" for item in findings)
    assert any(item["title"] == "Data type changed" for item in findings)

def test_security_and_consumers_are_detected():
    assert security_findings(load_spec(str(ROOT / "demo-project/api-v2/openapi.json")))
    consumers = source_consumers(str(ROOT / "demo-project/frontend"), {"/users", "/users/{id}", "/legacy"})
    by_route = {c["route"]: c for c in consumers}
    assert by_route["/users"]["affected_property"] == "email"
    assert by_route["/users/{id}"]["affected_property"] == "name"
    assert by_route["/legacy"]["affected_property"] == ""
    assert all(c["affected_property"] != "json" for c in consumers)

    from backend.app.drift import analyze_version_drift
    drift = analyze_version_drift(
        load_spec(str(ROOT / "demo-project/api-v1/openapi.json")),
        load_spec(str(ROOT / "demo-project/api-v2/openapi.json")),
        str(ROOT / "demo-project/frontend"),
    )
    drift_by_route = {c["route"]: c for c in drift["consumers"]}
    assert drift_by_route["/users"]["property_status"] == "removed"
    assert drift_by_route["/users/{id}"]["property_status"] == "retained"
    assert "/legacy" in drift_by_route

def test_scan_orchestrates_and_persists():
    report = scan(ScanRequest(old_spec=str(ROOT / "demo-project/api-v1/openapi.json"), new_spec=str(ROOT / "demo-project/api-v2/openapi.json"), source_dir=str(ROOT / "demo-project/frontend")))
    assert report["summary"]["impact"] == "HIGH"
    assert report["scan_id"]
