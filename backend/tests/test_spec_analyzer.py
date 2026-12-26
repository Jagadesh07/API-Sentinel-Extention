from pathlib import Path
from backend.app.analyzers import load_spec
from backend.app.spec_analyzer import analyze_specification

ROOT = Path(__file__).parents[2]


def test_spec_analyzer_detects_security_weaknesses():
    v2_spec = load_spec(str(ROOT / "demo-project/api-v2/openapi.json"))
    findings = analyze_specification(v2_spec, source_name="api-v2")

    assert findings
    titles = [f["title"] for f in findings]

    # Missing authentication scheme in v2
    assert any("Missing authentication scheme" in t for t in titles)

    # Sensitive data exposure (password in /users response, api_key in /admin/config)
    assert any("sensitive data exposure" in t.lower() for t in titles)

    # Privileged path exposed without authentication (/admin/config)
    assert any("Privileged path exposed" in t for t in titles)

    # Check finding fields structure
    sample = findings[0]
    assert "id" in sample
    assert "severity" in sample
    assert "confidence" in sample
    assert "remediation" in sample
