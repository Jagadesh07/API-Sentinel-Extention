from pathlib import Path
from backend.app.discovery import extract_endpoints
from backend.app.analyzers import load_spec
from backend.app.input_generator import generate_all_inputs, generate_test_cases_for_endpoint

ROOT = Path(__file__).parents[2]


def test_input_generation_categories():
    spec = load_spec(str(ROOT / "demo-project/api-v1/openapi.json"))
    endpoints = extract_endpoints(spec)

    result = generate_all_inputs(endpoints, max_cases_per_endpoint=15)
    cases = result["test_cases"]

    assert cases
    categories = {c["category"] for c in cases}

    # Baseline valid case
    assert "BASELINE_VALID" in categories

    # Boundary and negative testing categories
    assert any(c in categories for c in ["BOUNDARY_INTEGER", "MISSING_REQUIRED", "EMPTY_STRING", "INVALID_DATA_TYPE"])

    # Safe injection probe
    assert "SAFE_INJECTION_PROBE" in categories

    # Structure of test cases
    sample = cases[0]
    assert "id" in sample
    assert "endpoint" in sample
    assert "method" in sample
    assert "expected_result" in sample
    assert "risk_level" in sample


def test_input_generation_determinism():
    spec = load_spec(str(ROOT / "demo-project/api-v1/openapi.json"))
    endpoints = extract_endpoints(spec)

    run_1 = generate_all_inputs(endpoints, max_cases_per_endpoint=10)
    run_2 = generate_all_inputs(endpoints, max_cases_per_endpoint=10)

    # Values must be reproducible and deterministic
    assert [c["id"] for c in run_1["test_cases"]] == [c["id"] for c in run_2["test_cases"]]
