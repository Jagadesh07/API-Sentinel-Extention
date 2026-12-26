from backend.app.correlation import correlate_all_findings


def test_finding_correlation_and_explainable_risk():
    spec_findings = [
        {
            "endpoint": "/users",
            "method": "GET",
            "category": "specification_security",
            "title": "Missing authentication requirement",
            "severity": "MEDIUM",
            "confidence": "HIGH",
            "description": "Endpoint has no security requirement.",
            "remediation": "Add bearer auth."
        }
    ]

    drift_changes = [
        {
            "endpoint": "/users",
            "classification": "BREAKING",
            "title": "Response field removed",
            "detail": "Field 'email' was removed.",
            "severity": "HIGH",
            "consumers": [{"file": "users.ts", "line": "4"}]
        }
    ]

    runtime_mismatches = [
        {
            "endpoint": "/users",
            "method": "GET",
            "category": "runtime_security_vulnerability",
            "title": "Unauthenticated access allowed",
            "severity": "HIGH",
            "confidence": "HIGH",
            "observed_behavior": "Server returned 200 without auth header."
        }
    ]

    consumers = [{"file": "frontend/users.ts", "line": "4", "route": "/users", "confidence": "HIGH"}]

    correlated = correlate_all_findings(
        spec_findings=spec_findings,
        drift_changes=drift_changes,
        runtime_mismatches=runtime_mismatches,
        fuzzing_anomalies=[],
        consumers=consumers
    )

    assert correlated
    # Check deduplication and correlation
    user_finding = next((f for f in correlated if f["endpoint"] == "/users"), None)
    assert user_finding is not None
    assert user_finding["severity"] == "HIGH"
    assert "risk_explanation" in user_finding
    assert "HIGH because" in user_finding["risk_explanation"]
    assert user_finding["has_runtime_confirmation"] is True
    assert user_finding["has_frontend_impact"] is True


def test_correlation_preserves_distinct_drift_findings_and_exact_route_match():
    drift_changes = [
        {"endpoint": "/users", "classification": "BREAKING", "title": "Required parameter added", "detail": "page required", "severity": "HIGH", "consumers": []},
        {"endpoint": "/users", "classification": "BREAKING", "title": "Response field removed", "detail": "email removed", "severity": "HIGH", "consumers": []},
    ]
    consumers = [{"file": "users.ts", "line": "9", "route": "/users/{id}", "confidence": "MEDIUM"}]
    correlated = correlate_all_findings([], drift_changes, [], [], consumers)
    assert len(correlated) == 2
    assert all(f["has_frontend_impact"] is False for f in correlated)
