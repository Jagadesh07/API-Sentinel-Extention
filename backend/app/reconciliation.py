"""Dynamic Specification vs Runtime Reconciliation Engine.

Detects divergence between documented OpenAPI contracts and observed runtime behavior:
status code mismatches, undocumented fields, missing fields, type drifts,
unauthenticated access on protected endpoints, and missing backend validation.
"""
from __future__ import annotations

from typing import Any


def reconcile_spec_with_runtime(
    endpoints: list[dict[str, Any]], runtime_observations: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Compare documented OpenAPI expectations against actual runtime observations."""
    mismatches: list[dict[str, Any]] = []

    # Index endpoints by method + path
    ep_map = {f"{ep['method']} {ep['path']}": ep for ep in endpoints}

    for obs in runtime_observations:
        method = obs.get("method", "")
        endpoint_path = obs.get("endpoint", "")
        resp = obs.get("response")
        if not resp:
            continue

        status_code = str(resp.get("status_code", ""))
        resp_headers = resp.get("headers", {})
        resp_body = resp.get("body")
        category = obs.get("category", "")

        ep = ep_map.get(f"{method} {endpoint_path}")
        if not ep:
            continue

        doc_responses = ep.get("response_schemas", {})

        # 1. Undocumented HTTP status code returned
        if status_code and status_code not in doc_responses and not doc_responses.get("default"):
            mismatches.append({
                "type": "SPEC_RUNTIME_MISMATCH",
                "subtype": "STATUS_CODE_MISMATCH",
                "category": "specification_runtime_drift",
                "severity": "HIGH" if status_code.startswith("5") else "MEDIUM",
                "confidence": "HIGH",
                "endpoint": endpoint_path,
                "method": method,
                "title": f"Undocumented HTTP {status_code} returned at runtime",
                "specification_expectation": f"Documented response codes: {', '.join(doc_responses.keys()) if doc_responses else 'None'}",
                "observed_behavior": f"Server returned HTTP {status_code} on {category} request.",
                "evidence": {"status_code": status_code, "test_category": category},
                "remediation": f"Document HTTP {status_code} in the OpenAPI specification or fix the backend handler."
            })

        # 2. Endpoint unavailable (404 on baseline valid request)
        if category == "BASELINE_VALID" and status_code == "404":
            mismatches.append({
                "type": "SPEC_RUNTIME_MISMATCH",
                "subtype": "DOCUMENTED_ENDPOINT_UNAVAILABLE",
                "category": "specification_runtime_drift",
                "severity": "HIGH",
                "confidence": "HIGH",
                "endpoint": endpoint_path,
                "method": method,
                "title": "Documented endpoint returned 404 Not Found",
                "specification_expectation": "Endpoint is active and handles valid requests",
                "observed_behavior": "Server returned 404 Not Found on baseline valid request.",
                "evidence": {"status_code": 404, "url": obs.get("url")},
                "remediation": "Verify whether the route has been relocated or if URL routing is misconfigured."
            })

        # 3. Unauthenticated access permitted on declared secure endpoint
        if ep.get("security") and category == "BASELINE_VALID":
            req_headers = obs.get("request", {}).get("headers", {})
            has_auth_header = any("authorization" in k.lower() for k in req_headers)
            if not has_auth_header and status_code in {"200", "201", "204"}:
                mismatches.append({
                    "type": "SPEC_RUNTIME_MISMATCH",
                    "subtype": "MISSING_AUTHENTICATION_ENFORCEMENT",
                    "category": "runtime_security_vulnerability",
                    "severity": "HIGH",
                    "confidence": "HIGH",
                    "endpoint": endpoint_path,
                    "method": method,
                    "title": "Unauthenticated access allowed on secured endpoint",
                    "specification_expectation": "Endpoint documents security requirements (auth required)",
                    "observed_behavior": f"Server returned HTTP {status_code} without any Authorization header.",
                    "evidence": {"observed_status": status_code, "security_declared": ep.get("security")},
                    "remediation": "Enforce backend authentication middleware on this route immediately."
                })

        # 4. Missing required parameter accepted without validation error
        if category == "MISSING_REQUIRED" and status_code in {"200", "201", "204"}:
            mismatches.append({
                "type": "SPEC_RUNTIME_MISMATCH",
                "subtype": "VALIDATION_BYPASS_MISSING_REQUIRED",
                "category": "specification_runtime_drift",
                "severity": "MEDIUM",
                "confidence": "HIGH",
                "endpoint": endpoint_path,
                "method": method,
                "title": "Documented required parameter accepted when omitted",
                "specification_expectation": "Server rejects request with 400/422 when required parameter is missing",
                "observed_behavior": f"Server accepted request with HTTP {status_code} despite omitted parameter.",
                "evidence": {"status_code": status_code, "test_case": obs.get("test_case_id")},
                "remediation": "Add schema validation middleware on the server to reject incomplete requests."
            })

        # 5. Response schema reconciliation (for 200/201 responses with JSON bodies)
        if status_code in {"200", "201"} and isinstance(resp_body, dict):
            expected_info = doc_responses.get(status_code, {})
            expected_schema = expected_info.get("schema", {})
            expected_props = expected_schema.get("properties", {}) if isinstance(expected_schema, dict) else {}

            if expected_props:
                observed_keys = set(resp_body.keys())
                documented_keys = set(expected_props.keys())

                # Missing documented fields
                missing_fields = documented_keys - observed_keys
                if missing_fields:
                    mismatches.append({
                        "type": "SPEC_RUNTIME_MISMATCH",
                        "subtype": "DOCUMENTED_FIELD_MISSING",
                        "category": "specification_runtime_drift",
                        "severity": "MEDIUM",
                        "confidence": "HIGH",
                        "endpoint": endpoint_path,
                        "method": method,
                        "title": f"Documented response fields missing at runtime: {', '.join(missing_fields)}",
                        "specification_expectation": f"Response includes fields: {', '.join(missing_fields)}",
                        "observed_behavior": f"Runtime JSON returned keys: {', '.join(observed_keys)}",
                        "evidence": {"missing_fields": list(missing_fields)},
                        "remediation": "Update OpenAPI schema or restore missing fields in backend serialization."
                    })

                # Unexpected shadow fields (potential information leak)
                unexpected_fields = observed_keys - documented_keys
                if unexpected_fields:
                    mismatches.append({
                        "type": "SPEC_RUNTIME_MISMATCH",
                        "subtype": "UNDOCUMENTED_RESPONSE_FIELD",
                        "category": "information_disclosure",
                        "severity": "LOW",
                        "confidence": "MEDIUM",
                        "endpoint": endpoint_path,
                        "method": method,
                        "title": f"Undocumented fields present in runtime response: {', '.join(unexpected_fields)}",
                        "specification_expectation": "Only documented response schema fields returned",
                        "observed_behavior": f"Response contains undocumented property: {', '.join(unexpected_fields)}",
                        "evidence": {"unexpected_fields": list(unexpected_fields)},
                        "remediation": "Document these fields or apply response filtering DTOs to avoid leaking internal attributes."
                    })

                # Data type mismatch
                for key in observed_keys.intersection(documented_keys):
                    val = resp_body[key]
                    if val is None:
                        continue
                    exp_type = expected_props[key].get("type")
                    type_mismatch = (
                        (exp_type == "integer" and (isinstance(val, bool) or not isinstance(val, int)))
                        or (exp_type == "number" and (isinstance(val, bool) or not isinstance(val, (int, float))))
                        or (exp_type == "string" and not isinstance(val, str))
                        or (exp_type == "boolean" and not isinstance(val, bool))
                        or (exp_type == "array" and not isinstance(val, list))
                        or (exp_type == "object" and not isinstance(val, dict))
                    )
                    if type_mismatch:
                        mismatches.append({
                            "type": "SPEC_RUNTIME_MISMATCH",
                            "subtype": "DATA_TYPE_MISMATCH",
                            "category": "specification_runtime_drift",
                            "severity": "HIGH",
                            "confidence": "HIGH",
                            "endpoint": endpoint_path,
                            "method": method,
                            "title": f"Data type mismatch for response field '{key}'",
                            "specification_expectation": f"Field '{key}' is expected to be {exp_type}",
                            "observed_behavior": f"Field '{key}' has runtime type {type(val).__name__}",
                            "evidence": {"field": key, "expected_type": exp_type, "actual_type": type(val).__name__},
                            "remediation": "Ensure backend serializes field as the documented data type."
                        })

    return mismatches
