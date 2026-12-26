"""Automated Input Generation Engine.

Generates deterministic valid baseline, boundary, negative, and safe security test cases
from OpenAPI parameter and request body schemas.
"""
from __future__ import annotations

import copy
import hashlib
from typing import Any, Optional

DEFAULT_MAX_CASES_PER_ENDPOINT = 20

SAFE_INJECTION_PAYLOADS = [
    ("sql_injection_canary", "' OR '1'='1", "Validation error or clean escaping, not 500 or SQL syntax error"),
    ("xss_canary", "<script>alert(1)</script>", "Encoded/sanitized response or validation error"),
    ("path_traversal_canary", "../../../../etc/passwd", "Path traversal rejected with 400/404, not file content"),
    ("command_injection_canary", "; echo test", "Strict validation rejection without shell execution"),
]


def generate_baseline_value(schema: dict[str, Any], param_name: str = "") -> Any:
    """Generate a valid, deterministic baseline value matching a schema."""
    if not isinstance(schema, dict):
        return "sample_value"

    stype = schema.get("type", "string")

    if "default" in schema:
        return schema["default"]

    if "enum" in schema and schema["enum"]:
        return schema["enum"][0]

    if "example" in schema:
        return schema["example"]

    if stype == "string":
        sformat = schema.get("format", "")
        if sformat == "email":
            return "user@example.test"
        if sformat == "uuid":
            return "123e4567-e89b-12d3-a456-426614174000"
        if sformat == "date":
            return "2026-01-01"
        if sformat == "date-time":
            return "2026-01-01T12:00:00Z"
        if "id" in param_name.lower():
            return "1"
        return "sample_text"

    if stype == "integer":
        min_val = schema.get("minimum", 1)
        return min_val

    if stype == "number":
        return schema.get("minimum", 1.0)

    if stype == "boolean":
        return True

    if stype == "array":
        items_schema = schema.get("items", {})
        return [generate_baseline_value(items_schema, "item")]

    if stype == "object":
        result = {}
        properties = schema.get("properties", {})
        for prop_name, prop_schema in properties.items():
            result[prop_name] = generate_baseline_value(prop_schema, prop_name)
        return result

    return "sample"


def generate_test_cases_for_endpoint(
    endpoint: dict[str, Any], max_cases: int = DEFAULT_MAX_CASES_PER_ENDPOINT
) -> list[dict[str, Any]]:
    """Generate comprehensive test cases for a single APIEndpoint."""
    test_cases: list[dict[str, Any]] = []
    path = endpoint["path"]
    method = endpoint["method"]
    case_counter = 0

    def make_id(category: str, target: str) -> str:
        nonlocal case_counter
        case_counter += 1
        raw = f"{method}:{path}:{category}:{target}:{case_counter}"
        return f"TC-{hashlib.md5(raw.encode()).hexdigest()[:8]}"

    # 1. Baseline Valid Case
    baseline_query: dict[str, Any] = {}
    baseline_path: dict[str, Any] = {}
    baseline_headers: dict[str, Any] = {}
    baseline_body: Optional[Any] = None

    for p in endpoint.get("parameters", []):
        pname = p.get("name", "")
        ploc = p.get("in", "query")
        pschema = p.get("schema", {})
        bval = generate_baseline_value(pschema, pname)
        if ploc == "path":
            baseline_path[pname] = bval
        elif ploc == "query":
            baseline_query[pname] = bval
        elif ploc == "header":
            baseline_headers[pname] = bval

    req_schema = endpoint.get("request_schema")
    if req_schema:
        baseline_body = generate_baseline_value(req_schema.get("schema", {}), "body")

    test_cases.append({
        "id": make_id("BASELINE_VALID", "endpoint"),
        "endpoint": path,
        "method": method,
        "parameter": None,
        "location": "all",
        "category": "BASELINE_VALID",
        "value": {
            "path_params": baseline_path,
            "query_params": baseline_query,
            "headers": baseline_headers,
            "body": baseline_body
        },
        "expected_result": "200/201/204 Success with valid schema response",
        "risk_level": "LOW",
        "payload_metadata": {"description": "Baseline valid request adhering to documented schema"}
    })

    # 2. Parameter-level Boundary & Negative Tests
    for param in endpoint.get("parameters", []):
        if len(test_cases) >= max_cases:
            break

        pname = param["name"]
        ploc = param.get("in", "query")
        pschema = param.get("schema", {})
        ptype = pschema.get("type", "string")
        required = param.get("required", False)

        # Missing required parameter test
        if required and ploc != "path":
            test_cases.append({
                "id": make_id("MISSING_REQUIRED", pname),
                "endpoint": path,
                "method": method,
                "parameter": pname,
                "location": ploc,
                "category": "MISSING_REQUIRED",
                "value": None,
                "expected_result": "400/422 Bad Request or Unprocessable Entity",
                "risk_level": "MEDIUM",
                "payload_metadata": {"description": f"Omit required parameter '{pname}'"}
            })

        # Empty string test
        if ptype == "string":
            test_cases.append({
                "id": make_id("EMPTY_STRING", pname),
                "endpoint": path,
                "method": method,
                "parameter": pname,
                "location": ploc,
                "category": "EMPTY_STRING",
                "value": "",
                "expected_result": "Validation error or safe default handling",
                "risk_level": "LOW",
                "payload_metadata": {"description": f"Empty string for '{pname}'"}
            })

        # Null value test
        if not pschema.get("nullable", False):
            test_cases.append({
                "id": make_id("NULL_VALUE", pname),
                "endpoint": path,
                "method": method,
                "parameter": pname,
                "location": ploc,
                "category": "NULL_VALUE",
                "value": "null",
                "expected_result": "400/422 validation failure",
                "risk_level": "LOW",
                "payload_metadata": {"description": f"Null value for non-nullable parameter '{pname}'"}
            })

        # Integer boundary tests
        if ptype == "integer":
            min_val = pschema.get("minimum", 0)
            max_val = pschema.get("maximum", 2147483647)
            for int_val, label in [
                (min_val - 1, "Below minimum"),
                (max_val + 1, "Above maximum"),
                (-1, "Negative integer"),
                (2147483647, "32-bit max integer"),
                (9223372036854775807, "64-bit max integer")
            ]:
                if len(test_cases) >= max_cases:
                    break
                test_cases.append({
                    "id": make_id("BOUNDARY_INTEGER", f"{pname}_{label}"),
                    "endpoint": path,
                    "method": method,
                    "parameter": pname,
                    "location": ploc,
                    "category": "BOUNDARY_INTEGER",
                    "value": int_val,
                    "expected_result": "400/422 or constrained acceptance",
                    "risk_level": "LOW",
                    "payload_metadata": {"label": label, "parameter": pname}
                })

        # Invalid data type
        test_cases.append({
            "id": make_id("INVALID_DATA_TYPE", pname),
            "endpoint": path,
            "method": method,
            "parameter": pname,
            "location": ploc,
            "category": "INVALID_DATA_TYPE",
            "value": "not_an_int" if ptype == "integer" else 12345,
            "expected_result": "400/422 Type mismatch rejection",
            "risk_level": "LOW",
            "payload_metadata": {"expected_type": ptype}
        })

        # Invalid enum
        if "enum" in pschema:
            test_cases.append({
                "id": make_id("INVALID_ENUM", pname),
                "endpoint": path,
                "method": method,
                "parameter": pname,
                "location": ploc,
                "category": "INVALID_ENUM",
                "value": "INVALID_ENUM_OPTION_XYZ",
                "expected_result": "400/422 Validation error",
                "risk_level": "LOW",
                "payload_metadata": {"allowed_enums": pschema["enum"]}
            })

        # Safe injection probes for string parameters
        if ptype == "string":
            for probe_name, probe_val, expected in SAFE_INJECTION_PAYLOADS[:2]:
                if len(test_cases) >= max_cases:
                    break
                test_cases.append({
                    "id": make_id("SAFE_INJECTION_PROBE", f"{pname}_{probe_name}"),
                    "endpoint": path,
                    "method": method,
                    "parameter": pname,
                    "location": ploc,
                    "category": "SAFE_INJECTION_PROBE",
                    "value": probe_val,
                    "expected_result": expected,
                    "risk_level": "HIGH",
                    "payload_metadata": {"probe_type": probe_name, "parameter": pname}
                })

    # 3. Request Body Mutation Tests
    if req_schema and isinstance(baseline_body, dict):
        # A. Missing required fields in body
        bschema = req_schema.get("schema", {})
        required_fields = bschema.get("required", [])
        for req_field in required_fields:
            if len(test_cases) >= max_cases:
                break
            mutated_body = copy.deepcopy(baseline_body)
            mutated_body.pop(req_field, None)
            test_cases.append({
                "id": make_id("MISSING_REQUIRED_BODY_FIELD", req_field),
                "endpoint": path,
                "method": method,
                "parameter": req_field,
                "location": "body",
                "category": "MISSING_FIELD",
                "value": mutated_body,
                "expected_result": f"400/422 Validation error: required field '{req_field}' missing",
                "risk_level": "MEDIUM",
                "payload_metadata": {"missing_field": req_field}
            })

        # B. Mass Assignment / Unexpected properties
        if len(test_cases) < max_cases:
            mass_assignment_body = copy.deepcopy(baseline_body)
            mass_assignment_body["isAdmin"] = True
            mass_assignment_body["role"] = "admin"
            mass_assignment_body["permissions"] = ["*"]
            test_cases.append({
                "id": make_id("UNEXPECTED_PROPERTY", "mass_assignment"),
                "endpoint": path,
                "method": method,
                "parameter": "body",
                "location": "body",
                "category": "UNEXPECTED_PROPERTY",
                "value": mass_assignment_body,
                "expected_result": "Ignore extra fields or 422 error, must not elevate privilege",
                "risk_level": "HIGH",
                "payload_metadata": {"injected_properties": ["isAdmin", "role", "permissions"]}
            })

        # C. Safe injection in body fields
        for field_name, field_val in list(baseline_body.items())[:2]:
            if isinstance(field_val, str) and len(test_cases) < max_cases:
                for probe_name, probe_val, expected in SAFE_INJECTION_PAYLOADS[:2]:
                    if len(test_cases) >= max_cases:
                        break
                    inj_body = copy.deepcopy(baseline_body)
                    inj_body[field_name] = probe_val
                    test_cases.append({
                        "id": make_id("BODY_INJECTION_PROBE", f"{field_name}_{probe_name}"),
                        "endpoint": path,
                        "method": method,
                        "parameter": field_name,
                        "location": "body",
                        "category": "SAFE_INJECTION_PROBE",
                        "value": inj_body,
                        "expected_result": expected,
                        "risk_level": "HIGH",
                        "payload_metadata": {"probe_type": probe_name, "field": field_name}
                    })

        # D. Malformed JSON probe
        if len(test_cases) < max_cases:
            test_cases.append({
                "id": make_id("MALFORMED_JSON", "body"),
                "endpoint": path,
                "method": method,
                "parameter": "body",
                "location": "body",
                "category": "MALFORMED_JSON",
                "value": '{"unclosed_json": 123',
                "expected_result": "400 Bad Request JSON decode error, not unhandled 500",
                "risk_level": "LOW",
                "payload_metadata": {"description": "Syntactically invalid JSON string"}
            })

    return test_cases[:max_cases]


def generate_all_inputs(
    endpoints: list[dict[str, Any]], max_cases_per_endpoint: int = DEFAULT_MAX_CASES_PER_ENDPOINT
) -> dict[str, Any]:
    """Generate all test cases across all discovered API endpoints."""
    all_cases: list[dict[str, Any]] = []
    category_counts: dict[str, int] = {}
    risk_counts: dict[str, int] = {}

    for ep in endpoints:
        cases = generate_test_cases_for_endpoint(ep, max_cases=max_cases_per_endpoint)
        all_cases.extend(cases)
        for c in cases:
            cat = c["category"]
            risk = c["risk_level"]
            category_counts[cat] = category_counts.get(cat, 0) + 1
            risk_counts[risk] = risk_counts.get(risk, 0) + 1

    return {
        "total_test_cases": len(all_cases),
        "test_cases": all_cases,
        "statistics": {
            "by_category": category_counts,
            "by_risk_level": risk_counts,
            "endpoints_covered": len(endpoints)
        }
    }
