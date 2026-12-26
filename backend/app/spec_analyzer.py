"""Comprehensive OpenAPI Specification Analyzer.

Performs deep structural, schema constraint, and security configuration analysis
across 20 inspection facets, identifying potential vulnerabilities, security weaknesses,
and specification misconfigurations.
"""
from __future__ import annotations

import re
from typing import Any
from .discovery import extract_endpoints, resolve_ref

SENSITIVE_FIELD_REGEX = re.compile(
    r"(?i)\b(password|passwd|secret|api_?key|auth_?token|access_?token|bearer_?token|private_?key|ssn|social_?security|credit_?card|cvv|pin|passphrase)\b"
)
PRIVILEGED_PATH_REGEX = re.compile(r"(?i)(/admin|/internal|/superuser|/system|/management|/config|/debug)")


def analyze_specification(spec: dict[str, Any], source_name: str = "") -> list[dict[str, Any]]:
    """Perform comprehensive specification analysis across security, schemas, and endpoints."""
    findings: list[dict[str, Any]] = []

    # 1. Global Security Schemes & Servers Analysis
    components = spec.get("components", {})
    security_schemes = components.get("securitySchemes", {}) if isinstance(components, dict) else {}
    global_security = spec.get("security", [])

    if not security_schemes:
        findings.append({
            "id": "SEC-SPEC-001",
            "category": "specification_security",
            "severity": "HIGH",
            "confidence": "HIGH",
            "title": "Missing authentication scheme definition",
            "endpoint": "*",
            "method": "*",
            "description": "No reusable security schemes (e.g. Bearer JWT, OAuth2, ApiKey) are defined in components.securitySchemes.",
            "remediation": "Declare securitySchemes under components (for example, bearerAuth or apiKeyAuth) to enforce structured authentication."
        })

    servers = spec.get("servers", [])
    for server in servers:
        if isinstance(server, dict):
            url = str(server.get("url", ""))
            if url.startswith("http://") and not url.startswith("http://localhost") and not url.startswith("http://127.0.0.1"):
                findings.append({
                    "id": "SEC-SPEC-002",
                    "category": "specification_security",
                    "severity": "MEDIUM",
                    "confidence": "HIGH",
                    "title": "Insecure HTTP server URL declared",
                    "endpoint": "*",
                    "method": "*",
                    "description": f"Server URL '{url}' uses unencrypted plaintext HTTP in a non-local environment.",
                    "remediation": "Configure production and staging server URLs with HTTPS to guarantee transport layer security."
                })

    endpoints = extract_endpoints(spec, source_spec=source_name)

    # Track security per path to detect inconsistent security within the same resource
    path_security_tracker: dict[str, dict[str, bool]] = {}

    for ep in endpoints:
        path = ep["path"]
        method = ep["method"]
        security = ep.get("security", [])
        is_secured = len(security) > 0 and not any(s == {} for s in security)
        path_security_tracker.setdefault(path, {})[method] = is_secured

        # 2. Authentication & Authorization Checks
        if not is_secured:
            # Overly permissive override
            if any(s == {} for s in security):
                findings.append({
                    "id": "SEC-SPEC-003",
                    "category": "specification_security",
                    "severity": "HIGH",
                    "confidence": "HIGH",
                    "title": "Overly permissive security override",
                    "endpoint": path,
                    "method": method,
                    "description": f"{method} {path} explicitly specifies empty security requirements (security: [{{}}]), overriding global authentication and permitting anonymous access.",
                    "remediation": "Remove the empty security requirement unless this operation is genuinely intended to be publicly unauthenticated."
                })
            elif method in {"POST", "PUT", "PATCH", "DELETE"}:
                findings.append({
                    "id": "SEC-SPEC-004",
                    "category": "specification_security",
                    "severity": "HIGH",
                    "confidence": "HIGH",
                    "title": "Missing authentication requirement on state-mutating operation",
                    "endpoint": path,
                    "method": method,
                    "description": f"State-mutating operation {method} {path} has no security requirements defined, potentially allowing unauthorized data tampering.",
                    "remediation": "Add an explicit security requirement referencing a declared authentication scheme."
                })
            else:
                findings.append({
                    "id": "SEC-SPEC-005",
                    "category": "specification_security",
                    "severity": "MEDIUM",
                    "confidence": "HIGH",
                    "title": "Missing authentication requirement",
                    "endpoint": path,
                    "method": method,
                    "description": f"{method} {path} declares no security requirement.",
                    "remediation": "Attach an authentication requirement if this operation serves private data."
                })

        # Privileged route check
        if PRIVILEGED_PATH_REGEX.search(path) and not is_secured:
            findings.append({
                "id": "SEC-SPEC-006",
                "category": "specification_security",
                "severity": "HIGH",
                "confidence": "HIGH",
                "title": "Privileged path exposed without authentication",
                "endpoint": path,
                "method": method,
                "description": f"Privileged administrative path {method} {path} has no security requirement defined.",
                "remediation": "Enforce strict authentication and role-based authorization for administrative routes."
            })

        # 3. Unsafe HTTP Methods
        if method == "TRACE":
            findings.append({
                "id": "SEC-SPEC-007",
                "category": "specification_security",
                "severity": "HIGH",
                "confidence": "HIGH",
                "title": "Unsafe TRACE method exposed",
                "endpoint": path,
                "method": method,
                "description": "TRACE method is declared, which is associated with Cross-Site Tracing (XST) credential theft vulnerabilities.",
                "remediation": "Disable and remove the TRACE HTTP method from the API specification and server configuration."
            })

        # 4. Request Body Validation & Constraints
        req_schema_info = ep.get("request_schema")
        if req_schema_info:
            if not req_schema_info.get("required") and method in {"POST", "PUT", "PATCH"}:
                findings.append({
                    "id": "SEC-SPEC-008",
                    "category": "schema_validation",
                    "severity": "LOW",
                    "confidence": "MEDIUM",
                    "title": "Optional request body on state-mutating operation",
                    "endpoint": path,
                    "method": method,
                    "description": f"Request body on {method} {path} is not marked as required, which may allow null payload submission to bypass validation.",
                    "remediation": "Set 'required: true' on requestBody unless an empty body is explicitly intended."
                })

            bschema = req_schema_info.get("schema", {})
            _inspect_schema_constraints(bschema, path, method, "request", findings, spec)

        # 5. Parameter Constraints
        for param in ep.get("parameters", []):
            pname = param.get("name", "")
            pschema = param.get("schema", {})
            _inspect_parameter_constraints(pname, pschema, path, method, findings)

        # 6. Response Schema Checks & Sensitive Data Exposure
        resp_schemas = ep.get("response_schemas", {})
        has_error_definition = any(code.startswith(("4", "5")) for code in resp_schemas)
        if not has_error_definition:
            findings.append({
                "id": "SEC-SPEC-009",
                "category": "specification_completeness",
                "severity": "LOW",
                "confidence": "HIGH",
                "title": "Missing standardized error response schema",
                "endpoint": path,
                "method": method,
                "description": f"{method} {path} documents no 4xx/5xx error responses, which hampers client-side defensive error handling.",
                "remediation": "Document standard error responses (such as 400 Bad Request and 401 Unauthorized) in OpenAPI."
            })

        for status_code, resp_info in resp_schemas.items():
            rschema = resp_info.get("schema", {})
            _inspect_sensitive_exposure(rschema, path, method, status_code, findings, spec)
            _inspect_schema_constraints(rschema, path, method, f"response_{status_code}", findings, spec)

    # 7. Inconsistent Security Within Resource
    for path, methods_sec in path_security_tracker.items():
        secured_methods = [m for m, s in methods_sec.items() if s]
        unsecured_methods = [m for m, s in methods_sec.items() if not s]
        if secured_methods and unsecured_methods:
            findings.append({
                "id": "SEC-SPEC-010",
                "category": "specification_consistency",
                "severity": "MEDIUM",
                "confidence": "HIGH",
                "title": "Inconsistent security requirements across resource operations",
                "endpoint": path,
                "method": ", ".join(methods_sec.keys()),
                "description": f"Path '{path}' enforces security on ({', '.join(secured_methods)}) but allows unauthenticated access on ({', '.join(unsecured_methods)}).",
                "remediation": "Audit the endpoint to ensure unauthenticated operations are not accidentally exposing protected resource state."
            })

    return findings


def _inspect_parameter_constraints(
    pname: str, pschema: dict[str, Any], path: str, method: str, findings: list[dict[str, Any]]
) -> None:
    """Inspect parameter schema constraints for unbounded strings or integers."""
    ptype = pschema.get("type")
    if ptype == "string":
        if "maxLength" not in pschema and "pattern" not in pschema and "enum" not in pschema:
            findings.append({
                "id": "SEC-SPEC-011",
                "category": "schema_validation",
                "severity": "LOW",
                "confidence": "MEDIUM",
                "title": "Unconstrained string parameter",
                "endpoint": path,
                "method": method,
                "description": f"Parameter '{pname}' on {method} {path} has no maxLength, pattern, or enum constraint.",
                "remediation": "Define 'maxLength' and validation regex patterns to prevent excessive inputs."
            })
    elif ptype == "integer":
        if "minimum" not in pschema and "maximum" not in pschema:
            findings.append({
                "id": "SEC-SPEC-012",
                "category": "schema_validation",
                "severity": "LOW",
                "confidence": "MEDIUM",
                "title": "Unbounded integer parameter",
                "endpoint": path,
                "method": method,
                "description": f"Integer parameter '{pname}' on {method} {path} has no minimum or maximum bounds.",
                "remediation": "Specify 'minimum' and 'maximum' to restrict integer inputs to valid business ranges."
            })


def _inspect_schema_constraints(
    schema: dict[str, Any],
    path: str,
    method: str,
    context: str,
    findings: list[dict[str, Any]],
    spec: dict[str, Any],
    depth: int = 0
) -> None:
    """Recursively check schemas for weak constraints, mass assignment, and unbounded arrays."""
    if depth > 8 or not isinstance(schema, dict):
        return

    if "$ref" in schema:
        schema = resolve_ref(spec, schema["$ref"])

    stype = schema.get("type")

    # Mass assignment check: object accepting arbitrary additional properties in request
    if stype == "object" and context == "request":
        additional = schema.get("additionalProperties")
        if additional is True or (additional is None and "properties" not in schema):
            findings.append({
                "id": "SEC-SPEC-013",
                "category": "schema_validation",
                "severity": "MEDIUM",
                "confidence": "MEDIUM",
                "title": "Potential Mass Assignment vulnerability (unrestricted object properties)",
                "endpoint": path,
                "method": method,
                "description": f"Request schema on {method} {path} accepts arbitrary additional properties (additionalProperties: true or untyped object).",
                "remediation": "Set 'additionalProperties: false' or explicitly define allowed properties in the request schema."
            })

    # Array bounds
    if stype == "array":
        if "maxItems" not in schema:
            findings.append({
                "id": "SEC-SPEC-014",
                "category": "schema_validation",
                "severity": "LOW",
                "confidence": "LOW",
                "title": "Unbounded array schema",
                "endpoint": path,
                "method": method,
                "description": f"{context.capitalize()} array schema on {method} {path} defines no 'maxItems' limit, which may expose the endpoint to resource exhaustion.",
                "remediation": "Specify 'maxItems' on array schemas to bound maximum payload memory consumption."
            })
        items = schema.get("items", {})
        _inspect_schema_constraints(items, path, method, context, findings, spec, depth + 1)

    # Check child properties
    properties = schema.get("properties", {})
    if isinstance(properties, dict):
        for prop_name, prop_schema in properties.items():
            if isinstance(prop_schema, dict):
                _inspect_schema_constraints(prop_schema, path, method, context, findings, spec, depth + 1)


def _inspect_sensitive_exposure(
    schema: dict[str, Any],
    path: str,
    method: str,
    status_code: str,
    findings: list[dict[str, Any]],
    spec: dict[str, Any],
    depth: int = 0
) -> None:
    """Recursively detect potential sensitive response properties."""
    if depth > 8 or not isinstance(schema, dict):
        return

    if "$ref" in schema:
        schema = resolve_ref(spec, schema["$ref"])

    properties = schema.get("properties", {})
    if isinstance(properties, dict):
        for prop_name, prop_schema in properties.items():
            if SENSITIVE_FIELD_REGEX.search(prop_name):
                findings.append({
                    "id": "SEC-SPEC-015",
                    "category": "sensitive_data_exposure",
                    "severity": "HIGH",
                    "confidence": "HIGH",
                    "title": "Potential sensitive data exposure in response schema",
                    "endpoint": path,
                    "method": method,
                    "description": f"Response ({status_code}) on {method} {path} defines field '{prop_name}', which may expose credentials, secrets, or sensitive PII.",
                    "remediation": "Exclude sensitive credentials, secrets, and raw password hashes from client response models."
                })
            if isinstance(prop_schema, dict):
                _inspect_sensitive_exposure(prop_schema, path, method, status_code, findings, spec, depth + 1)

    items = schema.get("items", {})
    if isinstance(items, dict):
        _inspect_sensitive_exposure(items, path, method, status_code, findings, spec, depth + 1)
