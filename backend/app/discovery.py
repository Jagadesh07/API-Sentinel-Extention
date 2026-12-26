"""API Discovery Engine.

Extracts normalized endpoint definitions, inspects schema components,
detects specification-level inconsistencies, and provides safe target allowlisting.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

DEFAULT_ALLOWED_HOSTS = {"localhost", "127.0.0.1", "::1", "testserver"}


def is_target_allowed(url: str, custom_allowlist: Optional[list[str]] = None) -> tuple[bool, str]:
    """Validate whether a target URL is authorized for execution.

    Fails closed: only allows localhost, 127.0.0.1, or explicitly allowlisted hosts.
    """
    if not url or not isinstance(url, str):
        return False, "Target URL must be a non-empty string"
    try:
        parsed = urlparse(url)
    except Exception as error:
        return False, f"Invalid URL format: {error}"

    if parsed.scheme not in {"http", "https"}:
        return False, f"Unsupported scheme '{parsed.scheme}': only http and https are allowed"

    host = (parsed.hostname or "").lower()
    if not host:
        return False, "Target URL has no host"

    allowed = set(DEFAULT_ALLOWED_HOSTS)
    if custom_allowlist:
        for entry in custom_allowlist:
            if entry and isinstance(entry, str):
                cleaned = entry.strip().lower()
                if cleaned.startswith("http://") or cleaned.startswith("https://"):
                    h = urlparse(cleaned).hostname
                    if h:
                        allowed.add(h.lower())
                else:
                    allowed.add(cleaned)

    # Reject cloud metadata and local link-local ranges even if allowlisted accidentally
    if host.startswith("169.254.") or host == "metadata.google.internal":
        return False, "Access to cloud instance metadata services is strictly prohibited"

    if host in allowed:
        return True, "Target is authorized"

    return False, f"Host '{host}' is not in the authorized target allowlist"


def resolve_ref(spec: dict[str, Any], ref: str, depth: int = 0) -> dict[str, Any]:
    """Resolve an internal OpenAPI $ref pointer (e.g. #/components/schemas/User)."""
    if not ref or not isinstance(ref, str) or not ref.startswith("#/"):
        return {}
    if depth > 10:  # Protect against circular references
        return {}

    parts = ref.lstrip("#/").split("/")
    current: Any = spec
    for part in parts:
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return {}

    if isinstance(current, dict) and "$ref" in current:
        return resolve_ref(spec, current["$ref"], depth + 1)

    return current if isinstance(current, dict) else {}


def extract_endpoints(spec: dict[str, Any], source_spec: str = "") -> list[dict[str, Any]]:
    """Extract normalized APIEndpoint representations from an OpenAPI document."""
    endpoints: list[dict[str, Any]] = []
    global_servers = [s.get("url", "") for s in spec.get("servers", []) if isinstance(s, dict)]
    default_server = global_servers[0] if global_servers else ""
    global_security = spec.get("security", [])

    paths = spec.get("paths", {})
    if not isinstance(paths, dict):
        return []

    for path, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue

        path_servers = [s.get("url", "") for s in path_item.get("servers", []) if isinstance(s, dict)]
        base_server = path_servers[0] if path_servers else default_server
        path_parameters = path_item.get("parameters", [])

        for method in ["get", "post", "put", "patch", "delete", "options", "head", "trace"]:
            op = path_item.get(method)
            if not isinstance(op, dict):
                continue

            op_servers = [s.get("url", "") for s in op.get("servers", []) if isinstance(s, dict)]
            server = op_servers[0] if op_servers else base_server

            # Merge path-level and operation-level parameters
            raw_params = list(path_parameters) + list(op.get("parameters", []))
            normalized_params = []
            for p in raw_params:
                if isinstance(p, dict):
                    if "$ref" in p:
                        p = {**resolve_ref(spec, p["$ref"]), **p}
                    schema = p.get("schema", {})
                    if isinstance(schema, dict) and "$ref" in schema:
                        schema = resolve_ref(spec, schema["$ref"])
                    normalized_params.append({
                        "name": str(p.get("name", "")),
                        "in": str(p.get("in", "query")),
                        "required": bool(p.get("required", p.get("in") == "path")),
                        "description": str(p.get("description", "")),
                        "schema": schema if isinstance(schema, dict) else {}
                    })

            # Request Body normalization
            request_schema = None
            raw_body = op.get("requestBody")
            if isinstance(raw_body, dict):
                if "$ref" in raw_body:
                    raw_body = {**resolve_ref(spec, raw_body["$ref"]), **raw_body}
                content = raw_body.get("content", {})
                json_content = content.get("application/json") or next(iter(content.values()), None)
                if isinstance(json_content, dict):
                    bschema = json_content.get("schema", {})
                    if isinstance(bschema, dict) and "$ref" in bschema:
                        bschema = resolve_ref(spec, bschema["$ref"])
                    request_schema = {
                        "required": bool(raw_body.get("required", False)),
                        "content_type": "application/json" if "application/json" in content else next(iter(content.keys()), "application/json"),
                        "schema": bschema if isinstance(bschema, dict) else {}
                    }

            # Response Schemas normalization
            response_schemas: dict[str, Any] = {}
            for status_code, resp_obj in op.get("responses", {}).items():
                if isinstance(resp_obj, dict):
                    if "$ref" in resp_obj:
                        resp_obj = {**resolve_ref(spec, resp_obj["$ref"]), **resp_obj}
                    rcontent = resp_obj.get("content", {})
                    rjson = rcontent.get("application/json") or next(iter(rcontent.values()), None)
                    rschema = {}
                    if isinstance(rjson, dict):
                        rschema = rjson.get("schema", {})
                        if isinstance(rschema, dict) and "$ref" in rschema:
                            rschema = resolve_ref(spec, rschema["$ref"])
                    response_schemas[str(status_code)] = {
                        "description": str(resp_obj.get("description", "")),
                        "content_type": "application/json" if "application/json" in rcontent else (next(iter(rcontent.keys()), "application/json") if rcontent else ""),
                        "schema": rschema if isinstance(rschema, dict) else {}
                    }

            # Security requirements (operation overrides global)
            op_security = op.get("security", global_security)

            endpoints.append({
                "path": path,
                "method": method.upper(),
                "operation_id": op.get("operationId"),
                "summary": op.get("summary", ""),
                "description": op.get("description", ""),
                "parameters": normalized_params,
                "request_schema": request_schema,
                "response_schemas": response_schemas,
                "security": op_security if isinstance(op_security, list) else [],
                "tags": op.get("tags", []),
                "server": server,
                "source_spec": source_spec
            })

    return endpoints


def detect_discovery_anomalies(endpoints: list[dict[str, Any]], spec: dict[str, Any]) -> list[dict[str, Any]]:
    """Detect inconsistencies, duplicate IDs, missing schemas, and undocumented parameters."""
    anomalies: list[dict[str, Any]] = []

    # 1. Duplicate operation IDs
    op_id_tracker: dict[str, list[str]] = {}
    for ep in endpoints:
        op_id = ep.get("operation_id")
        if op_id:
            op_id_tracker.setdefault(op_id, []).append(f"{ep['method']} {ep['path']}")

    for op_id, occurrences in op_id_tracker.items():
        if len(occurrences) > 1:
            anomalies.append({
                "category": "specification_consistency",
                "severity": "MEDIUM",
                "title": "Duplicate operationId detected",
                "detail": f"operationId '{op_id}' is declared on multiple operations: {', '.join(occurrences)}.",
                "path": occurrences[0].split(" ")[1],
                "method": occurrences[0].split(" ")[0]
            })

    # 2. Parameter inconsistencies & route template mismatches
    param_types_by_name: dict[str, set[str]] = {}
    for ep in endpoints:
        path = ep["path"]
        method = ep["method"]
        declared_path_params = {p["name"] for p in ep["parameters"] if p.get("in") == "path"}

        # Extract {param} placeholders from path
        import re
        template_params = set(re.findall(r"\{([a-zA-Z0-9_]+)\}", path))

        missing_in_spec = template_params - declared_path_params
        if missing_in_spec:
            anomalies.append({
                "category": "specification_consistency",
                "severity": "HIGH",
                "title": "Undocumented path parameter",
                "detail": f"Path '{path}' uses placeholder(s) {missing_in_spec} with no corresponding 'in: path' parameter declaration in {method}.",
                "path": path,
                "method": method
            })

        extra_in_spec = declared_path_params - template_params
        if extra_in_spec:
            anomalies.append({
                "category": "specification_consistency",
                "severity": "MEDIUM",
                "title": "Orphaned path parameter declaration",
                "detail": f"{method} {path} declares path parameter(s) {extra_in_spec} which are absent from the path template.",
                "path": path,
                "method": method
            })

        for p in ep["parameters"]:
            ptype = p.get("schema", {}).get("type", "unknown")
            if ptype != "unknown":
                param_types_by_name.setdefault(p["name"], set()).add(ptype)

        # 3. Missing request body schema for mutating methods
        if method in {"POST", "PUT", "PATCH"} and not ep.get("request_schema"):
            anomalies.append({
                "category": "specification_completeness",
                "severity": "LOW",
                "title": "Missing request body definition",
                "detail": f"{method} {path} is a state-mutating operation but documents no request body schema.",
                "path": path,
                "method": method
            })

        # 4. Missing response schema
        if not ep.get("response_schemas"):
            anomalies.append({
                "category": "specification_completeness",
                "severity": "MEDIUM",
                "title": "Missing response definition",
                "detail": f"{method} {path} provides no response schema definitions.",
                "path": path,
                "method": method
            })

    # Inconsistent parameter definitions across routes
    for name, types in param_types_by_name.items():
        if len(types) > 1:
            anomalies.append({
                "category": "specification_consistency",
                "severity": "LOW",
                "title": "Inconsistent parameter type across routes",
                "detail": f"Parameter '{name}' is defined with conflicting data types ({', '.join(types)}) across different operations.",
                "path": "",
                "method": ""
            })

    return anomalies


def discover_api(spec_or_path: dict[str, Any] | str, source_name: str = "") -> dict[str, Any]:
    """Execute complete API discovery on an OpenAPI specification."""
    if isinstance(spec_or_path, (str, Path)):
        path = Path(spec_or_path)
        if not path.is_file():
            raise ValueError(f"Specification file not found: {spec_or_path}")
        try:
            spec = json.loads(path.read_text(encoding="utf-8"))
        except Exception as error:
            raise ValueError(f"Cannot parse JSON from {spec_or_path}: {error}") from error
        source_name = source_name or str(path.name)
    else:
        spec = spec_or_path

    if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
        raise ValueError("Provided document is not a valid OpenAPI specification with 'paths'")

    endpoints = extract_endpoints(spec, source_spec=source_name)
    anomalies = detect_discovery_anomalies(endpoints, spec)

    methods_count: dict[str, int] = {}
    tags_count: dict[str, int] = {}
    auth_protected = 0

    for ep in endpoints:
        methods_count[ep["method"]] = methods_count.get(ep["method"], 0) + 1
        if ep.get("security"):
            auth_protected += 1
        for tag in ep.get("tags", []):
            tags_count[tag] = tags_count.get(tag, 0) + 1

    return {
        "title": spec.get("info", {}).get("title", "API Specification"),
        "version": spec.get("info", {}).get("version", "1.0.0"),
        "total_endpoints": len(endpoints),
        "total_paths": len(spec.get("paths", {})),
        "endpoints": endpoints,
        "anomalies": anomalies,
        "statistics": {
            "by_method": methods_count,
            "by_tag": tags_count,
            "authenticated_endpoints": auth_protected,
            "unauthenticated_endpoints": len(endpoints) - auth_protected,
            "total_anomalies": len(anomalies)
        }
    }
