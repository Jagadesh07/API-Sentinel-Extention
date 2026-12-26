"""Small, deterministic analyzers for the API-Sentinel prototype."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any


def load_spec(path: str) -> dict[str, Any]:
    """Load an OpenAPI JSON document and raise a useful error for invalid input."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError(f"Cannot load OpenAPI JSON from {path}: {error}") from error
    if not isinstance(data, dict) or not isinstance(data.get("paths"), dict):
        raise ValueError(f"{path} is not an OpenAPI JSON document with paths")
    return data


def finding(category: str, severity: str, title: str, detail: str, path: str = "", method: str = "") -> dict[str, str]:
    item = {"category": category, "severity": severity, "title": title, "detail": detail, "path": path}
    if method:
        item["method"] = method
    return item


def _resolve_local_ref(spec: dict[str, Any], schema: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(schema, dict):
        return {}
    ref = schema.get("$ref")
    if isinstance(ref, str) and ref.startswith("#/"):
        node: Any = spec
        for part in ref.lstrip("#/").split("/"):
            if isinstance(node, dict) and part in node:
                node = node[part]
            else:
                return {}
        return _resolve_local_ref(spec, node) if isinstance(node, dict) else {}
    return schema


def contract_findings(old: dict[str, Any], new: dict[str, Any]) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    old_paths, new_paths = old.get("paths", {}), new.get("paths", {})
    for route, old_item in old_paths.items():
        if route not in new_paths:
            findings.append(finding("contract", "HIGH", "Endpoint removed", f"{route} no longer exists.", route))
            continue
        for method, old_operation in old_item.items():
            if method not in {"get", "post", "put", "patch", "delete"}:
                continue
            upper = method.upper()
            new_operation = new_paths[route].get(method)
            if not new_operation:
                findings.append(finding("contract", "HIGH", "HTTP method removed", f"{upper} {route} was removed.", route, upper))
                continue
            old_parameters = {(p.get("name"), p.get("in")): p for p in old_operation.get("parameters", [])}
            for parameter in new_operation.get("parameters", []):
                key = (parameter.get("name"), parameter.get("in"))
                if parameter.get("required") and key not in old_parameters:
                    findings.append(finding("contract", "HIGH", "Required parameter added", f"{parameter.get('name')} is now required on {upper} {route}.", route, upper))
                elif key in old_parameters:
                    old_t = _resolve_local_ref(old, old_parameters[key].get("schema", {})).get("type")
                    new_t = _resolve_local_ref(new, parameter.get("schema", {})).get("type")
                    if old_t and new_t and old_t != new_t:
                        findings.append(finding("contract", "HIGH", "Parameter type changed", f"Parameter '{key[0]}' on {upper} {route} changed from {old_t} to {new_t}.", route, upper))
            _compare_schema(_response_schema(old_operation, old), _response_schema(new_operation, new), route, findings, upper)
            if set(old_operation.get("responses", {})) - set(new_operation.get("responses", {})):
                findings.append(finding("contract", "MEDIUM", "Response status code removed", f"A response status for {upper} {route} was removed.", route, upper))
    return findings


def _response_schema(operation: dict[str, Any], spec: dict[str, Any] | None = None) -> dict[str, Any]:
    response = operation.get("responses", {}).get("200") or operation.get("responses", {}).get("201") or {}
    schema = response.get("content", {}).get("application/json", {}).get("schema", {})
    return _resolve_local_ref(spec, schema) if spec is not None else schema


def _compare_schema(old: dict[str, Any], new: dict[str, Any], route: str, out: list[dict[str, str]], method: str = "") -> None:
    old_props, new_props = old.get("properties", {}), new.get("properties", {})
    for name, old_field in old_props.items():
        new_field = new_props.get(name)
        if not new_field:
            out.append(finding("contract", "HIGH", "Response field removed", f"Response field '{name}' was removed from {route}.", route, method))
        elif old_field.get("type") != new_field.get("type"):
            out.append(finding("contract", "HIGH", "Data type changed", f"Response field '{name}' changed from {old_field.get('type')} to {new_field.get('type')}.", route, method))
    if old.get("type") != new.get("type") and old.get("type") and new.get("type"):
        out.append(finding("contract", "HIGH", "Response structure changed", f"Response structure changed on {route}.", route, method))


def security_findings(spec: dict[str, Any]) -> list[dict[str, str]]:
    results: list[dict[str, str]] = []
    if not spec.get("components", {}).get("securitySchemes"):
        results.append(finding("security", "HIGH", "Missing authentication scheme", "No reusable OpenAPI security scheme is declared."))
    for route, item in spec.get("paths", {}).items():
        for method, operation in item.items():
            if method not in {"get", "post", "put", "patch", "delete"}:
                continue
            if not operation.get("security") and not spec.get("security"):
                results.append(finding("security", "MEDIUM", "Missing authorization requirement", f"{method.upper()} {route} has no declared security requirement.", route))
            request = operation.get("requestBody", {}).get("content", {}).get("application/json", {}).get("schema", {})
            if request and not request.get("required"):
                results.append(finding("security", "LOW", "Possible missing request validation", f"Request body on {method.upper()} {route} is not marked required.", route))
            for name in _response_schema(operation).get("properties", {}):
                if re.search(r"password|secret|token|ssn|credit", name, re.I):
                    results.append(finding("security", "HIGH", "Potential sensitive-data exposure", f"Response on {method.upper()} {route} contains '{name}'.", route))
    return results


_IGNORED_RESPONSE_PROPS = {
    "json", "text", "blob", "arrayBuffer", "formData", "clone",
    "ok", "status", "statusText", "headers", "body", "bodyUsed",
    "redirected", "type", "url", "then", "catch", "finally",
    "get", "post", "put", "patch", "delete", "head", "options",
}


def _routes_match(consumer_route: str, spec_route: str) -> bool:
    """Match a discovered frontend route (including template literals) to an OpenAPI path."""
    norm_consumer = re.sub(r"\$\{[^}]+\}", "{param}", consumer_route).rstrip("/") or "/"
    norm_spec = spec_route.rstrip("/") or "/"
    if norm_consumer == norm_spec:
        return True
    c_parts = norm_consumer.strip("/").split("/")
    s_parts = norm_spec.strip("/").split("/")
    if len(c_parts) != len(s_parts):
        return False
    for cp, sp in zip(c_parts, s_parts):
        if cp == sp:
            continue
        if (cp.startswith("{") and cp.endswith("}")) and (sp.startswith("{") and sp.endswith("}")):
            continue
        return False
    return True


def _extract_response_property(lookahead: str) -> str:
    """Find the first likely JSON payload property, skipping Fetch/Axios response helpers."""
    for prop_match in re.finditer(r"(?:\.([a-zA-Z0-9_]+)|\[['\"]([a-zA-Z0-9_]+)['\"]\])", lookahead):
        candidate = prop_match.group(1) or prop_match.group(2) or ""
        if candidate and candidate not in _IGNORED_RESPONSE_PROPS:
            return candidate
    return ""


def _infer_http_method(lookahead: str) -> str:
    client_match = re.search(r"\b(?:axios|api|client|http|request)\.(get|post|put|patch|delete)\b", lookahead, re.I)
    if client_match:
        return client_match.group(1).upper()
    opt_match = re.search(r"\bmethod\s*:\s*['\"](GET|POST|PUT|PATCH|DELETE)['\"]", lookahead, re.I)
    if opt_match:
        return opt_match.group(1).upper()
    return "GET"


def source_consumers(
    source_dir: str,
    changed_routes: set[str],
    *,
    removed_fields_by_route: dict[str, set[str]] | None = None,
    route_methods: dict[str, set[str]] | None = None,
) -> list[dict[str, str]]:
    root = Path(source_dir)
    if not root.is_dir():
        return []
    consumers: list[dict[str, str]] = []
    files = list(root.rglob("*.ts")) + list(root.rglob("*.tsx")) + list(root.rglob("*.js")) + list(root.rglob("*.jsx"))
    for file in files:
        text = file.read_text(encoding="utf-8", errors="ignore")
        lines = text.splitlines()
        for line_number, line in enumerate(lines, 1):
            # Matches fetch, axios, api/client wrappers, and template literals (preserving ${param})
            match = re.search(
                r"(?:fetch|axios(?:\.(?:get|post|put|patch|delete))?|(?:api|client|http|request)\.(?:get|post|put|patch|delete))\s*\(?\s*[`\"'](/[^`\"'\?]+)",
                line,
                re.I
            )
            if not match:
                match = re.search(r"[`\"'](/[^`\"'\?]+)", line)

            if match:
                raw_route = match.group(1)
                for route in changed_routes:
                    if _routes_match(raw_route, route):
                        lookahead = " ".join(lines[line_number - 1:min(len(lines), line_number + 3)])
                        method = _infer_http_method(lookahead)
                        if route_methods and route in route_methods and route_methods[route] and method not in route_methods[route]:
                            continue
                        property_access = _extract_response_property(lookahead)
                        property_status = ""
                        if property_access and removed_fields_by_route is not None:
                            removed = removed_fields_by_route.get(route, set())
                            property_status = "removed" if property_access in removed else "retained"
                        exact_literal = raw_route.rstrip("/") == route.rstrip("/")
                        confidence = "HIGH" if exact_literal else "MEDIUM"
                        consumers.append({
                            "file": str(file),
                            "line": str(line_number),
                            "method": method,
                            "route": route,
                            "evidence": line.strip(),
                            "confidence": confidence,
                            "affected_property": property_access,
                            "property_status": property_status,
                        })
                        break
    return consumers


