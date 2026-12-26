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


def finding(category: str, severity: str, title: str, detail: str, path: str = "") -> dict[str, str]:
    return {"category": category, "severity": severity, "title": title, "detail": detail, "path": path}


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
            new_operation = new_paths[route].get(method)
            if not new_operation:
                findings.append(finding("contract", "HIGH", "HTTP method removed", f"{method.upper()} {route} was removed.", route))
                continue
            old_parameters = {(p.get("name"), p.get("in")): p for p in old_operation.get("parameters", [])}
            for parameter in new_operation.get("parameters", []):
                key = (parameter.get("name"), parameter.get("in"))
                if parameter.get("required") and key not in old_parameters:
                    findings.append(finding("contract", "HIGH", "Required parameter added", f"{parameter.get('name')} is now required on {method.upper()} {route}.", route))
            _compare_schema(_response_schema(old_operation), _response_schema(new_operation), route, findings)
            if set(old_operation.get("responses", {})) - set(new_operation.get("responses", {})):
                findings.append(finding("contract", "MEDIUM", "Response status code removed", f"A response status for {method.upper()} {route} was removed.", route))
    return findings


def _response_schema(operation: dict[str, Any]) -> dict[str, Any]:
    response = operation.get("responses", {}).get("200") or operation.get("responses", {}).get("201") or {}
    return response.get("content", {}).get("application/json", {}).get("schema", {})


def _compare_schema(old: dict[str, Any], new: dict[str, Any], route: str, out: list[dict[str, str]]) -> None:
    old_props, new_props = old.get("properties", {}), new.get("properties", {})
    for name, old_field in old_props.items():
        new_field = new_props.get(name)
        if not new_field:
            out.append(finding("contract", "HIGH", "Response field removed", f"Response field '{name}' was removed from {route}.", route))
        elif old_field.get("type") != new_field.get("type"):
            out.append(finding("contract", "HIGH", "Data type changed", f"Response field '{name}' changed from {old_field.get('type')} to {new_field.get('type')}.", route))
    if old.get("type") != new.get("type") and old.get("type") and new.get("type"):
        out.append(finding("contract", "HIGH", "Response structure changed", f"Response structure changed on {route}.", route))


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


def source_consumers(source_dir: str, changed_routes: set[str]) -> list[dict[str, str]]:
    root = Path(source_dir)
    if not root.is_dir():
        return []
    consumers: list[dict[str, str]] = []
    files = list(root.rglob("*.ts")) + list(root.rglob("*.tsx")) + list(root.rglob("*.js")) + list(root.rglob("*.jsx"))
    for file in files:
        text = file.read_text(encoding="utf-8", errors="ignore")
        lines = text.splitlines()
        for line_number, line in enumerate(lines, 1):
            # Matches fetch, axios, api/client wrappers, and template literals
            match = re.search(
                r"(?:fetch|axios(?:\.(?:get|post|put|patch|delete))?|(?:api|client|http|request)\.(?:get|post|put|patch|delete))\s*\(?\s*[`\"']([^`\"'\$\?]+)",
                line,
                re.I
            )
            if not match:
                # Check for template literals like `/users/${id}`
                match = re.search(r"[`\"'](/[^`\"'\?]+)", line)

            if match:
                matched_route = match.group(1)
                for route in changed_routes:
                    clean_route = re.sub(r"/\{[^}]+\}", "", route)
                    if route in matched_route or (clean_route and clean_route in matched_route):
                        # Detect property access in current and following 3 lines
                        property_access = ""
                        lookahead = " ".join(lines[line_number - 1:min(len(lines), line_number + 3)])
                        prop_match = re.search(r"(?:\.([a-zA-Z0-9_]+)|\[['\"]([a-zA-Z0-9_]+)['\"]\])", lookahead)
                        if prop_match:
                            property_access = prop_match.group(1) or prop_match.group(2) or ""

                        confidence = "HIGH" if route == matched_route else "MEDIUM"
                        consumers.append({
                            "file": str(file),
                            "line": str(line_number),
                            "route": matched_route,
                            "evidence": line.strip(),
                            "confidence": confidence,
                            "affected_property": property_access
                        })
                        break
    return consumers


