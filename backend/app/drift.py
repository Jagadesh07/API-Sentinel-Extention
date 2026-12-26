"""Version-Aware API Contract Drift Monitoring Engine.

Extends standard diffing by categorizing changes into BREAKING, POTENTIALLY_BREAKING,
NON_BREAKING, and SECURITY_RELEVANT classifications, and mapping them to frontend consumers.
"""
from __future__ import annotations

import re
from typing import Any
from .analyzers import contract_findings, security_findings, source_consumers


def analyze_version_drift(
    old_spec: dict[str, Any],
    new_spec: dict[str, Any],
    source_dir: str = "",
    old_version: str = "v1",
    new_version: str = "v2"
) -> dict[str, Any]:
    """Execute version-aware drift analysis and classify all changes."""
    raw_contract_findings = contract_findings(old_spec, new_spec)
    new_security_findings = security_findings(new_spec)

    changed_routes = {f["path"] for f in raw_contract_findings if f.get("path")}
    removed_fields_by_route: dict[str, set[str]] = {}
    route_methods: dict[str, set[str]] = {}
    for f in raw_contract_findings:
        ep = f.get("path", "")
        if not ep:
            continue
        if f.get("method"):
            route_methods.setdefault(ep, set()).add(f["method"])
        if f.get("title") == "Response field removed":
            m = re.search(r"Response field '([^']+)'", f.get("detail", ""))
            if m:
                removed_fields_by_route.setdefault(ep, set()).add(m.group(1))
    consumers = (
        source_consumers(
            source_dir,
            changed_routes,
            removed_fields_by_route=removed_fields_by_route,
            route_methods=route_methods,
        )
        if source_dir
        else []
    )

    classified_changes: list[dict[str, Any]] = []

    for f in raw_contract_findings:
        title = f.get("title", "")
        path = f.get("path", "")
        detail = f.get("detail", "")

        # Default classification
        classification = "BREAKING"
        if title in {"Endpoint removed", "HTTP method removed", "Required parameter added", "Parameter type changed", "Response field removed", "Data type changed"}:
            classification = "BREAKING"
        elif title in {"Response status code removed", "Response structure changed"}:
            classification = "POTENTIALLY_BREAKING"
        else:
            classification = "NON_BREAKING"

        # Check if consumer is affected
        matching_consumers = [c for c in consumers if c.get("route") and c["route"] == path]

        classified_changes.append({
            "category": "contract_drift",
            "classification": classification,
            "severity": "HIGH" if (classification == "BREAKING" and matching_consumers) else f.get("severity", "MEDIUM"),
            "title": title,
            "detail": detail,
            "endpoint": path,
            "affected_consumers_count": len(matching_consumers),
            "consumers": matching_consumers
        })

    # Detect endpoint additions (Non-breaking)
    old_paths = set(old_spec.get("paths", {}).keys())
    new_paths = set(new_spec.get("paths", {}).keys())
    added_paths = new_paths - old_paths
    for p in added_paths:
        classified_changes.append({
            "category": "contract_evolution",
            "classification": "NON_BREAKING",
            "severity": "LOW",
            "title": "New endpoint added",
            "detail": f"Route '{p}' was introduced in {new_version}.",
            "endpoint": p,
            "affected_consumers_count": 0,
            "consumers": []
        })

    # Add security-relevant specification diffs
    for sf in new_security_findings:
        classified_changes.append({
            "category": "security_evolution",
            "classification": "SECURITY_RELEVANT",
            "severity": sf.get("severity", "MEDIUM"),
            "title": sf.get("title", ""),
            "detail": sf.get("detail", ""),
            "endpoint": sf.get("path", "*"),
            "affected_consumers_count": 0,
            "consumers": []
        })

    counts = {
        "BREAKING": sum(1 for c in classified_changes if c["classification"] == "BREAKING"),
        "POTENTIALLY_BREAKING": sum(1 for c in classified_changes if c["classification"] == "POTENTIALLY_BREAKING"),
        "NON_BREAKING": sum(1 for c in classified_changes if c["classification"] == "NON_BREAKING"),
        "SECURITY_RELEVANT": sum(1 for c in classified_changes if c["classification"] == "SECURITY_RELEVANT"),
    }

    return {
        "old_version": old_version,
        "new_version": new_version,
        "summary": {
            "total_changes": len(classified_changes),
            "counts_by_classification": counts,
            "affected_consumers": len(consumers)
        },
        "changes": classified_changes,
        "consumers": consumers
    }
