"""Vulnerability Correlation and Explainable Risk Scoring Engine.

Combines specification weaknesses, contract drift, runtime anomalies,
and frontend consumer evidence into unified, deduplicated findings
with transparent, rule-based risk scoring and remediation guidance.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from typing import Any


def correlate_all_findings(
    spec_findings: list[dict[str, Any]],
    drift_changes: list[dict[str, Any]],
    runtime_mismatches: list[dict[str, Any]],
    fuzzing_anomalies: list[dict[str, Any]],
    consumers: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Deduplicate and correlate findings across static, runtime, and consumer sources."""
    now_iso = datetime.now(timezone.utc).isoformat()
    correlated_map: dict[str, dict[str, Any]] = {}

    def get_key(endpoint: str, method: str, core_category: str) -> str:
        clean_ep = (endpoint or "*").strip().lower()
        clean_m = (method or "*").strip().upper()
        return f"{clean_m}:{clean_ep}:{core_category}"

    # 1. Process Specification Findings
    for sf in spec_findings:
        ep = sf.get("endpoint", "*")
        method = sf.get("method", "*")
        cat = sf.get("category", "specification_security")
        key = get_key(ep, method, cat)

        sf_title = sf.get("title")
        f_id = f"VULN-{hashlib.md5(f'{key}:{sf_title}'.encode()).hexdigest()[:8]}"
        correlated_map[key] = {
            "id": f_id,
            "category": cat,
            "title": sf.get("title", ""),
            "description": sf.get("description", ""),
            "endpoint": ep,
            "method": method,
            "severity": sf.get("severity", "MEDIUM"),
            "confidence": sf.get("confidence", "HIGH"),
            "evidence": [{"source": "specification_analysis", "detail": sf.get("description", "")}],
            "remediation": sf.get("remediation", ""),
            "sources": ["specification"],
            "timestamp": now_iso,
            "has_runtime_confirmation": False,
            "has_frontend_impact": False,
            "risk_factors": ["Declared in OpenAPI specification"]
        }

    # 2. Correlate Runtime Mismatches
    for rm in runtime_mismatches:
        ep = rm.get("endpoint", "")
        method = rm.get("method", "")
        cat = "runtime_security_vulnerability" if "security" in rm.get("category", "") else "specification_runtime_drift"
        key = get_key(ep, method, cat)

        if key in correlated_map:
            correlated_map[key]["has_runtime_confirmation"] = True
            correlated_map[key]["sources"].append("runtime_validation")
            correlated_map[key]["evidence"].append({
                "source": "runtime_reconciliation",
                "subtype": rm.get("subtype"),
                "detail": rm.get("observed_behavior")
            })
            correlated_map[key]["risk_factors"].append(f"Runtime confirmed: {rm.get('title')}")
        else:
            # Check if there's a matching spec security key for this endpoint
            spec_key = get_key(ep, method, "specification_security")
            if spec_key in correlated_map:
                correlated_map[spec_key]["has_runtime_confirmation"] = True
                correlated_map[spec_key]["sources"].append("runtime_validation")
                correlated_map[spec_key]["evidence"].append({
                    "source": "runtime_reconciliation",
                    "subtype": rm.get("subtype"),
                    "detail": rm.get("observed_behavior")
                })
                correlated_map[spec_key]["risk_factors"].append(f"Runtime confirmed: {rm.get('title')}")
            else:
                rm_title = rm.get("title")
                f_id = f"VULN-{hashlib.md5(f'{key}:{rm_title}'.encode()).hexdigest()[:8]}"
                correlated_map[key] = {
                    "id": f_id,
                    "category": cat,
                    "title": rm.get("title", ""),
                    "description": rm.get("observed_behavior", ""),
                    "endpoint": ep,
                    "method": method,
                    "severity": rm.get("severity", "MEDIUM"),
                    "confidence": rm.get("confidence", "HIGH"),
                    "evidence": [{"source": "runtime_reconciliation", "detail": rm.get("observed_behavior")}],
                    "remediation": rm.get("remediation", ""),
                    "sources": ["runtime_validation"],
                    "timestamp": now_iso,
                    "has_runtime_confirmation": True,
                    "has_frontend_impact": False,
                    "risk_factors": ["Observed during runtime execution"]
                }

    # 3. Correlate Contract Drift Findings
    for df in drift_changes:
        ep = df.get("endpoint", "")
        classification = df.get("classification", "NON_BREAKING")
        df_title = df.get("title") or ""
        df_detail = df.get("detail") or ""
        # Deduplicate identical mutations while preserving distinct drift findings on the same endpoint
        key = get_key(ep, "*", f"contract_drift:{df_title}:{hashlib.md5(df_detail.encode()).hexdigest()[:6]}")
        f_id = f"VULN-{hashlib.md5(f'{key}:{df_title}'.encode()).hexdigest()[:8]}"
        matching_consumers = df.get("consumers", [])

        entry = {
            "id": f_id,
            "category": "contract_drift",
            "title": f"API Contract Drift ({classification}): {df.get('title')}",
            "description": df.get("detail", ""),
            "endpoint": ep,
            "method": "*",
            "severity": df.get("severity", "MEDIUM"),
            "confidence": "HIGH",
            "evidence": [{"source": "contract_drift", "classification": classification, "detail": df.get("detail")}],
            "remediation": "Update client implementations or deprecate route safely via versioning.",
            "sources": ["contract_drift"],
            "timestamp": now_iso,
            "has_runtime_confirmation": False,
            "has_frontend_impact": len(matching_consumers) > 0,
            "risk_factors": [f"Contract mutation: {classification}"]
        }
        if matching_consumers:
            entry["risk_factors"].append(f"{len(matching_consumers)} frontend consumer(s) affected")
            for c in matching_consumers:
                entry["evidence"].append({"source": "frontend_consumer", "file": c.get("file"), "line": c.get("line")})

        correlated_map[key] = entry

    # 4. Correlate Frontend Consumers with any existing findings on the same endpoint
    for c in consumers:
        route = c.get("route", "")
        for key, entry in correlated_map.items():
            if entry["endpoint"] and entry["endpoint"] == route:
                entry["has_frontend_impact"] = True
                if "frontend_consumer" not in entry["sources"]:
                    entry["sources"].append("frontend_consumer")
                entry["evidence"].append({
                    "source": "frontend_consumer",
                    "file": c.get("file"),
                    "line": c.get("line"),
                    "evidence": c.get("evidence"),
                    "confidence": c.get("confidence", "HIGH")
                })
                entry["risk_factors"].append(f"Direct frontend caller at {c.get('file')}:{c.get('line')}")

    # 5. Transparent Rule-Based Risk Scoring Calculation
    findings_list = list(correlated_map.values())
    for item in findings_list:
        base_sev = item.get("severity", "MEDIUM")
        has_runtime = item.get("has_runtime_confirmation", False)
        has_frontend = item.get("has_frontend_impact", False)
        is_breaking = "BREAKING" in item.get("title", "") or "contract_drift" in item.get("category", "")

        # Scoring Logic:
        # HIGH: Confirmed runtime vulnerability, or breaking drift affecting frontend, or critical sensitive exposure
        if has_runtime and base_sev in {"HIGH", "MEDIUM"}:
            final_sev = "HIGH"
            explanation = "HIGH because runtime testing actively confirmed the security weakness or failure."
        elif is_breaking and has_frontend:
            final_sev = "HIGH"
            explanation = "HIGH because breaking contract drift directly impacts discovered frontend consumer code."
        elif item.get("category") == "sensitive_data_exposure":
            final_sev = "HIGH"
            explanation = "HIGH because sensitive credential/PII pattern was identified in response definition."
        elif has_frontend and base_sev == "HIGH":
            final_sev = "HIGH"
            explanation = "HIGH because high-severity issue is exposed to active frontend consumers."
        elif base_sev == "HIGH":
            final_sev = "HIGH"
            explanation = "HIGH based on critical specification-level security misconfiguration."
        elif base_sev == "MEDIUM":
            final_sev = "MEDIUM"
            explanation = "MEDIUM because finding represents a notable weakness without verified critical runtime exploitability."
        else:
            final_sev = "LOW"
            explanation = "LOW informational or defensive hygiene recommendation."

        item["severity"] = final_sev
        item["risk_explanation"] = explanation

    # Sort findings by severity: HIGH first, then MEDIUM, then LOW
    severity_order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    findings_list.sort(key=lambda x: severity_order.get(x.get("severity", "LOW"), 3))

    return findings_list
