"""Safe Bounded API Fuzzing and Runtime Execution Engine.

Executes controlled, non-destructive test cases against explicitly authorized targets
(localhost, 127.0.0.1, or allowlisted endpoints). Enforces strict timeouts,
rate limits, concurrency caps, dry-run mode, and secret sanitization.
"""
from __future__ import annotations

import asyncio
import copy
import re
import time
from typing import Any, Optional
import httpx

from .discovery import is_target_allowed

MAX_ALLOWED_REQUESTS = 200
DEFAULT_TIMEOUT_SECONDS = 5.0
DEFAULT_CONCURRENCY = 2
DEFAULT_DELAY_SECONDS = 0.05

SECRET_HEADER_PATTERN = re.compile(r"(?i)\b(authorization|cookie|set-cookie|x-api-key|proxy-authorization)\b")
SECRET_BODY_PATTERN = re.compile(r"(?i)\b(password|secret|token|api_?key|access_?token)\b")


def sanitize_headers(headers: dict[str, Any]) -> dict[str, str]:
    """Mask sensitive authorization headers and cookies."""
    sanitized = {}
    for k, v in headers.items():
        if SECRET_HEADER_PATTERN.search(k):
            sanitized[k] = "Bearer ••••••••" if "bearer" in str(v).lower() else "••••••••"
        else:
            sanitized[k] = str(v)
    return sanitized


def sanitize_payload(payload: Any) -> Any:
    """Mask passwords and secret values in request/response bodies."""
    if isinstance(payload, dict):
        sanitized = {}
        for k, v in payload.items():
            if SECRET_BODY_PATTERN.search(k) and isinstance(v, str):
                sanitized[k] = f"{v[:2]}••••••••" if len(v) > 4 else "••••••••"
            else:
                sanitized[k] = sanitize_payload(v)
        return sanitized
    if isinstance(payload, list):
        return [sanitize_payload(item) for item in payload]
    return payload


async def execute_safe_test_case(
    client: httpx.AsyncClient,
    base_url: str,
    test_case: dict[str, Any],
    custom_headers: Optional[dict[str, str]] = None
) -> dict[str, Any]:
    """Execute a single test case safely and record sanitized observation metrics."""
    endpoint_path = test_case["endpoint"]
    method = test_case["method"]
    category = test_case.get("category", "")
    tc_val = test_case.get("value")

    # Substitute path parameters if baseline dict is provided
    rendered_path = endpoint_path
    query_params: dict[str, Any] = {}
    headers: dict[str, str] = {
        "User-Agent": "API-Sentinel-Fuzzer/1.0",
        "Accept": "application/json"
    }
    if custom_headers:
        headers.update(custom_headers)

    body_payload: Any = None

    if category == "BASELINE_VALID" and isinstance(tc_val, dict):
        for pk, pv in tc_val.get("path_params", {}).items():
            rendered_path = rendered_path.replace(f"{{{pk}}}", str(pv))
        query_params = tc_val.get("query_params", {})
        body_payload = tc_val.get("body")
    else:
        # Fallback substitution for path placeholders
        import re
        rendered_path = re.sub(r"\{[a-zA-Z0-9_]+\}", "1", rendered_path)

        ploc = test_case.get("location")
        param_name = test_case.get("parameter")
        if ploc == "query" and param_name:
            query_params[param_name] = tc_val
        elif ploc == "body":
            body_payload = tc_val
        elif ploc == "header" and param_name:
            headers[param_name] = str(tc_val)

    url = f"{base_url.rstrip('/')}/{rendered_path.lstrip('/')}"

    req_start = time.perf_counter()
    observation: dict[str, Any] = {
        "test_case_id": test_case["id"],
        "endpoint": endpoint_path,
        "method": method,
        "category": category,
        "url": url,
        "request": {
            "method": method,
            "url": url,
            "headers": sanitize_headers(headers),
            "body": sanitize_payload(body_payload)
        },
        "response": None,
        "elapsed_ms": 0.0,
        "anomaly": None
    }

    try:
        kwargs: dict[str, Any] = {
            "params": query_params,
            "headers": headers,
            "timeout": DEFAULT_TIMEOUT_SECONDS
        }
        if method in {"POST", "PUT", "PATCH", "DELETE"} and body_payload is not None:
            if isinstance(body_payload, str) and category == "MALFORMED_JSON":
                kwargs["content"] = body_payload
                headers["Content-Type"] = "application/json"
            else:
                kwargs["json"] = body_payload

        response = await client.request(method, url, **kwargs)
        elapsed = (time.perf_counter() - req_start) * 1000

        # Try parsing JSON safely
        resp_json = None
        try:
            resp_json = response.json()
        except Exception:
            resp_json = response.text[:200]

        observation["elapsed_ms"] = round(elapsed, 2)
        observation["response"] = {
            "status_code": response.status_code,
            "headers": sanitize_headers(dict(response.headers)),
            "body": sanitize_payload(resp_json)
        }

        # Anomaly Detection
        if response.status_code >= 500:
            observation["anomaly"] = {
                "type": "SERVER_ERROR_CRASH",
                "severity": "HIGH",
                "detail": f"Server returned HTTP {response.status_code} on {category} test case, indicating unhandled exception or crash."
            }
        elif category in {"SAFE_INJECTION_PROBE", "MALFORMED_JSON"} and response.status_code < 400:
            observation["anomaly"] = {
                "type": "VALIDATION_BYPASS",
                "severity": "HIGH",
                "detail": f"Server accepted {category} with HTTP {response.status_code} without validation rejection."
            }
        elif category == "UNEXPECTED_PROPERTY" and response.status_code == 200:
            observation["anomaly"] = {
                "type": "POTENTIAL_MASS_ASSIGNMENT",
                "severity": "MEDIUM",
                "detail": "Server accepted unexpected privilege properties with HTTP 200."
            }

    except httpx.TimeoutException:
        observation["elapsed_ms"] = round((time.perf_counter() - req_start) * 1000, 2)
        observation["anomaly"] = {
            "type": "REQUEST_TIMEOUT",
            "severity": "MEDIUM",
            "detail": f"Request timed out after {DEFAULT_TIMEOUT_SECONDS}s."
        }
    except Exception as error:
        observation["elapsed_ms"] = round((time.perf_counter() - req_start) * 1000, 2)
        observation["anomaly"] = {
            "type": "CONNECTION_ERROR",
            "severity": "LOW",
            "detail": f"Connection failed: {str(error)}"
        }

    return observation


async def run_fuzzing_suite(
    target_base_url: str,
    test_cases: list[dict[str, Any]],
    allowed_targets: Optional[list[str]] = None,
    max_requests: int = 50,
    concurrency: int = DEFAULT_CONCURRENCY,
    dry_run: bool = False,
    cancellation_event: Optional[asyncio.Event] = None
) -> dict[str, Any]:
    """Execute bounded fuzzing suite against an explicitly authorized target."""
    allowed, reason = is_target_allowed(target_base_url, allowed_targets)
    if not allowed:
        raise PermissionError(f"Target authorization rejected: {reason}. Only localhost or allowlisted hosts are permitted.")

    bound_requests = min(max_requests, len(test_cases), MAX_ALLOWED_REQUESTS)
    cases_to_run = test_cases[:bound_requests]

    # Dry-run mode: return structured test plan without making network requests
    if dry_run:
        plan = []
        for tc in cases_to_run:
            plan.append({
                "test_case_id": tc["id"],
                "endpoint": tc["endpoint"],
                "method": tc["method"],
                "category": tc["category"],
                "target_url": f"{target_base_url.rstrip('/')}/{tc['endpoint'].lstrip('/')}",
                "simulated": True,
                "sanitized_payload": sanitize_payload(tc.get("value"))
            })
        return {
            "status": "dry_run_complete",
            "target": target_base_url,
            "total_planned": len(plan),
            "plan": plan,
            "observations": [],
            "anomalies": []
        }

    semaphore = asyncio.Semaphore(concurrency)
    observations: list[dict[str, Any]] = []

    async with httpx.AsyncClient(follow_redirects=False, timeout=DEFAULT_TIMEOUT_SECONDS) as client:
        for tc in cases_to_run:
            if cancellation_event and cancellation_event.is_set():
                break

            async with semaphore:
                obs = await execute_safe_test_case(client, target_base_url, tc)
                observations.append(obs)
                await asyncio.sleep(DEFAULT_DELAY_SECONDS)

    anomalies = [o["anomaly"] for o in observations if o.get("anomaly")]

    return {
        "status": "completed",
        "target": target_base_url,
        "total_executed": len(observations),
        "anomalies_detected": len(anomalies),
        "observations": observations,
        "anomalies": anomalies
    }
