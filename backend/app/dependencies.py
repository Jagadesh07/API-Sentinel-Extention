"""API Operation Dependency and Stateful Sequence Generation Engine.

Discovers producer-consumer relationships between API operations (e.g. POST /users returns id ->
GET /users/{id} consumes id), constructs directed dependency graphs, and generates
stateful operational workflows (CRUD lifecycle, Auth-then-Access).
"""
from __future__ import annotations

import re
from typing import Any

ID_PATTERN = re.compile(r"(?i)\b([a-zA-Z0-9_]*id|uuid|key|token|reference)\b")
TOKEN_PATTERN = re.compile(r"(?i)\b(token|jwt|access_token|auth_token|session_id)\b")


def extract_schema_property_names(schema: dict[str, Any], prefix: str = "", depth: int = 0) -> list[str]:
    """Recursively extract flattened property names from a schema."""
    if depth > 4 or not isinstance(schema, dict):
        return []

    names: list[str] = []
    props = schema.get("properties", {})
    if isinstance(props, dict):
        for prop_name, prop_schema in props.items():
            full_name = f"{prefix}.{prop_name}" if prefix else prop_name
            names.append(full_name)
            if isinstance(prop_schema, dict) and prop_schema.get("type") == "object":
                names.extend(extract_schema_property_names(prop_schema, full_name, depth + 1))

    items = schema.get("items", {})
    if isinstance(items, dict):
        names.extend(extract_schema_property_names(items, prefix, depth + 1))

    return names


def detect_dependencies(endpoints: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Detect producer-consumer dependencies between endpoints to build a directed graph."""
    edges: list[dict[str, Any]] = []

    # Map producers: operations that return identifiable fields in 200/201 responses
    producers: list[dict[str, Any]] = []
    for ep in endpoints:
        method = ep["method"]
        path = ep["path"]
        op_id = ep.get("operation_id") or f"{method} {path}"

        for status_code, resp_info in ep.get("response_schemas", {}).items():
            if status_code in {"200", "201", "202"}:
                rschema = resp_info.get("schema", {})
                props = extract_schema_property_names(rschema)
                for prop in props:
                    producers.append({
                        "endpoint": path,
                        "method": method,
                        "operation_id": op_id,
                        "produced_value": prop,
                        "status_code": status_code
                    })

    # Match producers with consumers
    for consumer in endpoints:
        c_method = consumer["method"]
        c_path = consumer["path"]
        c_op_id = consumer.get("operation_id") or f"{c_method} {c_path}"

        # 1. Path parameters matching producer fields (e.g. /users/{id} matching id from POST /users)
        path_param_names = [p["name"] for p in consumer.get("parameters", []) if p.get("in") == "path"]
        for p_name in path_param_names:
            clean_name = p_name.lower().replace("_", "").replace("-", "")
            for prod in producers:
                # Avoid self-dependency on the exact same method
                if prod["endpoint"] == c_path and prod["method"] == c_method:
                    continue

                prod_prop = prod["produced_value"]
                clean_prod_prop = prod_prop.split(".")[-1].lower().replace("_", "").replace("-", "")

                confidence = 0.0
                reason = ""

                # High confidence: producer is a POST on resource root (e.g. POST /users -> GET /users/{id})
                base_c_path = re.sub(r"/\{[^}]+\}", "", c_path)
                if prod["method"] == "POST" and (prod["endpoint"] == base_c_path or prod["endpoint"].rstrip("/") == base_c_path.rstrip("/")):
                    if clean_name in clean_prod_prop or clean_prod_prop in clean_name:
                        confidence = 0.95
                        reason = f"POST {prod['endpoint']} creates resource and returns '{prod_prop}', consumed by {c_method} {c_path} in path parameter '{{{p_name}}}'."
                elif clean_name == clean_prod_prop:
                    confidence = 0.75
                    reason = f"Produced field '{prod_prop}' from {prod['method']} {prod['endpoint']} matches path parameter '{{{p_name}}}' on {c_method} {c_path}."

                if confidence > 0:
                    edge = {
                        "source_operation": f"{prod['method']} {prod['endpoint']}",
                        "target_operation": f"{c_method} {c_path}",
                        "source_op_id": prod["operation_id"],
                        "target_op_id": c_op_id,
                        "produced_value": prod_prop,
                        "consumed_parameter": p_name,
                        "parameter_location": "path",
                        "confidence_score": confidence,
                        "reason": reason
                    }
                    if not any(
                        e["source_operation"] == edge["source_operation"]
                        and e["target_operation"] == edge["target_operation"]
                        and e["consumed_parameter"] == edge["consumed_parameter"]
                        for e in edges
                    ):
                        edges.append(edge)

        # 2. Token / Authentication producers (e.g. POST /login returns token -> used as Bearer auth)
        for prod in producers:
            prod_prop = prod["produced_value"]
            if TOKEN_PATTERN.search(prod_prop) and prod["method"] == "POST":
                if consumer.get("security"):
                    edge = {
                        "source_operation": f"{prod['method']} {prod['endpoint']}",
                        "target_operation": f"{c_method} {c_path}",
                        "source_op_id": prod["operation_id"],
                        "target_op_id": c_op_id,
                        "produced_value": prod_prop,
                        "consumed_parameter": "Authorization",
                        "parameter_location": "header",
                        "confidence_score": 0.9,
                        "reason": f"Auth endpoint {prod['method']} {prod['endpoint']} produces '{prod_prop}' required by secured operation {c_method} {c_path}."
                    }
                    if not any(
                        e["source_operation"] == edge["source_operation"]
                        and e["target_operation"] == edge["target_operation"]
                        for e in edges
                    ):
                        edges.append(edge)

    return edges


def generate_stateful_sequences(
    endpoints: list[dict[str, Any]], dependencies: list[dict[str, Any]], max_depth: int = 5, max_sequences: int = 10
) -> list[dict[str, Any]]:
    """Build executable multi-step operational sequences (CRUD workflows, Auth-first flows)."""
    sequences: list[dict[str, Any]] = []

    # Identify primary resource groups by path (e.g. /users, /orders)
    resource_paths: dict[str, list[dict[str, Any]]] = {}
    for ep in endpoints:
        base_path = re.sub(r"/\{[^}]+\}", "", ep["path"]).rstrip("/")
        if base_path:
            resource_paths.setdefault(base_path, []).append(ep)

    auth_ops = [ep for ep in endpoints if ep["method"] == "POST" and any(k in ep["path"].lower() for k in ["login", "auth", "token", "session"])]

    for res_path, res_eps in resource_paths.items():
        if len(sequences) >= max_sequences:
            break

        post_op = next((e for e in res_eps if e["method"] == "POST" and e["path"] == res_path), None)
        get_all_op = next((e for e in res_eps if e["method"] == "GET" and e["path"] == res_path), None)
        get_id_op = next((e for e in res_eps if e["method"] == "GET" and "{" in e["path"]), None)
        put_op = next((e for e in res_eps if e["method"] in {"PUT", "PATCH"} and "{" in e["path"]), None)
        delete_op = next((e for e in res_eps if e["method"] == "DELETE" and "{" in e["path"]), None)

        # Standard CRUD sequence: Create -> Read List -> Read Detail -> Update -> Delete
        steps: list[dict[str, Any]] = []
        step_num = 1

        # Prepend auth step if available and endpoints are secured
        if auth_ops and any(e.get("security") for e in res_eps):
            a_op = auth_ops[0]
            steps.append({
                "step": step_num,
                "operation": f"{a_op['method']} {a_op['path']}",
                "action": "AUTHENTICATE",
                "bind_state": {"TOKEN": "token"},
                "description": f"Authenticate at {a_op['path']} to acquire session token"
            })
            step_num += 1

        if post_op:
            steps.append({
                "step": step_num,
                "operation": f"{post_op['method']} {post_op['path']}",
                "action": "CREATE_RESOURCE",
                "bind_state": {"RESOURCE_ID": "id"},
                "description": f"Create resource at {post_op['path']} and capture generated ID"
            })
            step_num += 1

        if get_id_op and post_op:
            steps.append({
                "step": step_num,
                "operation": f"{get_id_op['method']} {get_id_op['path']}",
                "action": "READ_RESOURCE_DETAIL",
                "consume_state": {"RESOURCE_ID": "path_param"},
                "description": f"Read created resource using captured ID"
            })
            step_num += 1

        if put_op and post_op:
            steps.append({
                "step": step_num,
                "operation": f"{put_op['method']} {put_op['path']}",
                "action": "UPDATE_RESOURCE",
                "consume_state": {"RESOURCE_ID": "path_param"},
                "description": f"Update resource state using captured ID"
            })
            step_num += 1

        if delete_op and post_op:
            steps.append({
                "step": step_num,
                "operation": f"{delete_op['method']} {delete_op['path']}",
                "action": "DELETE_RESOURCE",
                "consume_state": {"RESOURCE_ID": "path_param"},
                "description": f"Clean up resource using captured ID"
            })
            step_num += 1

        if len(steps) >= 2:
            sequences.append({
                "name": f"Lifecycle Workflow: {res_path}",
                "resource": res_path,
                "total_steps": len(steps),
                "steps": steps[:max_depth]
            })

    return sequences
