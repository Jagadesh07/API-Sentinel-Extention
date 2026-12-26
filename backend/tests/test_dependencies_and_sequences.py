from pathlib import Path
from backend.app.discovery import extract_endpoints
from backend.app.analyzers import load_spec
from backend.app.dependencies import detect_dependencies, generate_stateful_sequences

ROOT = Path(__file__).parents[2]


def test_dependency_detection_between_operations():
    spec = load_spec(str(ROOT / "demo-project/api-v1/openapi.json"))
    endpoints = extract_endpoints(spec)

    edges = detect_dependencies(endpoints)
    assert edges

    # POST /users produces id -> consumed by GET /users/{id}
    user_edge = next((e for e in edges if "POST /users" in e["source_operation"] and "GET /users/{id}" in e["target_operation"]), None)
    assert user_edge is not None
    assert user_edge["consumed_parameter"] == "id"
    assert user_edge["confidence_score"] >= 0.8

    # POST /auth/login produces token -> consumed by secured operations
    auth_edge = next((e for e in edges if "POST /auth/login" in e["source_operation"]), None)
    assert auth_edge is not None
    assert auth_edge["consumed_parameter"] == "Authorization"


def test_stateful_sequence_generation():
    spec = load_spec(str(ROOT / "demo-project/api-v1/openapi.json"))
    endpoints = extract_endpoints(spec)
    edges = detect_dependencies(endpoints)

    sequences = generate_stateful_sequences(endpoints, edges)
    assert sequences

    seq = sequences[0]
    assert "name" in seq
    assert len(seq["steps"]) >= 2
    step_actions = [s["action"] for s in seq["steps"]]
    assert "CREATE_RESOURCE" in step_actions or "READ_RESOURCE_DETAIL" in step_actions
