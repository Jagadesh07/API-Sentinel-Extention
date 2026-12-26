from backend.app.reconciliation import reconcile_spec_with_runtime


def test_reconciliation_detects_mismatches():
    endpoints = [
        {
            "path": "/users",
            "method": "GET",
            "security": [{"bearerAuth": []}],
            "response_schemas": {
                "200": {
                    "schema": {
                        "type": "object",
                        "properties": {
                            "id": {"type": "integer"},
                            "name": {"type": "string"},
                            "email": {"type": "string"}
                        }
                    }
                }
            }
        }
    ]

    # Observation 1: Unauthenticated request returned 200 OK on a secured route!
    obs_unauth = {
        "endpoint": "/users",
        "method": "GET",
        "category": "BASELINE_VALID",
        "request": {"headers": {}},
        "response": {
            "status_code": 200,
            "headers": {},
            "body": {"id": "string_not_int", "name": "Alice", "role": "admin"}  # Missing email, string id, unexpected role
        }
    }

    mismatches = reconcile_spec_with_runtime(endpoints, [obs_unauth])
    assert mismatches

    subtypes = [m["subtype"] for m in mismatches]

    # Missing authentication enforcement
    assert "MISSING_AUTHENTICATION_ENFORCEMENT" in subtypes

    # Data type mismatch (id returned string instead of integer)
    assert "DATA_TYPE_MISMATCH" in subtypes

    # Documented field missing (email missing from response)
    assert "DOCUMENTED_FIELD_MISSING" in subtypes

    # Undocumented response field (role was returned but not in spec)
    assert "UNDOCUMENTED_RESPONSE_FIELD" in subtypes
