from pathlib import Path
from backend.app.discovery import discover_api, extract_endpoints, is_target_allowed, resolve_ref

ROOT = Path(__file__).parents[2]


def test_target_allowlist_enforcement():
    # Localhost and loopback must be allowed
    assert is_target_allowed("http://localhost:8000")[0] is True
    assert is_target_allowed("http://127.0.0.1:8000")[0] is True
    assert is_target_allowed("http://localhost/api")[0] is True

    # Custom allowlisted host must be allowed
    assert is_target_allowed("https://my-lab-server.local/api", ["my-lab-server.local"])[0] is True

    # Public/arbitrary internet host without allowlist must be REJECTED (fails closed)
    allowed, reason = is_target_allowed("https://unauthorized-target.example.com")
    assert allowed is False
    assert "not in the authorized target allowlist" in reason

    # Cloud metadata IP must be strictly prohibited (even if mistakenly allowlisted)
    allowed_meta, reason_meta = is_target_allowed("http://169.254.169.254/latest/meta-data", ["169.254.169.254"])
    assert allowed_meta is False
    assert "metadata" in reason_meta.lower()

    # Invalid schemes rejected
    assert is_target_allowed("ftp://localhost:21")[0] is False


def test_url_scan_rejects_unallowlisted_public_host():
    import pytest
    from backend.app.main import _load_spec_from_url

    with pytest.raises(ValueError, match="not in the authorized target allowlist"):
        _load_spec_from_url("https://unauthorized-target.example.com/openapi.json")


def test_api_discovery_on_demo_specs():
    v1_path = ROOT / "demo-project/api-v1/openapi.json"
    result = discover_api(str(v1_path))

    assert result["total_endpoints"] >= 3
    assert result["statistics"]["authenticated_endpoints"] >= 1

    methods = result["statistics"]["by_method"]
    assert "GET" in methods and "POST" in methods

    endpoints = result["endpoints"]
    user_post = next((e for e in endpoints if e["path"] == "/users" and e["method"] == "POST"), None)
    assert user_post is not None
    assert user_post["request_schema"] is not None


def test_ref_resolution():
    spec = {
        "components": {
            "schemas": {
                "Item": {"type": "object", "properties": {"id": {"type": "integer"}}}
            }
        }
    }
    resolved = resolve_ref(spec, "#/components/schemas/Item")
    assert resolved.get("type") == "object"
    assert "id" in resolved.get("properties", {})
