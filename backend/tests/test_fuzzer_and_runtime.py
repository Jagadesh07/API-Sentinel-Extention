import pytest
from backend.app.fuzzer import run_fuzzing_suite, sanitize_headers, sanitize_payload


@pytest.mark.anyio
async def test_fuzzer_rejects_unauthorized_targets():
    test_cases = [{"id": "TC-1", "endpoint": "/users", "method": "GET", "category": "BASELINE_VALID", "value": {}}]

    # Unauthorized target must raise PermissionError
    with pytest.raises(PermissionError) as exc_info:
        await run_fuzzing_suite(
            target_base_url="https://unauthorized-domain.test",
            test_cases=test_cases,
            allowed_targets=None
        )
    assert "Target authorization rejected" in str(exc_info.value)


@pytest.mark.anyio
async def test_fuzzer_dry_run_mode():
    test_cases = [
        {"id": "TC-1", "endpoint": "/users", "method": "GET", "category": "BASELINE_VALID", "value": {}},
        {"id": "TC-2", "endpoint": "/users", "method": "POST", "category": "MISSING_REQUIRED", "value": {"name": "Test"}}
    ]

    result = await run_fuzzing_suite(
        target_base_url="http://localhost:8000",
        test_cases=test_cases,
        dry_run=True
    )

    assert result["status"] == "dry_run_complete"
    assert result["total_planned"] == 2
    assert len(result["plan"]) == 2
    assert result["plan"][0]["simulated"] is True


def test_telemetry_sanitization():
    headers = {
        "Authorization": "Bearer super_secret_token_12345",
        "Cookie": "session=sensitive_cookie_val",
        "Content-Type": "application/json"
    }
    sanitized = sanitize_headers(headers)
    assert "super_secret_token" not in sanitized["Authorization"]
    assert "Bearer ••••••••" in sanitized["Authorization"]
    assert "sensitive_cookie_val" not in sanitized["Cookie"]
    assert sanitized["Content-Type"] == "application/json"

    body = {
        "username": "alice",
        "password": "my_cleartext_password",
        "api_key": "sk-1234567890abcdef"
    }
    sanitized_body = sanitize_payload(body)
    assert "my_cleartext_password" not in sanitized_body["password"]
    assert "sk-1234567890abcdef" not in sanitized_body["api_key"]
    assert sanitized_body["username"] == "alice"


@pytest.mark.anyio
async def test_runtime_compare_rejects_unauthorized_targets():
    from backend.app.runtime import compare_get

    with pytest.raises(PermissionError, match="rejected"):
        await compare_get("http://169.254.169.254/latest/meta-data", "http://localhost:8000/health")
    with pytest.raises(PermissionError, match="rejected"):
        await compare_get("http://localhost:8000/health", "https://unauthorized.example.com/api")
