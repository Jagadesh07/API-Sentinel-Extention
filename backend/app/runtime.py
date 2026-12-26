"""Opt-in, bounded runtime comparison for API endpoints the user is authorized to test."""
from typing import Any, Optional
import httpx

from .discovery import is_target_allowed


def _shape(value: Any) -> Any:
    if isinstance(value, dict): return {key: _shape(item) for key, item in value.items()}
    if isinstance(value, list): return [_shape(value[0])] if value else []
    return type(value).__name__


async def compare_get(
    old_url: str,
    new_url: str,
    allowed_targets: Optional[list[str]] = None,
) -> dict[str, Any]:
    """Issue two controlled GET requests strictly to authorized targets (fails closed)."""
    for target in (old_url, new_url):
        allowed, reason = is_target_allowed(target, allowed_targets)
        if not allowed:
            raise PermissionError(f"Runtime comparison target rejected: {reason}")
    async with httpx.AsyncClient(timeout=8.0, follow_redirects=False) as client:
        old_response, new_response = await client.get(old_url), await client.get(new_url)
    def body_shape(response: httpx.Response) -> Any:
        try: return _shape(response.json())
        except ValueError: return "non-json"
    old_shape, new_shape = body_shape(old_response), body_shape(new_response)
    return {"old": {"status": old_response.status_code, "shape": old_shape}, "new": {"status": new_response.status_code, "shape": new_shape}, "status_changed": old_response.status_code != new_response.status_code, "structure_changed": old_shape != new_shape}

