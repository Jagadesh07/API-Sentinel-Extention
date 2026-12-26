"""Backward-compatible facade for the API-Sentinel Vault.

All persistence now flows through SQLAlchemy 2.x (Neon PostgreSQL by default,
or explicit offline SQLite override via API_SENTINEL_VAULT_DB_MODE=sqlite).
Never silently falls back to SQLite when PostgreSQL is configured or unavailable.
"""
from __future__ import annotations

from typing import Any

from . import vault_crypto as _crypto
from . import vault_service as _service
from .db import session_scope

SESSION_HOURS = _service.SESSION_HOURS
REAUTH_MINUTES = _service.REAUTH_MINUTES
REAUTOH_MINUTES = _service.REAUTH_MINUTES  # Backward compatibility alias
DEFAULT_EXPIRY_WARNING_DAYS = _service.DEFAULT_EXPIRY_WARNING_DAYS
GOOGLE_STATE_MINUTES = _service.GOOGLE_STATE_MINUTES

hash_password = _crypto.hash_password
verify_password = _crypto.verify_password
mask = _crypto.mask_secret
status = _service.compute_status
scan_project = _service.scan_project


def register(username: str, password: str) -> None:
    with session_scope() as session:
        _service.register_user(session, username, password)


def login(username: str, password: str) -> str:
    with session_scope() as session:
        return _service.login_user(session, username, password)


def current_user(token: str | None, require_reauth: bool = False) -> int:
    with session_scope() as session:
        return _service.current_user_id(session, token, require_reauth=require_reauth)


def reauthenticate(token: str, password: str) -> None:
    with session_scope() as session:
        _service.reauthenticate_local(session, token, password)


def logout(token: str | None) -> None:
    with session_scope() as session:
        _service.logout_session(session, token)


def create_google_state() -> tuple[str, str]:
    with session_scope() as session:
        return _service.create_google_state(session, purpose="login")


def google_nonce(state: str) -> str:
    with session_scope() as session:
        return str(_service.google_state_metadata(session, state)["nonce"])


def complete_google_login(
    state: str, subject: str, email: str, name: str = "", picture: str = ""
) -> None:
    with session_scope() as session:
        _service.complete_google_login(session, state, subject, email, name, picture)


def get_profile(user_id: int) -> dict[str, Any]:
    with session_scope() as session:
        return _service.get_profile(session, user_id)


def fail_google_login(state: str, message: str) -> None:
    with session_scope() as session:
        _service.fail_google_login(session, state, message)


def google_login_result(state: str) -> dict[str, str]:
    with session_scope() as session:
        return _service.google_login_result(session, state)


def list_keys(user_id: int, warning_days: int = DEFAULT_EXPIRY_WARNING_DAYS) -> list[dict[str, Any]]:
    with session_scope() as session:
        return _service.list_keys(session, user_id, warning_days)


def save_key(user_id: int, data: dict[str, Any]) -> dict[str, Any]:
    with session_scope() as session:
        return _service.save_key(session, user_id, data)


def update_key(user_id: int, key_id: int, data: dict[str, Any]) -> dict[str, Any]:
    with session_scope() as session:
        return _service.update_key(session, user_id, key_id, data)


def delete_key(user_id: int, key_id: int) -> None:
    with session_scope() as session:
        _service.delete_key(session, user_id, key_id)


def reveal_key(user_id: int, key_id: int) -> str:
    with session_scope() as session:
        return _service.reveal_key(session, user_id, key_id)
