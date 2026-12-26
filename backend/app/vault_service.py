"""Domain service layer for the API-Sentinel Vault.

Coordinates validation, ownership authorization, Fernet encryption, scrypt
authentication, Google OAuth login/re-auth, idempotency, rotation, revocation,
expiry calculation, and privacy-conscious audit logging over SQLAlchemy 2.x.
"""
from __future__ import annotations

import json
import re
from datetime import date, datetime, time as dt_time, timedelta, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import vault_crypto as crypto
from . import vault_repository as repo
from .vault_models import ApiKey, VaultAuditEvent, VaultSession, as_utc, utcnow

SESSION_HOURS = 8
REAUTH_MINUTES = 5
DEFAULT_EXPIRY_WARNING_DAYS = 30
GOOGLE_STATE_MINUTES = 10

VALID_ENVIRONMENTS = {"development", "staging", "production", "testing"}
THIRD_PARTY_PROVIDERS = {
    "openai",
    "anthropic",
    "google",
    "gemini",
    "github",
    "gitlab",
    "stripe",
    "aws",
    "amazon",
    "azure",
    "gcp",
    "twilio",
    "sendgrid",
    "slack",
    "cloudflare",
    "neon",
    "vercel",
    "supabase",
    "datadog",
    "sentry",
}
_SECRET_METADATA_KEYS = {"api_key", "secret", "password", "token", "encrypted_key", "access_token", "authorization"}
_UNSET = object()


def _sanitize_metadata(metadata: dict[str, Any] | None) -> dict[str, Any]:
    if not metadata:
        return {}
    clean: dict[str, Any] = {}
    for k, v in metadata.items():
        if k.lower() in _SECRET_METADATA_KEYS:
            continue
        if isinstance(v, (str, int, float, bool)) or v is None:
            clean[k] = v[:200] if isinstance(v, str) else v
    return clean


_THIRD_PARTY_PATTERN = re.compile(
    r"\b(?:" + "|".join(sorted(THIRD_PARTY_PROVIDERS)) + r")\b",
    re.IGNORECASE,
)


def _audit(
    session: Session,
    *,
    action: str,
    outcome: str,
    user_id: int | None = None,
    api_key_id: int | None = None,
    actor_auth_method: str | None = None,
    metadata: dict[str, Any] | None = None,
    commit_immediately: bool = False,
) -> None:
    repo.record_audit_event(
        session,
        action=action,
        outcome=outcome,
        user_id=user_id,
        api_key_id=api_key_id,
        actor_auth_method=actor_auth_method,
        metadata=_sanitize_metadata(metadata),
    )
    if commit_immediately:
        session.commit()


def _validate_expiry_date(expiry_date: str | None) -> tuple[str | None, datetime | None]:
    if expiry_date is None:
        return None, None
    cleaned = str(expiry_date).strip()
    if not cleaned:
        return None, None
    try:
        parsed = date.fromisoformat(cleaned)
    except ValueError as err:
        raise ValueError("expiry_date must be a valid ISO date (YYYY-MM-DD).") from err
    expires_at = datetime.combine(parsed, dt_time(23, 59, 59), tzinfo=timezone.utc)
    return parsed.isoformat(), expires_at


def _validate_environment(environment: str | None) -> str:
    value = (environment or "production").strip().lower()
    if value not in VALID_ENVIRONMENTS:
        raise ValueError(
            f"Invalid environment '{value}'. Must be one of: {', '.join(sorted(VALID_ENVIRONMENTS))}."
        )
    return value


def _validate_idempotency_key(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = str(value).strip()
    if not cleaned:
        return None
    if len(cleaned) > 128:
        raise ValueError("Idempotency key must not exceed 128 characters.")
    return cleaned


def _validate_text(value: str | None, field: str, *, required: bool, max_length: int) -> str:
    cleaned = (value or "").strip()
    if required and not cleaned:
        raise ValueError(f"{field} is required.")
    if len(cleaned) > max_length:
        raise ValueError(f"{field} must not exceed {max_length} characters.")
    return cleaned


def _validate_secret(secret: str | None) -> str:
    cleaned = (secret or "").strip()
    if not cleaned:
        raise ValueError("API key secret is required.")
    if len(cleaned) > 8192:
        raise ValueError("API key secret exceeds maximum supported length.")
    return cleaned


def compute_status(
    expiry_date: str | None,
    warning_days: int = DEFAULT_EXPIRY_WARNING_DAYS,
    *,
    revoked_at: datetime | None = None,
    lifecycle_status: str = "ACTIVE",
) -> str:
    if revoked_at is not None or lifecycle_status == "REVOKED":
        return "REVOKED"
    if lifecycle_status == "ROTATED":
        return "ROTATED"
    if not expiry_date:
        return "NO EXPIRY"
    remaining = (date.fromisoformat(expiry_date) - date.today()).days
    if remaining <= 0:
        return "EXPIRED"
    return "EXPIRING SOON" if remaining <= warning_days else "ACTIVE"


def serialize_key(record: ApiKey, warning_days: int = DEFAULT_EXPIRY_WARNING_DAYS) -> dict[str, Any]:
    created_at = as_utc(record.created_at)
    updated_at = as_utc(record.updated_at)
    revoked_at = as_utc(record.revoked_at)
    expires_at = as_utc(record.expires_at)
    last_used_at = as_utc(record.last_used_at)
    return {
        "id": record.id,
        "user_id": record.user_id,
        "provider": record.provider,
        "name": record.name,
        "description": record.description or "",
        "environment": record.environment or "production",
        "key_origin": record.key_origin or "imported",
        "scopes": record.scopes or "",
        "encryption_key_version": record.encryption_key_version or 1,
        "expiry_date": record.expiry_date,
        "expires_at": expires_at.isoformat() if expires_at else None,
        "revoked_at": revoked_at.isoformat() if revoked_at else None,
        "last_used_at": last_used_at.isoformat() if last_used_at else None,
        "lifecycle_status": record.lifecycle_status or "ACTIVE",
        "created_at": created_at.isoformat() if created_at else None,
        "updated_at": updated_at.isoformat() if updated_at else None,
        "status": compute_status(
            record.expiry_date,
            warning_days,
            revoked_at=revoked_at,
            lifecycle_status=record.lifecycle_status or "ACTIVE",
        ),
        "masked_key": record.masked_identifier or "••••••••••••••••",
        "masked_identifier": record.masked_identifier or "••••••••••••••••",
    }


def serialize_audit_event(event: VaultAuditEvent) -> dict[str, Any]:
    created_at = as_utc(event.created_at)
    try:
        metadata = json.loads(event.event_metadata or "{}")
    except json.JSONDecodeError:
        metadata = {}
    return {
        "id": event.id,
        "action": event.action,
        "outcome": event.outcome,
        "api_key_id": event.api_key_id,
        "actor_auth_method": event.actor_auth_method,
        "metadata": _sanitize_metadata(metadata),
        "created_at": created_at.isoformat() if created_at else None,
    }


def _issue_session(session: Session, user_id: int, auth_method: str) -> str:
    now = utcnow()
    repo.purge_expired_sessions(session, now)
    token = crypto.generate_opaque_token()
    repo.create_session(
        session,
        token_hash=crypto.token_hash(token),
        user_id=user_id,
        auth_method=auth_method,
        expires_at=now + timedelta(hours=SESSION_HOURS),
    )
    user = repo.get_user_by_id(session, user_id)
    if user:
        user.last_login_at = now
        user.updated_at = now
    return token


def register_user(session: Session, username: str, password: str) -> None:
    cleaned_username = (username or "").strip()
    if len(cleaned_username) < 3 or len(cleaned_username) > 120:
        raise ValueError("Username must be between 3 and 120 characters.")
    if len(password or "") < 12 or len(password) > 256:
        raise ValueError("Password must be between 12 and 256 characters.")
    if repo.get_user_by_username(session, cleaned_username):
        raise ValueError("Username already exists")
    try:
        user = repo.create_user(
            session,
            username=cleaned_username,
            password_hash=crypto.hash_password(password),
            display_name=cleaned_username,
        )
        _audit(session, action="AUTH_REGISTER", outcome="success", user_id=user.id, actor_auth_method="local")
    except IntegrityError as err:
        session.rollback()
        raise ValueError("Username already exists") from err


def login_user(session: Session, username: str, password: str) -> str:
    cleaned_username = (username or "").strip()
    user = repo.get_user_by_username(session, cleaned_username)
    if not user or not crypto.verify_password(password or "", user.password_hash):
        _audit(
            session,
            action="AUTH_LOGIN_FAILED",
            outcome="denied",
            user_id=user.id if user else None,
            actor_auth_method="local",
            commit_immediately=True,
        )
        raise PermissionError("Invalid vault credentials")
    token = _issue_session(session, user.id, auth_method="local")
    _audit(session, action="AUTH_LOGIN", outcome="success", user_id=user.id, actor_auth_method="local")
    return token


def get_active_session(
    session: Session, token: str | None, *, require_reauth: bool = False
) -> VaultSession:
    if not token:
        raise PermissionError("Vault authentication required")
    record = repo.get_session(session, crypto.token_hash(token))
    now = utcnow()
    if not record or as_utc(record.expires_at) <= now:  # type: ignore[operator]
        raise PermissionError("Vault session is invalid or expired")
    if require_reauth:
        reauth_until = as_utc(record.reauth_until)
        if not reauth_until or reauth_until <= now:
            raise PermissionError("Re-authentication required to reveal a key")
    return record


def current_user_id(session: Session, token: str | None, *, require_reauth: bool = False) -> int:
    return get_active_session(session, token, require_reauth=require_reauth).user_id


def reauthenticate_local(session: Session, token: str, password: str) -> None:
    sess = get_active_session(session, token)
    user = repo.get_user_by_id(session, sess.user_id)
    if not user:
        raise PermissionError("Vault session is invalid or expired")
    google_identity = repo.get_auth_identity_for_user(session, user.id, "google")
    if google_identity and user.username.startswith("google-"):
        _audit(
            session,
            action="AUTH_REAUTH_FAILED",
            outcome="denied",
            user_id=user.id,
            actor_auth_method="google",
            metadata={"reason": "google_account_requires_google_reauth"},
            commit_immediately=True,
        )
        raise PermissionError("Google-only accounts must complete Google re-verification to reveal keys.")
    if not crypto.verify_password(password or "", user.password_hash):
        _audit(
            session,
            action="AUTH_REAUTH_FAILED",
            outcome="denied",
            user_id=user.id,
            actor_auth_method=sess.auth_method,
            commit_immediately=True,
        )
        raise PermissionError("Invalid vault credentials")
    sess.reauth_until = utcnow() + timedelta(minutes=REAUTH_MINUTES)
    session.flush()
    _audit(session, action="AUTH_REAUTH", outcome="success", user_id=user.id, actor_auth_method=sess.auth_method)


def logout_session(session: Session, token: str | None) -> None:
    if not token:
        return
    t_hash = crypto.token_hash(token)
    existing = repo.get_session(session, t_hash)
    if existing:
        _audit(
            session,
            action="AUTH_LOGOUT",
            outcome="success",
            user_id=existing.user_id,
            actor_auth_method=existing.auth_method,
        )
    repo.delete_session(session, t_hash)


def create_google_state(
    session: Session,
    *,
    purpose: str = "login",
    expected_user_id: int | None = None,
    target_session_token: str | None = None,
) -> tuple[str, str]:
    if purpose not in {"login", "reauth"}:
        raise ValueError("Invalid Google auth state purpose.")
    if purpose == "reauth" and (not expected_user_id or not target_session_token):
        raise ValueError("Re-authentication requires an active session.")
    now = utcnow()
    repo.purge_expired_google_states(session, now)
    state = crypto.generate_opaque_token()
    nonce = crypto.generate_opaque_token()
    repo.create_google_state(
        session,
        state_hash=crypto.token_hash(state),
        nonce=nonce,
        purpose=purpose,
        expected_user_id=expected_user_id,
        target_session_hash=crypto.token_hash(target_session_token) if target_session_token else None,
        expires_at=now + timedelta(minutes=GOOGLE_STATE_MINUTES),
    )
    return state, nonce


def google_state_metadata(session: Session, state: str) -> dict[str, Any]:
    row = repo.get_google_state(session, crypto.token_hash(state))
    if not row or as_utc(row.expires_at) <= utcnow():  # type: ignore[operator]
        raise PermissionError("Google sign-in request is invalid or expired")
    return {
        "nonce": row.nonce,
        "purpose": row.purpose,
        "expected_user_id": row.expected_user_id,
    }


def complete_google_login(
    session: Session,
    state: str,
    subject: str,
    email: str,
    name: str = "",
    picture: str = "",
) -> None:
    """Link a verified Google subject to a vault account (never merges unverified email accounts)."""
    now = utcnow()
    row = repo.get_google_state(session, crypto.token_hash(state))
    if not row or as_utc(row.expires_at) <= now:  # type: ignore[operator]
        raise PermissionError("Google sign-in request is invalid or expired")

    if row.purpose == "reauth":
        if not row.expected_user_id or not row.target_session_hash:
            raise PermissionError("Invalid Google re-authentication state")
        identity = repo.get_auth_identity(session, "google", subject)
        if not identity or identity.user_id != row.expected_user_id:
            row.error = "Google account does not match the signed-in vault user"
            session.flush()
            _audit(
                session,
                action="AUTH_REAUTH_FAILED",
                outcome="denied",
                user_id=row.expected_user_id,
                actor_auth_method="google",
                metadata={"reason": "subject_mismatch"},
                commit_immediately=True,
            )
            raise PermissionError("Google account does not match the signed-in vault user")
        target_session = repo.get_session(session, row.target_session_hash)
        if not target_session or as_utc(target_session.expires_at) <= now:  # type: ignore[operator]
            raise PermissionError("Vault session expired during Google re-verification")
        target_session.reauth_until = now + timedelta(minutes=REAUTH_MINUTES)
        encrypted_marker, _ver = crypto.encrypt_secret("reauth_complete")
        row.token_encrypted = encrypted_marker
        row.error = None
        session.flush()
        _audit(
            session,
            action="AUTH_REAUTH",
            outcome="success",
            user_id=row.expected_user_id,
            actor_auth_method="google",
        )
        return

    identity = repo.get_auth_identity(session, "google", subject)
    if identity:
        user_id = identity.user_id
        user = repo.get_user_by_id(session, user_id)
        if user:
            user.email = email
            user.display_name = name or user.display_name
            user.updated_at = now
        repo.upsert_auth_identity(
            session,
            user_id=user_id,
            provider="google",
            provider_subject=subject,
            email=email,
            email_verified=True,
            display_name=name,
            picture=picture,
        )
    else:
        username = f"google-{subject}"
        user = repo.create_user(
            session,
            username=username,
            password_hash=crypto.hash_password(crypto.generate_opaque_token() + crypto.generate_opaque_token()),
            email=email,
            display_name=name or email,
        )
        user_id = user.id
        repo.upsert_auth_identity(
            session,
            user_id=user_id,
            provider="google",
            provider_subject=subject,
            email=email,
            email_verified=True,
            display_name=name,
            picture=picture,
        )

    session_token = _issue_session(session, user_id, auth_method="google")
    encrypted_token, _ver = crypto.encrypt_secret(session_token)
    row.token_encrypted = encrypted_token
    row.error = None
    session.flush()
    _audit(session, action="AUTH_LOGIN", outcome="success", user_id=user_id, actor_auth_method="google")


def fail_google_login(session: Session, state: str, message: str) -> None:
    row = repo.get_google_state(session, crypto.token_hash(state))
    if row:
        row.error = message[:255]
        session.flush()


def google_login_result(session: Session, state: str) -> dict[str, str]:
    s_hash = crypto.token_hash(state)
    row = repo.get_google_state(session, s_hash)
    if not row or as_utc(row.expires_at) <= utcnow():  # type: ignore[operator]
        raise PermissionError("Google sign-in request is invalid or expired")
    if row.error:
        detail = row.error
        repo.delete_google_state(session, s_hash)
        return {"status": "error", "detail": detail}
    if not row.token_encrypted:
        return {"status": "pending"}
    decrypted = crypto.decrypt_secret(row.token_encrypted, key_version=1)
    purpose = row.purpose
    repo.delete_google_state(session, s_hash)
    if purpose == "reauth":
        return {"status": "complete", "purpose": "reauth"}
    return {"status": "complete", "access_token": decrypted}


def get_profile(session: Session, user_id: int) -> dict[str, Any]:
    user = repo.get_user_by_id(session, user_id)
    if not user:
        raise LookupError("User not found")
    google = repo.get_auth_identity_for_user(session, user_id, "google")
    if google:
        return {
            "id": user.id,
            "username": user.username,
            "provider": "google",
            "email": google.email,
            "name": google.display_name or user.display_name,
            "picture": google.picture,
            "requires_google_reauth": user.username.startswith("google-"),
        }
    return {
        "id": user.id,
        "username": user.username,
        "provider": "local",
        "email": user.email or "",
        "name": user.display_name or user.username,
        "picture": "",
        "requires_google_reauth": False,
    }


def list_keys(
    session: Session, user_id: int, warning_days: int = DEFAULT_EXPIRY_WARNING_DAYS
) -> list[dict[str, Any]]:
    rows = repo.list_api_keys(session, user_id)
    return [serialize_key(row, warning_days) for row in rows]


def get_key_metadata(
    session: Session, user_id: int, key_id: int, warning_days: int = DEFAULT_EXPIRY_WARNING_DAYS
) -> dict[str, Any]:
    row = repo.get_api_key(session, user_id, key_id)
    if not row:
        raise LookupError("Key not found")
    return serialize_key(row, warning_days)


def save_key(
    session: Session,
    user_id: int,
    data: dict[str, Any],
    *,
    key_origin: str = "imported",
    idempotency_key: str | None = None,
    actor_auth_method: str | None = None,
) -> dict[str, Any]:
    if key_origin not in {"imported", "generated"}:
        raise ValueError("Invalid key_origin.")
    provider = _validate_text(data.get("provider"), "provider", required=True, max_length=120)
    name = _validate_text(data.get("name"), "name", required=True, max_length=160)
    description = _validate_text(data.get("description"), "description", required=False, max_length=2000)
    scopes = _validate_text(data.get("scopes"), "scopes", required=False, max_length=1000)
    environment = _validate_environment(data.get("environment"))
    expiry_date, expires_at = _validate_expiry_date(data.get("expiry_date"))
    idem_key = _validate_idempotency_key(idempotency_key or data.get("idempotency_key"))
    raw_secret = _validate_secret(data.get("api_key"))

    if idem_key:
        existing = repo.get_api_key_by_idempotency_key(session, user_id, idem_key)
        if existing:
            return serialize_key(existing)

    ciphertext, enc_version = crypto.encrypt_secret(raw_secret)
    masked = crypto.mask_secret(raw_secret)
    record = ApiKey(
        user_id=user_id,
        provider=provider,
        name=name,
        description=description,
        encrypted_key=ciphertext,
        masked_identifier=masked,
        environment=environment,
        key_origin=key_origin,
        scopes=scopes,
        encryption_key_version=enc_version,
        idempotency_key=idem_key,
        expiry_date=expiry_date,
        expires_at=expires_at,
        lifecycle_status="ACTIVE",
    )

    try:
        saved = repo.create_api_key(session, record)
    except IntegrityError as err:
        session.rollback()
        if idem_key:
            existing = repo.get_api_key_by_idempotency_key(session, user_id, idem_key)
            if existing:
                return serialize_key(existing)
        raise ValueError("A conflicting API key record already exists.") from err

    audit_action = "KEY_IMPORTED" if key_origin == "imported" else "KEY_GENERATED"
    _audit(
        session,
        action=audit_action,
        outcome="success",
        user_id=user_id,
        api_key_id=saved.id,
        actor_auth_method=actor_auth_method,
        metadata={"provider": provider, "name": name, "environment": environment, "key_origin": key_origin},
    )
    return serialize_key(saved)


def generate_internal_key(
    session: Session,
    user_id: int,
    data: dict[str, Any],
    *,
    idempotency_key: str | None = None,
    actor_auth_method: str | None = None,
) -> dict[str, Any]:
    provider = _validate_text(data.get("provider") or "API-Sentinel", "provider", required=True, max_length=120)
    if _THIRD_PARTY_PATTERN.search(provider):
        raise ValueError(
            f"Cannot generate third-party '{provider}' credentials locally. "
            "Use Import API Key for external provider credentials."
        )
    idem_key = _validate_idempotency_key(idempotency_key or data.get("idempotency_key"))
    if idem_key:
        existing = repo.get_api_key_by_idempotency_key(session, user_id, idem_key)
        if existing:
            result = serialize_key(existing)
            result["replayed"] = True
            return result

    secret_value = crypto.generate_internal_api_key("asv")
    payload = {**data, "provider": provider, "api_key": secret_value}
    created = save_key(
        session,
        user_id,
        payload,
        key_origin="generated",
        idempotency_key=idem_key,
        actor_auth_method=actor_auth_method,
    )
    created["api_key"] = secret_value
    created["one_time_secret_notice"] = "Save this generated API-Sentinel key now. Normal listings remain masked."
    return created


def update_key(
    session: Session,
    user_id: int,
    key_id: int,
    data: dict[str, Any],
    *,
    actor_auth_method: str | None = None,
) -> dict[str, Any]:
    record = repo.get_api_key(session, user_id, key_id)
    if not record:
        _audit(
            session,
            action="AUTH_FORBIDDEN",
            outcome="denied",
            user_id=user_id,
            actor_auth_method=actor_auth_method,
            metadata={"operation": "update", "target_key_id": key_id},
            commit_immediately=True,
        )
        raise LookupError("Key not found")

    updated_fields: list[str] = []
    if "provider" in data and data["provider"] is not None:
        record.provider = _validate_text(data["provider"], "provider", required=True, max_length=120)
        updated_fields.append("provider")
    if "name" in data and data["name"] is not None:
        record.name = _validate_text(data["name"], "name", required=True, max_length=160)
        updated_fields.append("name")
    if "description" in data and data["description"] is not None:
        record.description = _validate_text(data["description"], "description", required=False, max_length=2000)
        updated_fields.append("description")
    if "scopes" in data and data["scopes"] is not None:
        record.scopes = _validate_text(data["scopes"], "scopes", required=False, max_length=1000)
        updated_fields.append("scopes")
    if "environment" in data and data["environment"] is not None:
        record.environment = _validate_environment(data["environment"])
        updated_fields.append("environment")
    if "expiry_date" in data and data["expiry_date"] is not _UNSET:
        expiry_date, expires_at = _validate_expiry_date(data["expiry_date"])
        record.expiry_date = expiry_date
        record.expires_at = expires_at
        updated_fields.append("expiry_date")

    if not updated_fields:
        raise ValueError("No metadata changes supplied")

    record.updated_at = utcnow()
    session.flush()
    _audit(
        session,
        action="KEY_UPDATED",
        outcome="success",
        user_id=user_id,
        api_key_id=record.id,
        actor_auth_method=actor_auth_method,
        metadata={"fields": ",".join(updated_fields)},
    )
    return serialize_key(record)


def revoke_key(
    session: Session,
    user_id: int,
    key_id: int,
    *,
    actor_auth_method: str | None = None,
) -> dict[str, Any]:
    record = repo.get_api_key(session, user_id, key_id)
    if not record:
        _audit(
            session,
            action="AUTH_FORBIDDEN",
            outcome="denied",
            user_id=user_id,
            actor_auth_method=actor_auth_method,
            metadata={"operation": "revoke", "target_key_id": key_id},
            commit_immediately=True,
        )
        raise LookupError("Key not found")
    if record.revoked_at is None:
        now = utcnow()
        record.revoked_at = now
        record.lifecycle_status = "REVOKED"
        record.updated_at = now
        session.flush()
        _audit(
            session,
            action="KEY_REVOKED",
            outcome="success",
            user_id=user_id,
            api_key_id=record.id,
            actor_auth_method=actor_auth_method,
            metadata={"provider": record.provider, "name": record.name},
        )
    return serialize_key(record)


def rotate_key(
    session: Session,
    user_id: int,
    key_id: int,
    *,
    new_api_key: str | None = None,
    new_expiry_date: Any = _UNSET,
    actor_auth_method: str | None = None,
) -> dict[str, Any]:
    record = repo.get_api_key(session, user_id, key_id)
    if not record:
        _audit(
            session,
            action="AUTH_FORBIDDEN",
            outcome="denied",
            user_id=user_id,
            actor_auth_method=actor_auth_method,
            metadata={"operation": "rotate", "target_key_id": key_id},
            commit_immediately=True,
        )
        raise LookupError("Key not found")
    if record.revoked_at is not None or record.lifecycle_status == "REVOKED":
        raise ValueError("Revoked keys cannot be rotated. Create or import a new key instead.")

    returned_secret: str | None = None
    if record.key_origin == "generated" and not new_api_key:
        secret_value = crypto.generate_internal_api_key("asv")
        returned_secret = secret_value
    else:
        if not new_api_key:
            raise ValueError(
                "Replacement API key is required when rotating an imported third-party credential."
            )
        secret_value = _validate_secret(new_api_key)

    ciphertext, enc_version = crypto.encrypt_secret(secret_value)
    record.encrypted_key = ciphertext
    record.masked_identifier = crypto.mask_secret(secret_value)
    record.encryption_key_version = enc_version
    record.lifecycle_status = "ACTIVE"
    if new_expiry_date is not _UNSET:
        expiry_date, expires_at = _validate_expiry_date(new_expiry_date)
        record.expiry_date = expiry_date
        record.expires_at = expires_at
    record.updated_at = utcnow()
    session.flush()

    _audit(
        session,
        action="KEY_ROTATED",
        outcome="success",
        user_id=user_id,
        api_key_id=record.id,
        actor_auth_method=actor_auth_method,
        metadata={"provider": record.provider, "name": record.name, "key_version": enc_version},
    )
    result = serialize_key(record)
    if returned_secret is not None:
        result["api_key"] = returned_secret
        result["one_time_secret_notice"] = "Save this rotated API-Sentinel key now. Normal listings remain masked."
    return result


def delete_key(
    session: Session,
    user_id: int,
    key_id: int,
    *,
    actor_auth_method: str | None = None,
) -> None:
    record = repo.get_api_key(session, user_id, key_id)
    if not record:
        _audit(
            session,
            action="AUTH_FORBIDDEN",
            outcome="denied",
            user_id=user_id,
            actor_auth_method=actor_auth_method,
            metadata={"operation": "delete", "target_key_id": key_id},
            commit_immediately=True,
        )
        raise LookupError("Key not found")
    provider, name = record.provider, record.name
    _audit(
        session,
        action="KEY_DELETED",
        outcome="success",
        user_id=user_id,
        api_key_id=None,
        actor_auth_method=actor_auth_method,
        metadata={"deleted_key_id": key_id, "provider": provider, "name": name},
    )
    repo.delete_api_key(session, user_id, key_id)


def reveal_key(
    session: Session,
    user_id: int,
    key_id: int,
    *,
    actor_auth_method: str | None = None,
) -> str:
    record = repo.get_api_key(session, user_id, key_id)
    if not record:
        _audit(
            session,
            action="AUTH_FORBIDDEN",
            outcome="denied",
            user_id=user_id,
            actor_auth_method=actor_auth_method,
            metadata={"operation": "reveal", "target_key_id": key_id},
            commit_immediately=True,
        )
        raise LookupError("Key not found")
    if record.revoked_at is not None or record.lifecycle_status == "REVOKED":
        raise ValueError("Revoked keys cannot be revealed.")
    plaintext = crypto.decrypt_secret(record.encrypted_key, record.encryption_key_version or 1)
    _audit(
        session,
        action="KEY_REVEALED",
        outcome="success",
        user_id=user_id,
        api_key_id=record.id,
        actor_auth_method=actor_auth_method,
        metadata={"provider": record.provider, "name": record.name},
    )
    return plaintext


def list_user_audit_events(session: Session, user_id: int, limit: int = 50) -> list[dict[str, Any]]:
    return [serialize_audit_event(e) for e in repo.list_audit_events(session, user_id, limit)]


def reencrypt_to_active_version(session: Session, user_id: int | None = None) -> dict[str, int]:
    """Re-encrypt vault records to the active Fernet key version without exposing secrets."""
    target_version = crypto.active_key_version()
    reencrypted = 0
    skipped = 0
    from sqlalchemy import select

    stmt = select(ApiKey)
    if user_id is not None:
        stmt = stmt.where(ApiKey.user_id == user_id)
    for record in session.execute(stmt).scalars():
        if (record.encryption_key_version or 1) == target_version:
            skipped += 1
            continue
        plaintext = crypto.decrypt_secret(record.encrypted_key, record.encryption_key_version or 1)
        ciphertext, new_version = crypto.encrypt_secret(plaintext)
        record.encrypted_key = ciphertext
        record.encryption_key_version = new_version
        record.updated_at = utcnow()
        reencrypted += 1
    session.flush()
    return {"reencrypted": reencrypted, "skipped": skipped, "active_version": target_version}


SECRET_PATTERNS = [
    ("OpenAI-style secret", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")),
    ("Generic assignment", re.compile(r"(?i)(?:api[_-]?key|secret|token)\s*[:=]\s*['\"]([^'\"\s]{12,})")),
]


def scan_project(source_dir: str) -> list[dict[str, Any]]:
    root = Path(source_dir).resolve()
    if not root.is_dir():
        raise ValueError("Source directory does not exist")
    findings = []
    for path in root.rglob("*"):
        if not path.is_file() or path.suffix.lower() not in {
            ".py", ".js", ".ts", ".tsx", ".jsx", ".json", ".env", ".yaml", ".yml"
        }:
            continue
        if any(part in {"node_modules", ".venv", ".git", "__pycache__", "backups"} for part in path.parts):
            continue
        try:
            if path.stat().st_size > 2 * 1024 * 1024:
                continue
            lines = path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError):
            continue
        for number, line in enumerate(lines, 1):
            for title, pattern in SECRET_PATTERNS:
                match = pattern.search(line)
                if match:
                    value = match.group(1) if match.lastindex else match.group(0)
                    findings.append({
                        "title": "Potential Secret Exposure",
                        "kind": title,
                        "file": str(path),
                        "line": number,
                        "value": crypto.mask_secret(value),
                        "severity": "HIGH",
                        "recommendation": "Move the secret to secure storage or environment configuration.",
                    })
    return findings
