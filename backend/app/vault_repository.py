"""SQLAlchemy 2.x data-access repository for the API-Sentinel Vault.

Every API key query explicitly scopes by authenticated user_id to prevent
broken object-level authorization (BOLA / IDOR). All queries are parameterized.
"""
from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from .vault_models import (
    ApiKey,
    VaultAuditEvent,
    VaultAuthIdentity,
    VaultGoogleState,
    VaultSession,
    VaultUser,
    utcnow,
)


def get_user_by_id(session: Session, user_id: int) -> VaultUser | None:
    return session.get(VaultUser, user_id)


def get_user_by_username(session: Session, username: str) -> VaultUser | None:
    return session.execute(
        select(VaultUser).where(VaultUser.username == username)
    ).scalar_one_or_none()


def create_user(
    session: Session,
    *,
    username: str,
    password_hash: str,
    email: str | None = None,
    display_name: str = "",
) -> VaultUser:
    user = VaultUser(
        username=username,
        email=email,
        display_name=display_name,
        password_hash=password_hash,
    )
    session.add(user)
    session.flush()
    return user


def get_auth_identity(
    session: Session, provider: str, provider_subject: str
) -> VaultAuthIdentity | None:
    return session.execute(
        select(VaultAuthIdentity).where(
            VaultAuthIdentity.provider == provider,
            VaultAuthIdentity.provider_subject == provider_subject,
        )
    ).scalar_one_or_none()


def get_auth_identity_for_user(
    session: Session, user_id: int, provider: str
) -> VaultAuthIdentity | None:
    return session.execute(
        select(VaultAuthIdentity).where(
            VaultAuthIdentity.user_id == user_id,
            VaultAuthIdentity.provider == provider,
        )
    ).scalar_one_or_none()


def upsert_auth_identity(
    session: Session,
    *,
    user_id: int,
    provider: str,
    provider_subject: str,
    email: str,
    email_verified: bool,
    display_name: str = "",
    picture: str = "",
) -> VaultAuthIdentity:
    existing = get_auth_identity(session, provider, provider_subject)
    if existing:
        existing.email = email
        existing.email_verified = email_verified
        existing.display_name = display_name
        existing.picture = picture
        existing.updated_at = utcnow()
        session.flush()
        return existing
    identity = VaultAuthIdentity(
        user_id=user_id,
        provider=provider,
        provider_subject=provider_subject,
        email=email,
        email_verified=email_verified,
        display_name=display_name,
        picture=picture,
    )
    session.add(identity)
    session.flush()
    return identity


def create_session(
    session: Session,
    *,
    token_hash: str,
    user_id: int,
    auth_method: str,
    expires_at: datetime,
) -> VaultSession:
    record = VaultSession(
        token_hash=token_hash,
        user_id=user_id,
        auth_method=auth_method,
        expires_at=expires_at,
    )
    session.add(record)
    session.flush()
    return record


def get_session(session: Session, token_hash: str) -> VaultSession | None:
    return session.get(VaultSession, token_hash)


def delete_session(session: Session, token_hash: str) -> None:
    session.execute(delete(VaultSession).where(VaultSession.token_hash == token_hash))


def purge_expired_sessions(session: Session, now: datetime) -> None:
    session.execute(delete(VaultSession).where(VaultSession.expires_at <= now))


def create_google_state(
    session: Session,
    *,
    state_hash: str,
    nonce: str,
    purpose: str,
    expires_at: datetime,
    expected_user_id: int | None = None,
    target_session_hash: str | None = None,
) -> VaultGoogleState:
    record = VaultGoogleState(
        state_hash=state_hash,
        nonce=nonce,
        purpose=purpose,
        expires_at=expires_at,
        expected_user_id=expected_user_id,
        target_session_hash=target_session_hash,
    )
    session.add(record)
    session.flush()
    return record


def get_google_state(session: Session, state_hash: str) -> VaultGoogleState | None:
    return session.get(VaultGoogleState, state_hash)


def delete_google_state(session: Session, state_hash: str) -> None:
    session.execute(delete(VaultGoogleState).where(VaultGoogleState.state_hash == state_hash))


def purge_expired_google_states(session: Session, now: datetime) -> None:
    session.execute(delete(VaultGoogleState).where(VaultGoogleState.expires_at <= now))


def list_api_keys(session: Session, user_id: int) -> list[ApiKey]:
    return list(
        session.execute(
            select(ApiKey)
            .where(ApiKey.user_id == user_id)
            .order_by(ApiKey.updated_at.desc(), ApiKey.id.desc())
        ).scalars()
    )


def get_api_key(session: Session, user_id: int, key_id: int) -> ApiKey | None:
    return session.execute(
        select(ApiKey).where(ApiKey.id == key_id, ApiKey.user_id == user_id)
    ).scalar_one_or_none()


def get_api_key_by_idempotency_key(
    session: Session, user_id: int, idempotency_key: str
) -> ApiKey | None:
    return session.execute(
        select(ApiKey).where(
            ApiKey.user_id == user_id,
            ApiKey.idempotency_key == idempotency_key,
        )
    ).scalar_one_or_none()


def create_api_key(session: Session, key: ApiKey) -> ApiKey:
    session.add(key)
    session.flush()
    return key


def delete_api_key(session: Session, user_id: int, key_id: int) -> ApiKey | None:
    record = get_api_key(session, user_id, key_id)
    if not record:
        return None
    session.delete(record)
    session.flush()
    return record


def record_audit_event(
    session: Session,
    *,
    action: str,
    outcome: str,
    user_id: int | None = None,
    api_key_id: int | None = None,
    actor_auth_method: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> VaultAuditEvent:
    event = VaultAuditEvent(
        user_id=user_id,
        api_key_id=api_key_id,
        action=action,
        outcome=outcome,
        actor_auth_method=actor_auth_method,
        event_metadata=json.dumps(metadata or {}, sort_keys=True),
    )
    session.add(event)
    session.flush()
    return event


def list_audit_events(session: Session, user_id: int, limit: int = 50) -> list[VaultAuditEvent]:
    bounded = max(1, min(200, limit))
    return list(
        session.execute(
            select(VaultAuditEvent)
            .where(VaultAuditEvent.user_id == user_id)
            .order_by(VaultAuditEvent.created_at.desc(), VaultAuditEvent.id.desc())
            .limit(bounded)
        ).scalars()
    )
