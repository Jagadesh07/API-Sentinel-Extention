"""Normalized SQLAlchemy 2.x ORM models for the API-Sentinel Vault."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    false as sa_false,
    func,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def as_utc(value: datetime | None) -> datetime | None:
    """Ensure datetimes returned by SQLite (naive) or PostgreSQL (aware) are UTC-aware."""
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


class VaultBase(DeclarativeBase):
    """Declarative base dedicated to API Key Vault tables."""


class VaultUser(VaultBase):
    __tablename__ = "vault_users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(120), unique=True, nullable=False, index=True)
    email: Mapped[str | None] = mapped_column(String(320), nullable=True, index=True)
    display_name: Mapped[str] = mapped_column(String(200), nullable=False, default="", server_default="")
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utcnow,
        onupdate=utcnow,
        server_default=func.now(),
    )
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    identities: Mapped[list["VaultAuthIdentity"]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )
    sessions: Mapped[list["VaultSession"]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )
    api_keys: Mapped[list["ApiKey"]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )


class VaultAuthIdentity(VaultBase):
    __tablename__ = "vault_auth_identities"
    __table_args__ = (
        UniqueConstraint("provider", "provider_subject", name="uq_vault_auth_provider_subject"),
        CheckConstraint("provider IN ('google')", name="ck_vault_auth_provider"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("vault_users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    provider_subject: Mapped[str] = mapped_column(String(255), nullable=False)
    email: Mapped[str] = mapped_column(String(320), nullable=False, default="", server_default="")
    email_verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=sa_false())
    display_name: Mapped[str] = mapped_column(String(200), nullable=False, default="", server_default="")
    picture: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utcnow,
        onupdate=utcnow,
        server_default=func.now(),
    )

    user: Mapped[VaultUser] = relationship(back_populates="identities")


class VaultSession(VaultBase):
    __tablename__ = "vault_sessions"
    __table_args__ = (
        CheckConstraint("auth_method IN ('local', 'google')", name="ck_vault_sessions_auth_method"),
    )

    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("vault_users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    auth_method: Mapped[str] = mapped_column(
        String(20), nullable=False, default="local", server_default="local"
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    reauth_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, server_default=func.now()
    )

    user: Mapped[VaultUser] = relationship(back_populates="sessions")


class VaultGoogleState(VaultBase):
    __tablename__ = "vault_google_states"
    __table_args__ = (
        CheckConstraint("purpose IN ('login', 'reauth')", name="ck_vault_google_states_purpose"),
    )

    state_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    nonce: Mapped[str] = mapped_column(String(128), nullable=False)
    purpose: Mapped[str] = mapped_column(
        String(20), nullable=False, default="login", server_default="login"
    )
    expected_user_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("vault_users.id", ondelete="CASCADE"), nullable=True
    )
    target_session_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    token_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    error: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, server_default=func.now()
    )


class ApiKey(VaultBase):
    __tablename__ = "api_keys"
    __table_args__ = (
        UniqueConstraint("user_id", "idempotency_key", name="uq_api_keys_user_idempotency"),
        CheckConstraint(
            "environment IN ('development', 'staging', 'production', 'testing')",
            name="ck_api_keys_environment",
        ),
        CheckConstraint(
            "key_origin IN ('imported', 'generated')",
            name="ck_api_keys_origin",
        ),
        CheckConstraint(
            "lifecycle_status IN ('ACTIVE', 'REVOKED', 'ROTATED')",
            name="ck_api_keys_lifecycle_status",
        ),
        CheckConstraint("encryption_key_version >= 1", name="ck_api_keys_enc_version_positive"),
        Index("ix_api_keys_user_updated", "user_id", "updated_at"),
        Index("ix_api_keys_user_provider", "user_id", "provider"),
        Index("ix_api_keys_user_lifecycle", "user_id", "lifecycle_status"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("vault_users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    provider: Mapped[str] = mapped_column(String(120), nullable=False)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    encrypted_key: Mapped[str] = mapped_column(Text, nullable=False)
    masked_identifier: Mapped[str] = mapped_column(
        String(64), nullable=False, default="••••••••••••••••", server_default="••••••••••••••••"
    )
    environment: Mapped[str] = mapped_column(
        String(40), nullable=False, default="production", server_default="production"
    )
    key_origin: Mapped[str] = mapped_column(
        String(32), nullable=False, default="imported", server_default="imported"
    )
    scopes: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    encryption_key_version: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1, server_default="1"
    )
    idempotency_key: Mapped[str | None] = mapped_column(String(128), nullable=True)
    expiry_date: Mapped[str | None] = mapped_column(String(10), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    lifecycle_status: Mapped[str] = mapped_column(
        String(20), nullable=False, default="ACTIVE", server_default="ACTIVE"
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utcnow,
        onupdate=utcnow,
        server_default=func.now(),
    )

    user: Mapped[VaultUser] = relationship(back_populates="api_keys")


class VaultAuditEvent(VaultBase):
    __tablename__ = "vault_audit_events"
    __table_args__ = (
        CheckConstraint(
            "outcome IN ('success', 'denied', 'error')",
            name="ck_vault_audit_outcome",
        ),
        Index("ix_vault_audit_user_created", "user_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("vault_users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    api_key_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("api_keys.id", ondelete="SET NULL"), nullable=True, index=True
    )
    action: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    outcome: Mapped[str] = mapped_column(String(20), nullable=False)
    actor_auth_method: Mapped[str | None] = mapped_column(String(20), nullable=True)
    event_metadata: Mapped[str] = mapped_column(Text, nullable=False, default="{}", server_default="{}")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, server_default=func.now(), index=True
    )
