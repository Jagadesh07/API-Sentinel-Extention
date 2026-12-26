"""Initial Neon PostgreSQL schema for the API-Sentinel Vault.

Revision ID: 0001_initial_vault_schema
Revises: None
Create Date: 2026-12-26
"""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0001_initial_vault_schema"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "vault_users",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("username", sa.String(length=120), nullable=False),
        sa.Column("email", sa.String(length=320), nullable=True),
        sa.Column("display_name", sa.String(length=200), nullable=False, server_default=""),
        sa.Column("password_hash", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("username", name="uq_vault_users_username"),
    )
    op.create_index("ix_vault_users_username", "vault_users", ["username"], unique=True)
    op.create_index("ix_vault_users_email", "vault_users", ["email"], unique=False)

    op.create_table(
        "vault_auth_identities",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("vault_users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("provider_subject", sa.String(length=255), nullable=False),
        sa.Column("email", sa.String(length=320), nullable=False, server_default=""),
        sa.Column("email_verified", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("display_name", sa.String(length=200), nullable=False, server_default=""),
        sa.Column("picture", sa.Text(), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("provider", "provider_subject", name="uq_vault_auth_provider_subject"),
        sa.CheckConstraint("provider IN ('google')", name="ck_vault_auth_provider"),
    )
    op.create_index("ix_vault_auth_identities_user_id", "vault_auth_identities", ["user_id"], unique=False)

    op.create_table(
        "vault_sessions",
        sa.Column("token_hash", sa.String(length=64), primary_key=True),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("vault_users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("auth_method", sa.String(length=20), nullable=False, server_default="local"),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("reauth_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint("auth_method IN ('local', 'google')", name="ck_vault_sessions_auth_method"),
    )
    op.create_index("ix_vault_sessions_user_id", "vault_sessions", ["user_id"], unique=False)
    op.create_index("ix_vault_sessions_expires_at", "vault_sessions", ["expires_at"], unique=False)

    op.create_table(
        "vault_google_states",
        sa.Column("state_hash", sa.String(length=64), primary_key=True),
        sa.Column("nonce", sa.String(length=128), nullable=False),
        sa.Column("purpose", sa.String(length=20), nullable=False, server_default="login"),
        sa.Column("expected_user_id", sa.Integer(), sa.ForeignKey("vault_users.id", ondelete="CASCADE"), nullable=True),
        sa.Column("target_session_hash", sa.String(length=64), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("token_encrypted", sa.Text(), nullable=True),
        sa.Column("error", sa.String(length=255), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint("purpose IN ('login', 'reauth')", name="ck_vault_google_states_purpose"),
    )
    op.create_index("ix_vault_google_states_expires_at", "vault_google_states", ["expires_at"], unique=False)

    op.create_table(
        "api_keys",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("vault_users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("provider", sa.String(length=120), nullable=False),
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("encrypted_key", sa.Text(), nullable=False),
        sa.Column("masked_identifier", sa.String(length=64), nullable=False, server_default="••••••••••••••••"),
        sa.Column("environment", sa.String(length=40), nullable=False, server_default="production"),
        sa.Column("key_origin", sa.String(length=32), nullable=False, server_default="imported"),
        sa.Column("scopes", sa.Text(), nullable=False, server_default=""),
        sa.Column("encryption_key_version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("idempotency_key", sa.String(length=128), nullable=True),
        sa.Column("expiry_date", sa.String(length=10), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("lifecycle_status", sa.String(length=20), nullable=False, server_default="ACTIVE"),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("user_id", "idempotency_key", name="uq_api_keys_user_idempotency"),
        sa.CheckConstraint(
            "environment IN ('development', 'staging', 'production', 'testing')",
            name="ck_api_keys_environment",
        ),
        sa.CheckConstraint("key_origin IN ('imported', 'generated')", name="ck_api_keys_origin"),
        sa.CheckConstraint(
            "lifecycle_status IN ('ACTIVE', 'REVOKED', 'ROTATED')",
            name="ck_api_keys_lifecycle_status",
        ),
        sa.CheckConstraint("encryption_key_version >= 1", name="ck_api_keys_enc_version_positive"),
    )
    op.create_index("ix_api_keys_user_id", "api_keys", ["user_id"], unique=False)
    op.create_index("ix_api_keys_expires_at", "api_keys", ["expires_at"], unique=False)
    op.create_index("ix_api_keys_user_updated", "api_keys", ["user_id", "updated_at"], unique=False)
    op.create_index("ix_api_keys_user_provider", "api_keys", ["user_id", "provider"], unique=False)
    op.create_index("ix_api_keys_user_lifecycle", "api_keys", ["user_id", "lifecycle_status"], unique=False)

    op.create_table(
        "vault_audit_events",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("vault_users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("api_key_id", sa.Integer(), sa.ForeignKey("api_keys.id", ondelete="SET NULL"), nullable=True),
        sa.Column("action", sa.String(length=64), nullable=False),
        sa.Column("outcome", sa.String(length=20), nullable=False),
        sa.Column("actor_auth_method", sa.String(length=20), nullable=True),
        sa.Column("event_metadata", sa.Text(), nullable=False, server_default="{}"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint("outcome IN ('success', 'denied', 'error')", name="ck_vault_audit_outcome"),
    )
    op.create_index("ix_vault_audit_events_user_id", "vault_audit_events", ["user_id"], unique=False)
    op.create_index("ix_vault_audit_events_api_key_id", "vault_audit_events", ["api_key_id"], unique=False)
    op.create_index("ix_vault_audit_events_action", "vault_audit_events", ["action"], unique=False)
    op.create_index("ix_vault_audit_events_created_at", "vault_audit_events", ["created_at"], unique=False)
    op.create_index("ix_vault_audit_user_created", "vault_audit_events", ["user_id", "created_at"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_vault_audit_user_created", table_name="vault_audit_events")
    op.drop_index("ix_vault_audit_events_created_at", table_name="vault_audit_events")
    op.drop_index("ix_vault_audit_events_action", table_name="vault_audit_events")
    op.drop_index("ix_vault_audit_events_api_key_id", table_name="vault_audit_events")
    op.drop_index("ix_vault_audit_events_user_id", table_name="vault_audit_events")
    op.drop_table("vault_audit_events")

    op.drop_index("ix_api_keys_user_lifecycle", table_name="api_keys")
    op.drop_index("ix_api_keys_user_provider", table_name="api_keys")
    op.drop_index("ix_api_keys_user_updated", table_name="api_keys")
    op.drop_index("ix_api_keys_expires_at", table_name="api_keys")
    op.drop_index("ix_api_keys_user_id", table_name="api_keys")
    op.drop_table("api_keys")

    op.drop_index("ix_vault_google_states_expires_at", table_name="vault_google_states")
    op.drop_table("vault_google_states")

    op.drop_index("ix_vault_sessions_expires_at", table_name="vault_sessions")
    op.drop_index("ix_vault_sessions_user_id", table_name="vault_sessions")
    op.drop_table("vault_sessions")

    op.drop_index("ix_vault_auth_identities_user_id", table_name="vault_auth_identities")
    op.drop_table("vault_auth_identities")

    op.drop_index("ix_vault_users_email", table_name="vault_users")
    op.drop_index("ix_vault_users_username", table_name="vault_users")
    op.drop_table("vault_users")
