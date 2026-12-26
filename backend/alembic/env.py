"""Alembic environment for API-Sentinel Vault migrations.

Prefers DIRECT_DATABASE_URL (Neon direct connection) and falls back to DATABASE_URL.
Supports `-x url=<sqlalchemy_url>` exclusively for isolated local migration testing.
Never prints or logs database credentials.
"""
from __future__ import annotations

from logging.config import fileConfig

from alembic import context
from sqlalchemy import create_engine, pool

from backend.app.db import get_migration_url, normalize_postgres_url, postgres_connect_args
from backend.app.vault_models import VaultBase

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = VaultBase.metadata


def _resolve_url() -> str:
    x_args = context.get_x_argument(as_dictionary=True)
    if "url" in x_args and x_args["url"]:
        raw = x_args["url"].strip()
        if raw.startswith("sqlite:"):
            return raw
        return normalize_postgres_url(raw, require_tls_for_remote=True)
    return get_migration_url()


def run_migrations_offline() -> None:
    x_args = context.get_x_argument(as_dictionary=True)
    if "dialect" in x_args and x_args["dialect"]:
        dialect = x_args["dialect"].strip()
        context.configure(
            dialect_name=dialect,
            target_metadata=target_metadata,
            literal_binds=True,
            compare_type=True,
            compare_server_default=True,
        )
    else:
        url = _resolve_url()
        context.configure(
            url=url,
            target_metadata=target_metadata,
            literal_binds=True,
            dialect_opts={"paramstyle": "named"},
            compare_type=True,
            compare_server_default=True,
        )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    url = _resolve_url()
    is_sqlite = url.startswith("sqlite:")
    connect_args = {} if is_sqlite else postgres_connect_args(url, connect_timeout=15, pooled=False)
    connectable = create_engine(
        url,
        poolclass=pool.NullPool,
        connect_args=connect_args,
        future=True,
    )

    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
            compare_server_default=True,
            render_as_batch=is_sqlite,
        )

        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
