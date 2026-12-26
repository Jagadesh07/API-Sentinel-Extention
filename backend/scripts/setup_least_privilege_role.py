"""Provision a least-privilege PostgreSQL runtime role (`api_sentinel_app`) on Neon.

Uses DIRECT_DATABASE_URL (administrative/migration role) to create or update
`api_sentinel_app` with minimal DML permissions on vault tables only:
- LOGIN, NOSUPERUSER, NOCREATEDB, NOCREATEROLE, NOBYPASSRLS
- CONNECT on current database, USAGE on schema public
- SELECT, INSERT, UPDATE, DELETE ONLY on the 6 vault tables
- USAGE, SELECT on the vault table sequences
- NO CREATE/DROP/ALTER/TRUNCATE, NO ownership, NO access to alembic_version

Generates a cryptographically secure random password and writes the resulting
pooled connection URL ONLY to local `.env` (DATABASE_URL) without printing secrets.
Preserves DIRECT_DATABASE_URL unchanged for Alembic migrations and recovery.
"""
from __future__ import annotations

import json
import os
import secrets
import sys
from pathlib import Path
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

from sqlalchemy import create_engine, text
from sqlalchemy.exc import ProgrammingError

from backend.app.db import get_migration_url, normalize_postgres_url, postgres_connect_args

APP_ROLE = "api_sentinel_app"
VAULT_TABLES = (
    "vault_users",
    "vault_auth_identities",
    "vault_sessions",
    "vault_google_states",
    "api_keys",
    "vault_audit_events",
)
VAULT_SEQUENCES = (
    "vault_users_id_seq",
    "vault_auth_identities_id_seq",
    "api_keys_id_seq",
    "vault_audit_events_id_seq",
)


def _with_verify_full(raw_url: str) -> str:
    p = urlsplit(raw_url.strip())
    qs = [(k, v) for k, v in parse_qsl(p.query, keep_blank_values=True) if k.lower() != "sslmode"]
    qs.append(("sslmode", "verify-full"))
    return urlunsplit((p.scheme, p.netloc, p.path, urlencode(qs), p.fragment))


def _build_role_url(pooled_template: str, role: str, password: str) -> str:
    p = urlsplit(_with_verify_full(pooled_template))
    host_port = p.netloc.rsplit("@", 1)[-1]
    encoded_user = quote(role, safe="")
    encoded_pw = quote(password, safe="")
    return urlunsplit((p.scheme, f"{encoded_user}:{encoded_pw}@{host_port}", p.path, p.query, p.fragment))


def _update_env(updates: dict[str, str], env_path: Path = Path(".env")) -> None:
    lines = env_path.read_text(encoding="utf-8").splitlines() if env_path.exists() else []
    filtered = [
        ln for ln in lines if not any(ln.lstrip().startswith(f"{k}=") for k in updates)
    ]
    for k, v in updates.items():
        filtered.append(f"{k}={v}")
    env_path.write_text("\n".join(filtered) + "\n", encoding="utf-8")


def provision_app_role(*, update_local_env: bool = True) -> dict:
    admin_url = normalize_postgres_url(_with_verify_full(get_migration_url()), require_tls_for_remote=True)
    pooled_raw = (os.getenv("DATABASE_URL") or "").strip()
    if not pooled_raw:
        raise RuntimeError("DATABASE_URL must be set to derive the pooled endpoint host.")
    # Preserve pooled endpoint hostname even if DATABASE_URL already uses api_sentinel_app.
    app_password = secrets.token_urlsafe(32)

    admin_engine = create_engine(
        admin_url,
        future=True,
        connect_args=postgres_connect_args(admin_url, connect_timeout=15, pooled=False),
    )

    try:
        with admin_engine.begin() as conn:
            db_name = conn.execute(text("SELECT current_database()")).scalar_one()
            exists = conn.execute(
                text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": APP_ROLE}
            ).scalar_one_or_none()
            # psycopg/pg handles literal safely; password is CSPRNG urlsafe base64 (alnum, -, _)
            escaped_pw = app_password.replace("'", "''")
            if not exists:
                conn.execute(
                    text(
                        f"CREATE ROLE {APP_ROLE} WITH LOGIN NOSUPERUSER NOCREATEDB "
                        f"NOCREATEROLE NOBYPASSRLS NOREPLICATION PASSWORD '{escaped_pw}'"
                    )
                )
            else:
                conn.execute(
                    text(
                        f"ALTER ROLE {APP_ROLE} WITH LOGIN NOSUPERUSER NOCREATEDB "
                        f"NOCREATEROLE NOBYPASSRLS NOREPLICATION PASSWORD '{escaped_pw}'"
                    )
                )

            # Enforce least privilege on database, schema, tables, and sequences
            conn.execute(text(f'REVOKE ALL ON DATABASE "{db_name}" FROM {APP_ROLE}'))
            conn.execute(text(f'GRANT CONNECT ON DATABASE "{db_name}" TO {APP_ROLE}'))
            conn.execute(text(f"REVOKE ALL ON SCHEMA public FROM {APP_ROLE}"))
            conn.execute(text(f"GRANT USAGE ON SCHEMA public TO {APP_ROLE}"))
            conn.execute(text(f"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {APP_ROLE}"))
            conn.execute(text(f"REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM {APP_ROLE}"))

            for tbl in VAULT_TABLES:
                conn.execute(
                    text(f'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public."{tbl}" TO {APP_ROLE}')
                )
            for seq in VAULT_SEQUENCES:
                conn.execute(text(f'GRANT USAGE, SELECT ON SEQUENCE public."{seq}" TO {APP_ROLE}'))

            # Explicitly ensure alembic_version is inaccessible for writes (and reads)
            conn.execute(text(f'REVOKE ALL ON TABLE public."alembic_version" FROM {APP_ROLE}'))

            attrs = conn.execute(
                text(
                    "SELECT rolsuper, rolcreatedb, rolcreaterole, rolbypassrls, rolcanlogin "
                    "FROM pg_roles WHERE rolname = :r"
                ),
                {"r": APP_ROLE},
            ).fetchone()
    finally:
        admin_engine.dispose()

    pooled_app_url = _build_role_url(pooled_raw, APP_ROLE, app_password)
    pooled_app_norm = normalize_postgres_url(pooled_app_url, require_tls_for_remote=True)

    # Verify restricted role permissions live!
    app_engine = create_engine(
        pooled_app_norm,
        future=True,
        connect_args=postgres_connect_args(pooled_app_norm, connect_timeout=15, pooled=True),
    )
    checks: dict[str, bool] = {}
    try:
        # 1. Ordinary read works
        with app_engine.connect() as conn:
            checks["read_vault_users"] = conn.execute(text("SELECT COUNT(*) FROM vault_users")).scalar_one() >= 1
            checks["read_api_keys"] = conn.execute(text("SELECT COUNT(*) FROM api_keys")).scalar_one() >= 1

        # 2. DDL CREATE TABLE rejected
        try:
            with app_engine.begin() as conn:
                conn.execute(text("CREATE TABLE public._should_fail_priv_check (id INT)"))
            checks["create_table_denied"] = False
        except ProgrammingError:
            checks["create_table_denied"] = True

        # 3. DDL DROP TABLE rejected
        try:
            with app_engine.begin() as conn:
                conn.execute(text("DROP TABLE public.api_keys"))
            checks["drop_table_denied"] = False
        except ProgrammingError:
            checks["drop_table_denied"] = True

        # 4. Access to alembic_version rejected
        try:
            with app_engine.connect() as conn:
                conn.execute(text("SELECT version_num FROM alembic_version")).fetchall()
            checks["alembic_version_denied"] = False
        except ProgrammingError:
            checks["alembic_version_denied"] = True

        # 5. TRUNCATE rejected
        try:
            with app_engine.begin() as conn:
                conn.execute(text("TRUNCATE TABLE public.vault_audit_events"))
            checks["truncate_denied"] = False
        except ProgrammingError:
            checks["truncate_denied"] = True
    finally:
        app_engine.dispose()

    if not all(checks.values()):
        raise RuntimeError(f"Least-privilege verification failed: {checks}")

    if update_local_env:
        _update_env(
            {
                "DATABASE_URL": pooled_app_url,
                "DIRECT_DATABASE_URL": _with_verify_full(os.environ["DIRECT_DATABASE_URL"]),
            }
        )

    return {
        "role": APP_ROLE,
        "role_attrs": {
            "superuser": bool(attrs[0]),
            "createdb": bool(attrs[1]),
            "createrole": bool(attrs[2]),
            "bypassrls": bool(attrs[3]),
            "canlogin": bool(attrs[4]),
        },
        "granted_tables": list(VAULT_TABLES),
        "granted_sequences": list(VAULT_SEQUENCES),
        "checks": checks,
        "env_updated": update_local_env,
        "tls_mode": "verify-full",
    }


def main() -> int:
    try:
        result = provision_app_role(update_local_env="--apply" in sys.argv)
    except Exception as exc:
        print(json.dumps({"status": "error", "detail": str(exc)}, indent=2), file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
