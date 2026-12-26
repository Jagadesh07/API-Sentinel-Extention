"""Comprehensive automated tests for Neon PostgreSQL vault architecture, security, and migration.

All tests use synthetic credentials and isolated temporary databases.
Real Neon live-persistence checks require DATABASE_URL / DIRECT_DATABASE_URL and
are run separately against an authorized Neon test branch.
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session
from sqlalchemy.schema import CreateTable

from backend.app import db, storage, vault_crypto, vault_service
from backend.app.main import app
from backend.app.rate_limit import vault_rate_limiter
from backend.app.vault_models import ApiKey, VaultAuditEvent, VaultAuthIdentity, VaultBase, VaultUser
from backend.scripts.migrate_sqlite_vault_to_postgres import run_migration

ROOT = Path(__file__).resolve().parents[2]
SYNTHETIC_SECRET_A = "sk-synthetic_test_key_ALPHA_987654321"
SYNTHETIC_SECRET_ROTATED = "sk-synthetic_test_key_BETA_123456789"
SYNTHETIC_PW_A = "StrongSyntheticPassword#1"
SYNTHETIC_PW_B = "StrongSyntheticPassword#2"


@pytest.fixture
def isolated_vault(monkeypatch, tmp_path):
    db.dispose_engine()
    vault_rate_limiter.reset()
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("DIRECT_DATABASE_URL", raising=False)
    monkeypatch.delenv("API_SENTINEL_VAULT_ACTIVE_VERSION", raising=False)
    monkeypatch.delenv("API_SENTINEL_VAULT_KEY_V2", raising=False)
    monkeypatch.setenv("API_SENTINEL_VAULT_DB_MODE", "sqlite")
    monkeypatch.setattr(storage, "DB_PATH", tmp_path / "vault_test.db")
    monkeypatch.setenv("API_SENTINEL_VAULT_KEY", Fernet.generate_key().decode())
    client = TestClient(app)
    yield client, tmp_path / "vault_test.db"
    db.dispose_engine()
    vault_rate_limiter.reset()


def _register_and_login(client: TestClient, username: str, password: str) -> str:
    r = client.post("/vault/auth/register", json={"username": username, "password": password})
    assert r.status_code == 201
    login = client.post("/vault/auth/login", json={"username": username, "password": password})
    assert login.status_code == 200
    assert "no-store" in login.headers.get("cache-control", "")
    return login.json()["access_token"]


def test_postgres_url_normalization_and_tls_enforcement():
    # Normalizes postgres:// -> postgresql+psycopg:// and enforces sslmode=verify-full for remote hosts
    norm = db.normalize_postgres_url("postgres://user:pass@ep-cool-pooler.neon.tech/neondb")
    assert norm.startswith("postgresql+psycopg://")
    assert "sslmode=verify-full" in norm

    # Preserves stronger sslmode and channel_binding params
    norm2 = db.normalize_postgres_url(
        "postgresql://user:pass@ep-cool.neon.tech/neondb?sslmode=verify-full&channel_binding=require"
    )
    assert "sslmode=verify-full" in norm2
    assert "channel_binding=require" in norm2

    # Rejects disabling TLS on remote hosts
    with pytest.raises(db.VaultConfigurationError):
        db.normalize_postgres_url("postgresql://user:pass@ep-cool.neon.tech/neondb?sslmode=disable")

    # Rejects non-Postgres schemes
    with pytest.raises(db.VaultConfigurationError):
        db.normalize_postgres_url("mysql://user:pass@example.com/db")

    # Redaction never leaks password or host
    redacted = db.redact_url("postgresql://secretuser:supersecret@ep-cool.neon.tech/neondb?sslmode=require")
    assert "supersecret" not in redacted
    assert "secretuser" not in redacted
    assert "ep-cool" not in redacted


def test_fail_closed_when_unconfigured_and_conflicting_env(monkeypatch, tmp_path):
    db.dispose_engine()
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("API_SENTINEL_VAULT_DB_MODE", raising=False)
    monkeypatch.setattr(storage, "DB_PATH", tmp_path / "should_not_exist.db")

    client = TestClient(app)
    h = client.get("/health")
    assert h.status_code == 200
    assert h.json()["database"]["status"] == "not_configured"
    assert h.json()["database"]["ready"] is False
    assert client.get("/health/ready").status_code == 503

    resp = client.post("/vault/auth/register", json={"username": "alice", "password": SYNTHETIC_PW_A})
    assert resp.status_code == 503
    assert not (tmp_path / "should_not_exist.db").exists()

    # Conflicting DATABASE_URL + sqlite override must fail closed
    monkeypatch.setenv("DATABASE_URL", "postgresql://u:p@ep-test.neon.tech/neondb?sslmode=require")
    monkeypatch.setenv("API_SENTINEL_VAULT_DB_MODE", "sqlite")
    with pytest.raises(db.VaultConfigurationError):
        db.get_vault_db_mode()
    db.dispose_engine()


def test_postgresql_ddl_and_alembic_migrations(tmp_path, capsys):
    # Compile all ORM tables against the PostgreSQL dialect
    pg_dialect = postgresql.dialect()
    for table in VaultBase.metadata.sorted_tables:
        ddl = str(CreateTable(table).compile(dialect=pg_dialect))
        assert table.name in ddl

    # Offline PostgreSQL Alembic SQL generation
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "backend" / "alembic"))
    cfg.cmd_opts = type("Opts", (), {"x": ["dialect=postgresql"]})()
    command.upgrade(cfg, "head", sql=True)
    sql_out = capsys.readouterr().out
    for table_name in (
        "vault_users",
        "vault_auth_identities",
        "vault_sessions",
        "vault_google_states",
        "api_keys",
        "vault_audit_events",
    ):
        assert f"CREATE TABLE {table_name}" in sql_out
    assert "TIMESTAMP WITH TIME ZONE" in sql_out

    # Online Alembic upgrade -> downgrade -> upgrade on clean temp SQLite DB
    mig_db = tmp_path / "alembic_test.db"
    cfg_online = Config(str(ROOT / "alembic.ini"))
    cfg_online.set_main_option("script_location", str(ROOT / "backend" / "alembic"))
    cfg_online.cmd_opts = type("Opts", (), {"x": [f"url=sqlite:///{mig_db.as_posix()}"]})()
    command.upgrade(cfg_online, "head")
    command.downgrade(cfg_online, "base")
    command.upgrade(cfg_online, "head")

    with sqlite3.connect(mig_db) as con:
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert {"vault_users", "vault_auth_identities", "vault_sessions", "api_keys", "vault_audit_events"} <= tables


def test_full_vault_crud_isolation_idempotency_restart_and_audit(isolated_vault):
    client, db_path = isolated_vault

    # Health check returns sanitized metadata
    health = client.get("/health/ready")
    assert health.status_code == 200
    body = health.json()
    assert body["ready"] is True
    assert body["database"]["status"] == "connected"
    assert "no-store" in health.headers.get("cache-control", "")
    assert str(db_path) not in json.dumps(body)

    token_a = _register_and_login(client, "alice", SYNTHETIC_PW_A)
    token_b = _register_and_login(client, "bob", SYNTHETIC_PW_B)
    headers_a = {"Authorization": f"Bearer {token_a}"}
    headers_b = {"Authorization": f"Bearer {token_b}"}

    # Duplicate username rejected
    dup_user = client.post("/vault/auth/register", json={"username": "alice", "password": SYNTHETIC_PW_A})
    assert dup_user.status_code == 400

    # Invalid input rejected
    assert client.post(
        "/vault/keys/import",
        headers=headers_a,
        json={"provider": "GitHub", "name": "BadEnv", "api_key": SYNTHETIC_SECRET_A, "environment": "invalid"},
    ).status_code == 400
    assert client.post(
        "/vault/keys/import",
        headers=headers_a,
        json={"provider": "GitHub", "name": "BadDate", "api_key": SYNTHETIC_SECRET_A, "expiry_date": "not-a-date"},
    ).status_code == 400

    # Import key with idempotency protection
    imp_headers = {**headers_a, "Idempotency-Key": "idem-create-001"}
    payload = {
        "provider": "GitHub",
        "name": "CI Token",
        "api_key": SYNTHETIC_SECRET_A,
        "description": "Synthetic CI key",
        "environment": "staging",
        "scopes": "read:repo",
        "expiry_date": "2099-12-31",
    }
    created1 = client.post("/vault/keys/import", headers=imp_headers, json=payload)
    assert created1.status_code == 201
    key_data = created1.json()
    key_id = key_data["id"]
    assert "encrypted_key" not in key_data
    assert SYNTHETIC_SECRET_A not in json.dumps(key_data)
    assert key_data["key_origin"] == "imported"
    assert key_data["environment"] == "staging"

    # Retry with same idempotency key returns same record without duplicate
    created2 = client.post("/vault/keys/import", headers=imp_headers, json=payload)
    assert created2.status_code == 201
    assert created2.json()["id"] == key_id
    assert len(client.get("/vault/keys", headers=headers_a).json()) == 1

    # Confirm ciphertext is stored encrypted at rest
    with sqlite3.connect(db_path) as con:
        stored_cipher = con.execute("SELECT encrypted_key FROM api_keys WHERE id = ?", (key_id,)).fetchone()[0]
    assert stored_cipher != SYNTHETIC_SECRET_A
    assert SYNTHETIC_SECRET_A not in stored_cipher

    # Internal key generation refuses third-party provider spoofing
    bad_gen = client.post(
        "/vault/keys/generate",
        headers=headers_a,
        json={"provider": "OpenAI", "name": "Fake OpenAI"},
    )
    assert bad_gen.status_code == 400

    # Internal key generation succeeds and returns one-time asv_ secret
    gen = client.post(
        "/vault/keys/generate",
        headers={**headers_a, "Idempotency-Key": "idem-gen-001"},
        json={"provider": "API-Sentinel", "name": "Internal Runner", "environment": "production"},
    )
    assert gen.status_code == 201
    gen_data = gen.json()
    gen_id = gen_data["id"]
    assert gen_data["api_key"].startswith("asv_")
    assert gen_data["key_origin"] == "generated"
    # Replayed generate does not re-emit secret
    gen_replay = client.post(
        "/vault/keys/generate",
        headers={**headers_a, "Idempotency-Key": "idem-gen-001"},
        json={"provider": "API-Sentinel", "name": "Internal Runner", "environment": "production"},
    )
    assert gen_replay.status_code == 201
    assert "api_key" not in gen_replay.json()

    # Restart simulation: dispose engine completely and re-authenticate
    db.dispose_engine()
    token_a2 = _register_and_login_existing(client, "alice", SYNTHETIC_PW_A)
    headers_a2 = {"Authorization": f"Bearer {token_a2}"}
    listed = client.get("/vault/keys", headers=headers_a2).json()
    assert len(listed) == 2
    assert SYNTHETIC_SECRET_A not in json.dumps(listed)

    # User isolation (BOLA protection): Bob cannot view, edit, reveal, rotate, revoke, or delete Alice's key
    assert client.get("/vault/keys", headers=headers_b).json() == []
    assert client.get(f"/vault/keys/{key_id}", headers=headers_b).status_code == 404
    assert client.patch(f"/vault/keys/{key_id}", headers=headers_b, json={"name": "Hijacked"}).status_code == 404
    assert client.post(f"/vault/keys/{key_id}/revoke", headers=headers_b).status_code == 404
    assert client.post(f"/vault/keys/{key_id}/rotate", headers=headers_b, json={"api_key": "x"}).status_code == 404
    assert client.delete(f"/vault/keys/{key_id}", headers=headers_b).status_code == 404
    assert client.post("/vault/auth/reauth", headers=headers_b, json={"username": "", "password": SYNTHETIC_PW_B}).status_code == 200
    assert client.post(f"/vault/keys/{key_id}/reveal", headers=headers_b).status_code == 404

    # Reveal requires fresh re-authentication for Alice
    assert client.post(f"/vault/keys/{key_id}/reveal", headers=headers_a2).status_code == 401
    assert client.post("/vault/auth/reauth", headers=headers_a2, json={"username": "", "password": SYNTHETIC_PW_A}).status_code == 200
    rev = client.post(f"/vault/keys/{key_id}/reveal", headers=headers_a2)
    assert rev.status_code == 200
    assert rev.json()["api_key"] == SYNTHETIC_SECRET_A
    assert "no-store" in rev.headers.get("cache-control", "")

    # Edit metadata and clear expiry_date
    patched = client.patch(
        f"/vault/keys/{key_id}",
        headers=headers_a2,
        json={"name": "CI Token v2", "environment": "production", "expiry_date": None},
    )
    assert patched.status_code == 200
    assert patched.json()["name"] == "CI Token v2"
    assert patched.json()["expiry_date"] is None
    assert patched.json()["status"] == "NO EXPIRY"

    # Rotate imported key requires replacement secret
    assert client.post(f"/vault/keys/{key_id}/rotate", headers=headers_a2, json={}).status_code == 400
    rot_imp = client.post(
        f"/vault/keys/{key_id}/rotate",
        headers=headers_a2,
        json={"api_key": SYNTHETIC_SECRET_ROTATED},
    )
    assert rot_imp.status_code == 200
    assert client.post(f"/vault/keys/{key_id}/reveal", headers=headers_a2).json()["api_key"] == SYNTHETIC_SECRET_ROTATED

    # Rotate generated key mints new secret automatically
    rot_gen = client.post(f"/vault/keys/{gen_id}/rotate", headers=headers_a2, json={})
    assert rot_gen.status_code == 200
    assert rot_gen.json()["api_key"].startswith("asv_")
    assert rot_gen.json()["api_key"] != gen_data["api_key"]

    # Revoke blocks reveal and rotation
    revoked = client.post(f"/vault/keys/{key_id}/revoke", headers=headers_a2)
    assert revoked.status_code == 200
    assert revoked.json()["status"] == "REVOKED"
    assert client.post(f"/vault/keys/{key_id}/reveal", headers=headers_a2).status_code == 400
    assert client.post(f"/vault/keys/{key_id}/rotate", headers=headers_a2, json={"api_key": "newval"}).status_code == 400

    # Delete removes row permanently
    assert client.delete(f"/vault/keys/{key_id}", headers=headers_a2).status_code == 204
    assert client.get(f"/vault/keys/{key_id}", headers=headers_a2).status_code == 404

    # Failed login logs audit event without secrets
    bad_login = client.post("/vault/auth/login", json={"username": "alice", "password": "wrong-password"})
    assert bad_login.status_code == 401

    # Verify audit trail contains no plaintext secrets/passwords
    audit_resp = client.get("/vault/audit?limit=100", headers=headers_a2)
    assert audit_resp.status_code == 200
    audit_dump = json.dumps(audit_resp.json())
    assert SYNTHETIC_SECRET_A not in audit_dump
    assert SYNTHETIC_SECRET_ROTATED not in audit_dump
    assert SYNTHETIC_PW_A not in audit_dump
    actions = {e["action"] for e in audit_resp.json()}
    assert {"AUTH_REGISTER", "AUTH_LOGIN", "KEY_IMPORTED", "KEY_GENERATED", "KEY_REVEALED", "KEY_UPDATED", "KEY_ROTATED", "KEY_REVOKED", "KEY_DELETED", "AUTH_LOGIN_FAILED"} <= actions

    # Ensure Bob's forbidden attempt was logged on Bob's audit stream
    bob_audit = client.get("/vault/audit?limit=50", headers=headers_b).json()
    assert any(e["action"] == "AUTH_FORBIDDEN" for e in bob_audit)


def _register_and_login_existing(client: TestClient, username: str, password: str) -> str:
    login = client.post("/vault/auth/login", json={"username": username, "password": password})
    assert login.status_code == 200
    return login.json()["access_token"]


def test_google_only_account_reauth_flow(isolated_vault):
    client, _db_path = isolated_vault

    # Create Google-only login
    with db.session_scope() as session:
        state, _nonce = vault_service.create_google_state(session, purpose="login")
    with db.session_scope() as session:
        vault_service.complete_google_login(session, state, "sub-google-999", "guser@example.test", "G User", "")
    with db.session_scope() as session:
        token = vault_service.google_login_result(session, state)["access_token"]

    headers = {"Authorization": f"Bearer {token}"}
    me = client.get("/vault/auth/me", headers=headers).json()
    assert me["requires_google_reauth"] is True

    created = client.post(
        "/vault/keys/import",
        headers=headers,
        json={"provider": "Stripe", "name": "Webhook", "api_key": SYNTHETIC_SECRET_A},
    ).json()

    # Password re-auth is rejected for Google-only accounts
    assert client.post("/vault/auth/reauth", headers=headers, json={"username": "", "password": "any"}).status_code == 401
    # Reveal without Google re-auth is rejected
    assert client.post(f"/vault/keys/{created['id']}/reveal", headers=headers).status_code == 401

    # Mismatched Google subject fails re-auth
    with db.session_scope() as session:
        r_state, _ = vault_service.create_google_state(
            session, purpose="reauth", expected_user_id=me["id"], target_session_token=token
        )
    with db.session_scope() as session:
        with pytest.raises(PermissionError):
            vault_service.complete_google_login(session, r_state, "sub-WRONG-USER", "other@example.test")

    # Matching Google subject enables reveal for that session
    with db.session_scope() as session:
        r_state2, _ = vault_service.create_google_state(
            session, purpose="reauth", expected_user_id=me["id"], target_session_token=token
        )
    with db.session_scope() as session:
        vault_service.complete_google_login(session, r_state2, "sub-google-999", "guser@example.test")
    poll = client.get(f"/vault/auth/google/poll?state={r_state2}")
    assert poll.status_code == 200 and poll.json()["status"] == "complete"

    rev = client.post(f"/vault/keys/{created['id']}/reveal", headers=headers)
    assert rev.status_code == 200 and rev.json()["api_key"] == SYNTHETIC_SECRET_A


def test_versioned_encryption_key_rotation(isolated_vault, monkeypatch):
    _client, _db_path = isolated_vault
    with db.session_scope() as session:
        vault_service.register_user(session, "rotator", SYNTHETIC_PW_A)
        token = vault_service.login_user(session, "rotator", SYNTHETIC_PW_A)
        uid = vault_service.current_user_id(session, token)
        saved = vault_service.save_key(
            session, uid, {"provider": "Custom", "name": "V1 Key", "api_key": SYNTHETIC_SECRET_A}
        )
        assert saved["encryption_key_version"] == 1

    # Add V2 key and rotate ciphertext without losing V1 compatibility
    monkeypatch.setenv("API_SENTINEL_VAULT_KEY_V2", Fernet.generate_key().decode())
    monkeypatch.setenv("API_SENTINEL_VAULT_ACTIVE_VERSION", "2")

    with db.session_scope() as session:
        stats = vault_service.reencrypt_to_active_version(session)
        assert stats == {"reencrypted": 1, "skipped": 0, "active_version": 2}
        assert vault_service.reveal_key(session, uid, saved["id"]) == SYNTHETIC_SECRET_A
        row = session.get(ApiKey, saved["id"])
        assert row is not None and row.encryption_key_version == 2


def test_database_outage_and_transaction_rollback(isolated_vault, monkeypatch):
    client, _db_path = isolated_vault
    token = _register_and_login(client, "resilient", SYNTHETIC_PW_A)
    headers = {"Authorization": f"Bearer {token}"}

    # Simulate PostgreSQL/DB outage during write -> 503, no silent fallback
    def broken_db():
        raise db.VaultDatabaseUnavailableError("Vault database is currently unavailable. No changes were saved.")

    app.dependency_overrides[db.get_db] = broken_db
    try:
        resp = client.post(
            "/vault/keys/import",
            headers=headers,
            json={"provider": "GitHub", "name": "OutageKey", "api_key": SYNTHETIC_SECRET_A},
        )
        assert resp.status_code == 503
        assert "no changes were saved" in resp.json()["detail"].lower()
    finally:
        app.dependency_overrides.pop(db.get_db, None)

    # Failed transaction rolls back cleanly and wraps OperationalError as VaultDatabaseUnavailableError
    with pytest.raises(db.VaultDatabaseUnavailableError):
        with db.session_scope() as session:
            session.add(
                VaultUser(
                    username="should_rollback",
                    password_hash=vault_crypto.hash_password(SYNTHETIC_PW_A),
                )
            )
            session.flush()
            raise OperationalError("SELECT 1", {}, Exception("simulated drop"))

    with db.session_scope() as session:
        assert session.execute(select(VaultUser).where(VaultUser.username == "should_rollback")).scalar_one_or_none() is None


def test_rate_limiting_protects_login(isolated_vault):
    client, _db_path = isolated_vault
    vault_rate_limiter.reset()
    statuses = [
        client.post("/vault/auth/login", json={"username": "nobody", "password": "wrong"}).status_code
        for _ in range(16)
    ]
    assert 429 in statuses


def test_sqlite_to_postgres_migration_utility_dry_run_apply_and_idempotency(tmp_path, monkeypatch):
    vault_key = Fernet.generate_key().decode()
    monkeypatch.setenv("API_SENTINEL_VAULT_KEY", vault_key)
    cipher = Fernet(vault_key.encode()).encrypt(SYNTHETIC_SECRET_A.encode()).decode()

    legacy_db = tmp_path / "legacy_api_sentinel.db"
    with sqlite3.connect(legacy_db) as con:
        con.execute("CREATE TABLE vault_users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT, created_at TEXT)")
        con.execute("CREATE TABLE vault_google_identities (subject TEXT PRIMARY KEY, user_id INTEGER UNIQUE, email TEXT, name TEXT, picture TEXT)")
        con.execute(
            "CREATE TABLE api_keys (id INTEGER PRIMARY KEY, user_id INTEGER, provider TEXT, name TEXT, description TEXT, encrypted_key TEXT, created_at TEXT, updated_at TEXT, expiry_date TEXT, scopes TEXT)"
        )
        con.execute(
            "INSERT INTO vault_users VALUES (7, 'google-sub-7', ?, '2026-01-01T10:00:00')",
            (vault_crypto.hash_password(SYNTHETIC_PW_A),),
        )
        con.execute(
            "INSERT INTO vault_google_identities VALUES ('sub-7', 7, 'owner@example.test', 'Owner', '')"
        )
        con.execute(
            "INSERT INTO api_keys VALUES (42, 7, 'GitHub', 'Legacy Key', 'migrated desc', ?, '2026-01-02T12:00:00', '2026-01-03T12:00:00', '2099-05-01', 'repo')",
            (cipher,),
        )

    target_db = tmp_path / "target_pg_sim.db"
    target_url = f"sqlite:///{target_db.as_posix()}"
    engine = create_engine(target_url, future=True)
    VaultBase.metadata.create_all(engine)
    engine.dispose()

    # 1. Dry-run does not write target
    dry = run_migration(sqlite_path=legacy_db, target_url=target_url, apply_changes=False, backup_dir=tmp_path / "backups")
    assert dry["mode"] == "dry_run"
    assert dry["eligible"] == {"vault_users": 1, "vault_google_identities": 1, "api_keys": 1}
    assert dry["decryption_check"] == {"compatible": 1, "incompatible": 0}
    assert SYNTHETIC_SECRET_A not in json.dumps(dry)

    # 2. Apply migrates and creates backup, preserving IDs, ownership, ciphertext
    applied = run_migration(sqlite_path=legacy_db, target_url=target_url, apply_changes=True, backup_dir=tmp_path / "backups")
    assert applied["migrated"] == {"vault_users": 1, "vault_auth_identities": 1, "api_keys": 1}
    assert applied["target_counts"] == {"vault_users": 1, "vault_auth_identities": 1, "api_keys": 1}
    assert Path(applied["backup_path"]).is_file()
    assert legacy_db.is_file()  # Source preserved

    # 3. Verify decryption works from target and audit record has no secret
    engine = create_engine(target_url, future=True)
    with Session(engine) as session:
        migrated_key = session.get(ApiKey, 42)
        assert migrated_key is not None
        assert migrated_key.user_id == 7
        assert vault_crypto.decrypt_secret(migrated_key.encrypted_key, 1) == SYNTHETIC_SECRET_A
        assert session.execute(select(VaultAuthIdentity)).scalar_one().provider_subject == "sub-7"
        mig_audit = session.execute(
            select(VaultAuditEvent).where(VaultAuditEvent.action == "MIGRATION_IMPORTED")
        ).scalar_one()
        assert SYNTHETIC_SECRET_A not in mig_audit.event_metadata
    engine.dispose()

    # 4. Second apply is idempotent (0 new rows, all skipped)
    rerun = run_migration(sqlite_path=legacy_db, target_url=target_url, apply_changes=True, backup_dir=tmp_path / "backups")
    assert rerun["migrated"] == {"vault_users": 0, "vault_auth_identities": 0, "api_keys": 0}
    assert rerun["skipped_existing"] == {"vault_users": 1, "vault_auth_identities": 1, "api_keys": 1}
