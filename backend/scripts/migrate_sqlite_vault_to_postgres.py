"""Safe, repeatable, idempotent SQLite-to-PostgreSQL vault migration utility.

Usage (dry-run by default — never modifies source SQLite or target PostgreSQL):
    python -m backend.scripts.migrate_sqlite_vault_to_postgres --sqlite api_sentinel.db

Apply migration to Neon PostgreSQL (prefers DIRECT_DATABASE_URL, falls back to DATABASE_URL):
    python -m backend.scripts.migrate_sqlite_vault_to_postgres --sqlite api_sentinel.db --apply

Guaranteed safety properties:
- Opens the source SQLite database in read-only mode (`mode=ro`).
- Never deletes or modifies source SQLite files.
- Creates a timestamped backup copy of SQLite before writing (`--apply`).
- Validates Fernet decryption compatibility in memory without exposing any secrets.
- Preserves user IDs, timestamps, ownership, Google identities, and encrypted ciphertext.
- Prevents duplicate imports across repeated runs (idempotent).
- Resets PostgreSQL serial sequences after inserting explicit IDs.
- Records a secret-free MIGRATION_IMPORTED audit event.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import sys
from datetime import date, datetime, time as dt_time, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session

from backend.app.db import get_migration_url, normalize_postgres_url
from backend.app.vault_crypto import can_decrypt_secret, decrypt_secret, mask_secret
from backend.app.vault_models import ApiKey, VaultAuditEvent, VaultAuthIdentity, VaultUser


def _parse_ts(value: str | None) -> datetime:
    if not value:
        return datetime.now(timezone.utc)
    cleaned = str(value).strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(cleaned)
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    except ValueError:
        return datetime.now(timezone.utc)


def _parse_expiry(expiry_date: str | None) -> tuple[str | None, datetime | None]:
    if not expiry_date:
        return None, None
    cleaned = str(expiry_date).strip()
    if not cleaned:
        return None, None
    parsed = date.fromisoformat(cleaned)
    return parsed.isoformat(), datetime.combine(parsed, dt_time(23, 59, 59), tzinfo=timezone.utc)


def _read_sqlite_vault(sqlite_path: Path) -> dict[str, list[dict[str, Any]]]:
    if not sqlite_path.is_file():
        raise FileNotFoundError(f"Source SQLite database not found: {sqlite_path}")
    con = sqlite3.connect(f"file:{sqlite_path.resolve().as_posix()}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    try:
        tables = {
            r[0]
            for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }

        def fetch(name: str) -> list[dict[str, Any]]:
            if name not in tables:
                return []
            return [dict(row) for row in con.execute(f'SELECT * FROM "{name}"').fetchall()]

        return {
            "vault_users": fetch("vault_users"),
            "vault_google_identities": fetch("vault_google_identities"),
            "api_keys": fetch("api_keys"),
        }
    finally:
        con.close()


def _backup_sqlite(sqlite_path: Path, backup_dir: Path) -> Path:
    backup_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup_path = backup_dir / f"{sqlite_path.stem}.backup.{stamp}{sqlite_path.suffix}"
    # Use SQLite online backup API so WAL contents are captured cleanly without mutating source.
    src = sqlite3.connect(f"file:{sqlite_path.resolve().as_posix()}?mode=ro", uri=True)
    dst = sqlite3.connect(str(backup_path))
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()
    try:
        os.chmod(backup_path, 0o600)
    except OSError:
        pass
    return backup_path


def _deterministic_idem_key(row: dict[str, Any]) -> str:
    raw = f"sqlite-mig|{row.get('id')}|{row.get('user_id')}|{row.get('provider')}|{row.get('name')}|{row.get('created_at')}"
    return "mig_" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def _compute_safe_mask(encrypted_key: str) -> tuple[str, bool]:
    """Validate decryption compatibility without returning or printing the secret."""
    if not can_decrypt_secret(encrypted_key, key_version=1):
        return "••••••••••••••••", False
    plaintext = decrypt_secret(encrypted_key, key_version=1)
    return mask_secret(plaintext), True


def run_migration(
    *,
    sqlite_path: Path,
    target_url: str | None = None,
    apply_changes: bool = False,
    backup_dir: Path = Path("backups"),
) -> dict[str, Any]:
    data = _read_sqlite_vault(sqlite_path)
    users = data["vault_users"]
    google_ids = data["vault_google_identities"]
    api_keys = data["api_keys"]

    decrypt_ok = 0
    decrypt_fail = 0
    key_masks: dict[int, str] = {}
    for row in api_keys:
        try:
            masked, ok = _compute_safe_mask(str(row.get("encrypted_key", "")))
        except Exception:
            masked, ok = "••••••••••••••••", False
        key_masks[int(row["id"])] = masked
        if ok:
            decrypt_ok += 1
        else:
            decrypt_fail += 1

    report: dict[str, Any] = {
        "mode": "apply" if apply_changes else "dry_run",
        "source_sqlite": str(sqlite_path),
        "eligible": {
            "vault_users": len(users),
            "vault_google_identities": len(google_ids),
            "api_keys": len(api_keys),
        },
        "decryption_check": {
            "compatible": decrypt_ok,
            "incompatible": decrypt_fail,
        },
        "migrated": {
            "vault_users": 0,
            "vault_auth_identities": 0,
            "api_keys": 0,
        },
        "skipped_existing": {
            "vault_users": 0,
            "vault_auth_identities": 0,
            "api_keys": 0,
        },
        "backup_path": None,
        "target_counts": None,
        "errors": [],
    }

    if decrypt_fail > 0:
        report["errors"].append(
            f"{decrypt_fail} API key record(s) cannot be decrypted with the current API_SENTINEL_VAULT_KEY."
        )

    if not apply_changes:
        return report

    if target_url:
        resolved_url = (
            target_url
            if target_url.startswith("sqlite:")
            else normalize_postgres_url(target_url, require_tls_for_remote=True)
        )
    else:
        resolved_url = get_migration_url()

    backup_path = _backup_sqlite(sqlite_path, backup_dir)
    report["backup_path"] = str(backup_path)

    is_sqlite_target = resolved_url.startswith("sqlite:")
    engine = create_engine(
        resolved_url,
        future=True,
        connect_args={} if is_sqlite_target else {"connect_timeout": 15},
    )

    try:
        user_id_map: dict[int, int] = {}
        with Session(engine) as session:
            # 1. Users
            for row in users:
                old_id = int(row["id"])
                username = str(row["username"]).strip()
                existing = session.execute(
                    select(VaultUser).where(VaultUser.username == username)
                ).scalar_one_or_none()
                if existing:
                    user_id_map[old_id] = existing.id
                    report["skipped_existing"]["vault_users"] += 1
                    continue
                id_taken = session.get(VaultUser, old_id) is not None
                user_kwargs: dict[str, Any] = {
                    "username": username,
                    "display_name": username,
                    "password_hash": str(row["password_hash"]),
                    "created_at": _parse_ts(row.get("created_at")),
                    "updated_at": _parse_ts(row.get("created_at")),
                }
                if not id_taken:
                    user_kwargs["id"] = old_id
                user = VaultUser(**user_kwargs)
                session.add(user)
                session.flush()
                user_id_map[old_id] = user.id
                report["migrated"]["vault_users"] += 1

            # 2. Google identities -> vault_auth_identities
            for row in google_ids:
                subject = str(row["subject"])
                old_uid = int(row["user_id"])
                mapped_uid = user_id_map.get(old_uid)
                if not mapped_uid:
                    report["errors"].append(f"Skipping Google identity for missing user_id={old_uid}")
                    continue
                existing = session.execute(
                    select(VaultAuthIdentity).where(
                        VaultAuthIdentity.provider == "google",
                        VaultAuthIdentity.provider_subject == subject,
                    )
                ).scalar_one_or_none()
                if existing:
                    report["skipped_existing"]["vault_auth_identities"] += 1
                    continue
                identity = VaultAuthIdentity(
                    user_id=mapped_uid,
                    provider="google",
                    provider_subject=subject,
                    email=str(row.get("email") or ""),
                    email_verified=True,
                    display_name=str(row.get("name") or ""),
                    picture=str(row.get("picture") or ""),
                )
                session.add(identity)
                target_user = session.get(VaultUser, mapped_uid)
                if target_user:
                    target_user.email = str(row.get("email") or "") or target_user.email
                    target_user.display_name = str(row.get("name") or "") or target_user.display_name
                session.flush()
                report["migrated"]["vault_auth_identities"] += 1

            # 3. API keys
            for row in api_keys:
                old_id = int(row["id"])
                old_uid = int(row["user_id"])
                mapped_uid = user_id_map.get(old_uid)
                if not mapped_uid:
                    report["errors"].append(f"Skipping API key id={old_id}: missing user_id={old_uid}")
                    continue
                idem_key = _deterministic_idem_key(row)
                existing = session.execute(
                    select(ApiKey).where(
                        ApiKey.user_id == mapped_uid,
                        ApiKey.idempotency_key == idem_key,
                    )
                ).scalar_one_or_none()
                if existing:
                    report["skipped_existing"]["api_keys"] += 1
                    continue

                expiry_date, expires_at = _parse_expiry(row.get("expiry_date"))
                id_taken = session.get(ApiKey, old_id) is not None
                key_kwargs: dict[str, Any] = {
                    "user_id": mapped_uid,
                    "provider": str(row["provider"]),
                    "name": str(row["name"]),
                    "description": str(row.get("description") or ""),
                    "encrypted_key": str(row["encrypted_key"]),
                    "masked_identifier": key_masks.get(old_id, "••••••••••••••••"),
                    "environment": "production",
                    "key_origin": "imported",
                    "scopes": str(row.get("scopes") or ""),
                    "encryption_key_version": 1,
                    "idempotency_key": idem_key,
                    "expiry_date": expiry_date,
                    "expires_at": expires_at,
                    "lifecycle_status": "ACTIVE",
                    "created_at": _parse_ts(row.get("created_at")),
                    "updated_at": _parse_ts(row.get("updated_at") or row.get("created_at")),
                }
                if not id_taken:
                    key_kwargs["id"] = old_id
                session.add(ApiKey(**key_kwargs))
                session.flush()
                report["migrated"]["api_keys"] += 1

            # 4. Audit event (secret-free)
            session.add(
                VaultAuditEvent(
                    user_id=None,
                    api_key_id=None,
                    action="MIGRATION_IMPORTED",
                    outcome="success" if not report["errors"] else "error",
                    actor_auth_method="migration",
                    event_metadata=json.dumps(
                        {
                            "source": sqlite_path.name,
                            "migrated_users": report["migrated"]["vault_users"],
                            "migrated_identities": report["migrated"]["vault_auth_identities"],
                            "migrated_keys": report["migrated"]["api_keys"],
                            "skipped_keys": report["skipped_existing"]["api_keys"],
                            "decrypt_compatible": decrypt_ok,
                            "decrypt_incompatible": decrypt_fail,
                        },
                        sort_keys=True,
                    ),
                )
            )

            # 5. Reset PostgreSQL sequences after explicit ID inserts
            if not is_sqlite_target:
                for table in ("vault_users", "vault_auth_identities", "api_keys", "vault_audit_events"):
                    session.execute(
                        text(
                            f"SELECT setval(pg_get_serial_sequence('{table}', 'id'), "
                            f"COALESCE((SELECT MAX(id) FROM {table}), 1), "
                            f"(SELECT COUNT(*) > 0 FROM {table}))"
                        )
                    )

            session.commit()

            # 6. Verify row counts after commit
            report["target_counts"] = {
                "vault_users": session.execute(text("SELECT COUNT(*) FROM vault_users")).scalar_one(),
                "vault_auth_identities": session.execute(
                    text("SELECT COUNT(*) FROM vault_auth_identities")
                ).scalar_one(),
                "api_keys": session.execute(text("SELECT COUNT(*) FROM api_keys")).scalar_one(),
            }
    finally:
        engine.dispose()

    return report


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Safely migrate API-Sentinel Vault data from SQLite to Neon PostgreSQL."
    )
    parser.add_argument("--sqlite", type=Path, default=Path("api_sentinel.db"), help="Path to source SQLite DB")
    parser.add_argument("--backup-dir", type=Path, default=Path("backups"), help="Directory for SQLite backups")
    parser.add_argument("--apply", action="store_true", help="Write records to PostgreSQL (default is dry-run)")
    args = parser.parse_args()

    try:
        result = run_migration(
            sqlite_path=args.sqlite,
            apply_changes=args.apply,
            backup_dir=args.backup_dir,
        )
    except Exception as exc:
        print(json.dumps({"status": "error", "detail": str(exc)}, indent=2), file=sys.stderr)
        return 1

    print(json.dumps(result, indent=2))
    return 0 if not result["errors"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
