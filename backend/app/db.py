"""Centralized database configuration and session management for the API-Sentinel Vault.

Neon PostgreSQL (via SQLAlchemy 2.x + Psycopg 3) is the authoritative database for
all API Key Vault data. Non-vault scan/analysis history remains in backend/app/storage.py.

Fail-closed policy:
- If DATABASE_URL is configured, PostgreSQL is used exclusively; outages raise
  VaultDatabaseUnavailableError and never fall back to SQLite or browser storage.
- If DATABASE_URL is not configured, vault operations fail closed with
  VaultConfigurationError unless API_SENTINEL_VAULT_DB_MODE=sqlite is explicitly
  set for offline development or automated local unit tests.
"""
from __future__ import annotations

import logging
import os
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import certifi
from dotenv import load_dotenv
from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.exc import OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

logger = logging.getLogger("api_sentinel.db")

APP_VERSION = "0.2.0"
LOCAL_PG_HOSTS = {"localhost", "127.0.0.1", "::1"}
STRONG_SSL_MODES = {"require", "verify-ca", "verify-full"}


def _load_env_once() -> None:
    for candidate in (Path(__file__).resolve().parents[2] / ".env", Path.cwd() / ".env"):
        if candidate.is_file():
            load_dotenv(candidate, override=False)
            break


_load_env_once()


class VaultConfigurationError(RuntimeError):
    """Raised when vault database or encryption configuration is missing or unsafe."""


class VaultDatabaseUnavailableError(RuntimeError):
    """Raised when the configured vault PostgreSQL database cannot be reached."""


_lock = threading.RLock()
_engine: Engine | None = None
_session_factory: sessionmaker[Session] | None = None
_engine_fingerprint: tuple[str, str] | None = None


def redact_url(raw_url: str) -> str:
    """Return a safe scheme/database label without credentials or query secrets."""
    if not raw_url:
        return "<unset>"
    try:
        parsed = urlsplit(raw_url)
        db_name = parsed.path.lstrip("/") or "<default>"
        return f"{parsed.scheme}://<redacted>/{db_name}"
    except Exception:
        return "<invalid-url>"


def normalize_postgres_url(raw_url: str, *, require_tls_for_remote: bool = True) -> str:
    """Normalize a PostgreSQL URL to SQLAlchemy Psycopg 3 dialect and verify TLS rules.

    Preserves all existing query parameters (e.g. sslmode, channel_binding, options)
    and never embeds or logs credential contents in error messages.
    """
    url = raw_url.strip()
    if not url:
        raise VaultConfigurationError("PostgreSQL connection URL is empty.")

    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme in {"postgres", "postgresql"}:
        target_scheme = "postgresql+psycopg"
    elif scheme == "postgresql+psycopg":
        target_scheme = "postgresql+psycopg"
    else:
        raise VaultConfigurationError(
            "Unsupported DATABASE_URL scheme. Expected postgres://, postgresql://, or postgresql+psycopg://."
        )

    hostname = (parsed.hostname or "").lower()
    if not hostname:
        raise VaultConfigurationError("PostgreSQL connection URL must include a valid host.")

    query_items = parse_qsl(parsed.query, keep_blank_values=True)
    ssl_modes = [v.lower() for k, v in query_items if k.lower() == "sslmode"]

    if require_tls_for_remote and hostname not in LOCAL_PG_HOSTS:
        if not ssl_modes:
            query_items.append(("sslmode", "verify-full"))
        elif any(mode not in STRONG_SSL_MODES for mode in ssl_modes):
            raise VaultConfigurationError(
                "TLS is required for remote PostgreSQL connections. Use sslmode=verify-full, verify-ca, or require."
            )

    normalized_query = urlencode(query_items)
    return urlunsplit((target_scheme, parsed.netloc, parsed.path, normalized_query, parsed.fragment))


def postgres_connect_args(url: str, *, connect_timeout: int = 10, pooled: bool = False) -> dict[str, Any]:
    """Build Psycopg 3 connect_args with CA verification for verify-ca/verify-full and Neon pooler safety."""
    connect_args: dict[str, Any] = {"connect_timeout": connect_timeout}
    query_items = dict((k.lower(), v.lower()) for k, v in parse_qsl(urlsplit(url).query, keep_blank_values=True))
    if query_items.get("sslmode") in {"verify-ca", "verify-full"} and "sslrootcert" not in query_items:
        connect_args["sslrootcert"] = certifi.where()
    if pooled or _is_pooled_neon_url(url):
        # Disable client-side prepared statements for PgBouncer transaction pooling compatibility.
        connect_args["prepare_threshold"] = None
    return connect_args


def get_vault_db_mode() -> tuple[str, str]:
    """Return (mode, target_identifier) for the configured vault database.

    Modes:
    - 'postgres': Uses DATABASE_URL exclusively (Neon PostgreSQL).
    - 'sqlite': Explicit offline/test override via API_SENTINEL_VAULT_DB_MODE=sqlite.
    - 'unconfigured': No DATABASE_URL and no explicit sqlite override (fails closed).
    """
    raw_pg = (os.getenv("DATABASE_URL") or "").strip()
    explicit_mode = (os.getenv("API_SENTINEL_VAULT_DB_MODE") or "").strip().lower()

    if raw_pg:
        if explicit_mode == "sqlite":
            raise VaultConfigurationError(
                "Conflicting configuration: DATABASE_URL is set while API_SENTINEL_VAULT_DB_MODE=sqlite. "
                "Remove API_SENTINEL_VAULT_DB_MODE=sqlite so Neon PostgreSQL remains authoritative."
            )
        normalized = normalize_postgres_url(raw_pg, require_tls_for_remote=True)
        return "postgres", normalized

    if explicit_mode == "sqlite":
        from . import storage

        db_path = Path(storage.DB_PATH).expanduser().resolve()
        return "sqlite", str(db_path)

    if explicit_mode and explicit_mode not in {"postgres", "postgresql", "neon"}:
        raise VaultConfigurationError(
            "Invalid API_SENTINEL_VAULT_DB_MODE. Expected 'postgres' or explicit offline override 'sqlite'."
        )

    return "unconfigured", ""


def _bounded_int_env(name: str, default: int, minimum: int, maximum: int) -> int:
    raw = (os.getenv(name) or "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as err:
        raise VaultConfigurationError(f"Environment variable {name} must be an integer.") from err
    return max(minimum, min(maximum, value))


def _is_pooled_neon_url(url: str) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    return "pooler" in host or "neon.tech" in host


def _build_engine(mode: str, target: str) -> Engine:
    if mode == "postgres":
        pool_size = _bounded_int_env("API_SENTINEL_DB_POOL_SIZE", 5, 1, 20)
        max_overflow = _bounded_int_env("API_SENTINEL_DB_MAX_OVERFLOW", 5, 0, 20)
        pool_timeout = _bounded_int_env("API_SENTINEL_DB_POOL_TIMEOUT", 10, 2, 60)
        pool_recycle = _bounded_int_env("API_SENTINEL_DB_POOL_RECYCLE", 180, 30, 3600)
        connect_timeout = _bounded_int_env("API_SENTINEL_DB_CONNECT_TIMEOUT", 12, 2, 60)

        connect_args = postgres_connect_args(target, connect_timeout=connect_timeout)

        return create_engine(
            target,
            future=True,
            pool_pre_ping=True,
            pool_size=pool_size,
            max_overflow=max_overflow,
            pool_timeout=pool_timeout,
            pool_recycle=pool_recycle,
            connect_args=connect_args,
            echo=False,
        )

    if mode == "sqlite":
        db_path = Path(target)
        db_path.parent.mkdir(parents=True, exist_ok=True)
        engine = create_engine(
            f"sqlite:///{db_path.as_posix()}",
            future=True,
            pool_pre_ping=True,
            connect_args={"check_same_thread": False, "timeout": 30},
            echo=False,
        )

        @event.listens_for(engine, "connect")
        def _configure_sqlite(dbapi_connection, _connection_record):  # type: ignore[no-untyped-def]
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA busy_timeout=30000")
            cursor.close()

        # In explicit offline/test SQLite mode, ensure ORM tables exist.
        # In PostgreSQL mode, Alembic migrations manage schema exclusively.
        from .vault_models import VaultBase

        VaultBase.metadata.create_all(engine)
        return engine

    raise VaultConfigurationError(
        "Vault PostgreSQL database is not configured. Set DATABASE_URL to your Neon pooled PostgreSQL "
        "connection string (and DIRECT_DATABASE_URL for migrations)."
    )


def get_engine() -> Engine:
    """Return the active SQLAlchemy engine, failing closed when unconfigured."""
    global _engine, _session_factory, _engine_fingerprint
    mode, target = get_vault_db_mode()
    if mode == "unconfigured":
        raise VaultConfigurationError(
            "Vault PostgreSQL database is not configured. Set DATABASE_URL to your Neon pooled PostgreSQL "
            "connection string (and DIRECT_DATABASE_URL for migrations)."
        )

    fingerprint = (mode, target)
    with _lock:
        if _engine is None or _engine_fingerprint != fingerprint:
            if _engine is not None:
                try:
                    _engine.dispose()
                except Exception:
                    pass
            _engine = _build_engine(mode, target)
            _session_factory = sessionmaker(
                bind=_engine,
                autoflush=False,
                autocommit=False,
                expire_on_commit=False,
                future=True,
            )
            _engine_fingerprint = fingerprint
            logger.info("Initialized vault database engine (mode=%s)", mode)
        return _engine


def get_session_factory() -> sessionmaker[Session]:
    get_engine()
    assert _session_factory is not None
    return _session_factory


def dispose_engine() -> None:
    """Gracefully dispose pooled database connections on shutdown."""
    global _engine, _session_factory, _engine_fingerprint
    with _lock:
        if _engine is not None:
            try:
                _engine.dispose()
            except Exception:
                logger.warning("Error while disposing vault database engine")
            finally:
                _engine = None
                _session_factory = None
                _engine_fingerprint = None


_NON_RETRYABLE_PG_MARKERS = (
    "password authentication failed",
    "invalid password",
    "authentication failed",
    "role \"",
    "database \"",
    "sslmode",
)


def _is_transient_connect_error(err: OperationalError) -> bool:
    """Return True for transient network/DNS/Neon-wakeup errors, False for credential/config errors."""
    msg = str(err).lower()
    if any(marker in msg for marker in _NON_RETRYABLE_PG_MARKERS):
        return False
    return True


def _open_verified_session() -> Session:
    """Open a SQLAlchemy session with bounded retry for Neon cold-starts and brief DNS blips."""
    factory = get_session_factory()
    mode, _target = get_vault_db_mode()
    attempts = 3 if mode == "postgres" else 1
    delays = (0.35, 0.85)
    last_error: OperationalError | None = None

    for attempt in range(attempts):
        session = factory()
        try:
            if mode == "postgres":
                # Verify socket health before yielding so transient drops retry cleanly before any write.
                session.execute(text("SELECT 1"))
                session.rollback()
            return session
        except OperationalError as err:
            session.rollback()
            session.close()
            last_error = err
            if not _is_transient_connect_error(err) or attempt >= attempts - 1:
                break
            logger.warning(
                "Transient Neon connection error on attempt %d/%d; retrying",
                attempt + 1,
                attempts,
            )
            dispose_engine()
            time.sleep(delays[min(attempt, len(delays) - 1)])
            factory = get_session_factory()

    logger.warning("Vault database operational error during connect: %s", type(last_error).__name__ if last_error else "unknown")
    raise VaultDatabaseUnavailableError(
        "Vault database is currently unavailable. No changes were saved."
    ) from last_error


@contextmanager
def session_scope() -> Iterator[Session]:
    """Provide a transactional database session with safe rollback and cleanup."""
    session = _open_verified_session()
    try:
        yield session
        session.commit()
    except OperationalError as err:
        session.rollback()
        logger.warning("Vault database operational error: %s", type(err).__name__)
        raise VaultDatabaseUnavailableError(
            "Vault database is currently unavailable. No changes were saved."
        ) from err
    except (VaultConfigurationError, VaultDatabaseUnavailableError):
        session.rollback()
        raise
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def get_db() -> Iterator[Session]:
    """FastAPI dependency yielding a scoped vault database session.

    Endpoints using this dependency must be synchronous (`def`) so FastAPI runs
    blocking SQLAlchemy/Psycopg operations in its worker threadpool rather than
    blocking the asyncio event loop.
    """
    session = _open_verified_session()
    try:
        yield session
        if session.in_transaction():
            session.commit()
    except OperationalError as err:
        session.rollback()
        logger.warning("Vault database operational error in request: %s", type(err).__name__)
        raise VaultDatabaseUnavailableError(
            "Vault database is currently unavailable. No changes were saved."
        ) from err
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def get_migration_url() -> str:
    """Return the normalized PostgreSQL URL for Alembic migrations (prefers DIRECT_DATABASE_URL)."""
    direct = (os.getenv("DIRECT_DATABASE_URL") or "").strip()
    if direct:
        return normalize_postgres_url(direct, require_tls_for_remote=True)
    pooled = (os.getenv("DATABASE_URL") or "").strip()
    if pooled:
        return normalize_postgres_url(pooled, require_tls_for_remote=True)
    raise VaultConfigurationError(
        "DIRECT_DATABASE_URL (or DATABASE_URL) must be set before running PostgreSQL migrations."
    )


REQUIRED_VAULT_TABLES = {
    "vault_users",
    "vault_auth_identities",
    "vault_sessions",
    "vault_google_states",
    "api_keys",
    "vault_audit_events",
}


def database_health() -> dict[str, Any]:
    """Run a lightweight connectivity and schema-readiness check returning sanitized metadata only."""
    try:
        mode, _target = get_vault_db_mode()
    except VaultConfigurationError:
        return {
            "provider": "postgresql",
            "status": "misconfigured",
            "ready": False,
            "schema_ready": False,
            "latency_ms": None,
            "mode": "misconfigured",
            "version": APP_VERSION,
        }

    if mode == "unconfigured":
        return {
            "provider": "unconfigured",
            "status": "not_configured",
            "ready": False,
            "schema_ready": False,
            "latency_ms": None,
            "mode": "unconfigured",
            "version": APP_VERSION,
        }

    provider = "postgresql" if mode == "postgres" else "sqlite"
    mode_label = "neon_postgresql" if mode == "postgres" else "local_sqlite_override"
    ssl_mode = ""
    if mode == "postgres":
        ssl_mode = dict((k.lower(), v.lower()) for k, v in parse_qsl(urlsplit(_target).query)).get("sslmode", "")
    started = time.perf_counter()
    try:
        engine = get_engine()
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
            if mode == "postgres":
                rows = conn.execute(
                    text(
                        "SELECT table_name FROM information_schema.tables "
                        "WHERE table_schema = current_schema()"
                    )
                ).fetchall()
                existing_tables = {str(r[0]) for r in rows}
                # Check the 6 runtime vault tables (least-privilege app role intentionally
                # does not need privileges on alembic_version).
                required = REQUIRED_VAULT_TABLES
            else:
                rows = conn.execute(
                    text("SELECT name FROM sqlite_master WHERE type='table'")
                ).fetchall()
                existing_tables = {str(r[0]) for r in rows}
                required = REQUIRED_VAULT_TABLES
        latency_ms = round((time.perf_counter() - started) * 1000, 2)
        schema_ready = required.issubset(existing_tables)
        return {
            "provider": provider,
            "status": "connected" if schema_ready else "migration_required",
            "ready": schema_ready,
            "schema_ready": schema_ready,
            "latency_ms": latency_ms,
            "mode": mode_label,
            **({"tls_mode": ssl_mode} if ssl_mode else {}),
            "version": APP_VERSION,
        }
    except SQLAlchemyError as err:
        logger.warning("Database health check failed: %s", type(err).__name__)
        return {
            "provider": provider,
            "status": "unavailable",
            "ready": False,
            "schema_ready": False,
            "latency_ms": None,
            "mode": mode_label,
            "version": APP_VERSION,
        }
    except VaultConfigurationError:
        return {
            "provider": provider,
            "status": "misconfigured",
            "ready": False,
            "schema_ready": False,
            "latency_ms": None,
            "mode": mode_label,
            "version": APP_VERSION,
        }
