# Architecture

```text
React Dashboard / VS Code Extension
                |
      Authenticated HTTP Request (Bearer session token, Cache-Control: no-store)
                |
           FastAPI Backend (backend/app/main.py)
            ├─ API Security Pipeline (Discovery, Spec Analysis, Drift, Dependencies, Fuzzing, Reconciliation, Correlation)
            │    └─ SQLite (backend/app/storage.py → api_sentinel.db) [scan history & analysis tables]
            └─ API Key Vault (backend/app/vault_service.py → vault_repository.py → vault_crypto.py → db.py)
                 ├─ SQLAlchemy 2.x + Psycopg 3 (sslmode=verify-full + certifi CA, pool_pre_ping, bounded timeouts)
                 ├─ Alembic Schema Migrations (backend/alembic/) [uses DIRECT_DATABASE_URL / migration role]
                 └─ Neon PostgreSQL [runtime role api_sentinel_app DML-only; authoritative source of truth for
                                     vault_users, vault_auth_identities, vault_sessions, vault_google_states,
                                     api_keys, vault_audit_events]
```

## Security Boundary

- Neither the React dashboard nor the VS Code extension ever connects directly to PostgreSQL or receives database credentials or `API_SENTINEL_VAULT_KEY`.
- Vault writes fail closed (`HTTP 503`) if `DATABASE_URL` is missing or unreachable — there is **no silent fallback** to SQLite or browser storage.
- Offline unit tests explicitly set `API_SENTINEL_VAULT_DB_MODE=sqlite` (disallowed if `DATABASE_URL` is set) so the same SQLAlchemy 2.x ORM layer can be tested without cloud credentials.
- Passwords use salted `scrypt` (`n=2**14, r=8, p=1`); session tokens and OAuth state values are SHA-256 hashed before storage; API key secrets are encrypted with versioned Fernet (`API_SENTINEL_VAULT_KEY`).
- Sensitive `/vault/*` and `/health*` responses carry `Cache-Control: no-store, private`, `Pragma: no-cache`, and `X-Content-Type-Options: nosniff`.
- All vault operations run in synchronous FastAPI endpoints so blocking SQLAlchemy/Psycopg calls execute in the worker threadpool rather than blocking the asyncio event loop.
