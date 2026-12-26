# Shared API Key Vault Deployment (Neon PostgreSQL)

Running one shared FastAPI backend backed by **Neon PostgreSQL** lets the React dashboard and every VS Code client access the same encrypted API keys across browsers, restarts, and devices.

> **Important:** Connecting a `localhost` FastAPI backend to Neon makes your *data* cloud-persistent across backend restarts and browser clears, **not** remotely reachable over the internet by itself. Cross-device access requires deploying FastAPI behind HTTPS (or a private VPN such as Tailscale) and pointing clients at that HTTPS URL.

## Required Environment Variables (Backend Only)

Configure in `.env` on the backend host (never expose in `VITE_*` variables or VS Code settings):

```env
DATABASE_URL=postgresql://<role>:<password>@<ep-pooler>.<region>.aws.neon.tech/<db>?sslmode=require&channel_binding=require
DIRECT_DATABASE_URL=postgresql://<role>:<password>@<ep-direct>.<region>.aws.neon.tech/<db>?sslmode=require&channel_binding=require
API_SENTINEL_VAULT_KEY=<persistent-fernet-key>
API_SENTINEL_CORS_ORIGINS=https://vault.example.com
API_SENTINEL_ALLOW_PROJECT_SCAN=false
```

- Use a **Neon branch** (development/staging) for testing migrations before targeting production.
- Use a least-privilege PostgreSQL role for runtime (`DATABASE_URL`) and separate migration credentials (`DIRECT_DATABASE_URL`) where practical.
- Preserve `API_SENTINEL_VAULT_KEY` securely outside the database. Losing it makes existing encrypted keys unrecoverable.

## Database Migrations

```powershell
# Verify SQL offline before applying
python -m alembic -x dialect=postgresql upgrade head --sql

# Apply migrations using DIRECT_DATABASE_URL
python -m alembic upgrade head

# Safe rollback (only if explicitly needed and backed up!)
python -m alembic downgrade -1
```

## Existing SQLite Data Migration

`api_sentinel.db` is never deleted automatically. Run dry-run first:

```powershell
# 1. Read-only dry-run (checks record counts & Fernet decryption compatibility)
python -m backend.scripts.migrate_sqlite_vault_to_postgres --sqlite api_sentinel.db

# 2. Apply with automatic timestamped backup copy
python -m backend.scripts.migrate_sqlite_vault_to_postgres --sqlite api_sentinel.db --apply
```

## Starting the Service

```powershell
# Local / container
docker compose up -d --build
# Check readiness
curl http://127.0.0.1:8000/health/ready
```

Keep `--workers 1` while non-vault scan history continues using the local SQLite volume (`api-sentinel-data`).

## Connecting Clients

- **React Dashboard**: Set `VITE_API_BASE_URL=https://your-private-vault-host.example` at build time (never add database creds to `VITE_*`).
- **VS Code Extension**: Set **API Sentinel: Backend Url** (`apiSentinel.backendUrl`) to `https://your-private-vault-host.example`.
- Both clients store only the opaque session token (`sessionStorage` in browser, VS Code SecretStorage in the editor).
