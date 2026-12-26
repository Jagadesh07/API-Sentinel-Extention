# Secure API Key Vault (Neon PostgreSQL)

The API-Sentinel API Key Vault stores encrypted credentials in **Neon PostgreSQL** as its authoritative source of truth. Secrets are encrypted on the FastAPI backend before database insertion and are never persisted in browser `localStorage`, `sessionStorage`, `IndexedDB`, or extension settings.

## Architecture and Security Flow

```text
Dashboard / VS Code Extension
  → Authenticated /vault/* HTTP request (Bearer opaque session token)
  → FastAPI (rate limits + Cache-Control: no-store + ownership check)
  → vault_service.py (validation, lifecycle, audit logging)
  → vault_crypto.py (versioned Fernet + scrypt + CSPRNG internal keys)
  → vault_repository.py (SQLAlchemy 2.x ORM, user_id-scoped queries)
  → Neon PostgreSQL (TLS required, pool_pre_ping, bounded timeouts)
```

### Tables (managed by Alembic in `backend/alembic/`)

- `vault_users`: user accounts, salted `scrypt` password hashes, timestamps, `last_login_at`.
- `vault_auth_identities`: OAuth identities (unique `(provider, provider_subject)`; never links solely by unverified email).
- `vault_sessions`: SHA-256 hashed opaque session tokens, `auth_method`, expiry, and `reauth_until`.
- `vault_google_states`: SHA-256 hashed one-time Google OAuth login and re-auth states (bound to `expected_user_id` + `target_session_hash` for re-auth).
- `api_keys`: encrypted secrets (`encrypted_key`), non-recoverable `masked_identifier`, `environment`, `key_origin` (`imported` vs `generated`), `scopes`, `encryption_key_version`, `idempotency_key`, `expiry_date`/`expires_at`, `lifecycle_status`, `revoked_at`, timestamps, indexes, and CHECK/UNIQUE constraints.
- `vault_audit_events`: privacy-conscious audit log (never stores raw API keys, passwords, tokens, or encryption keys).

## Endpoints

- Auth: `POST /vault/auth/register`, `POST /vault/auth/login`, `POST /vault/auth/logout`, `GET /vault/auth/me`, `POST /vault/auth/reauth`, `POST /vault/auth/google/start`, `POST /vault/auth/google/reauth/start`, `GET /vault/auth/google/callback`, `GET /vault/auth/google/poll`
- Keys: `GET /vault/keys`, `GET /vault/keys/{id}`, `GET /vault/summary`, `POST /vault/keys`, `POST /vault/keys/import`, `POST /vault/keys/generate`, `PATCH /vault/keys/{id}`, `POST /vault/keys/{id}/revoke`, `POST /vault/keys/{id}/rotate`, `DELETE /vault/keys/{id}`, `POST /vault/keys/{id}/reveal`
- Audit & Scanner: `GET /vault/audit`, `POST /vault/scan-project`
- Health: `GET /health`, `GET /health/ready` (sanitized provider/status/ready/latency only)

## Imported vs Generated Keys

- **Import (`POST /vault/keys/import` or `/vault/keys`)**: Stores third-party credentials (OpenAI, GitHub, Stripe, Google, etc.) encrypted at rest.
- **Generate (`POST /vault/keys/generate`)**: Issues a cryptographically random `asv_…` API-Sentinel internal key using Python's `secrets` module and refuses claiming third-party providers. The plaintext is returned once on creation.

## Reveal & Re-Authentication

- Local accounts re-verify via password (`POST /vault/auth/reauth`).
- Google-only accounts re-verify via `POST /vault/auth/google/reauth/start`, which verifies the Google `sub` matches the signed-in user and unlocks reveal strictly on that session for 5 minutes.
- Revoked keys cannot be revealed or rotated.
