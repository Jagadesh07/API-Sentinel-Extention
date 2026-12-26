# Secure API Key Vault and Lifecycle Monitoring

The vault is a local API-Sentinel module for storing external API credentials separately from user authentication. A vault user signs in to API-Sentinel, then saves an external API key which is encrypted before it reaches SQLite. The normal API and dashboard list only a masked value.

## Architecture and security flow

`dashboard/extension → /vault endpoints → vault.py → SQLite`. Passwords use salted `hashlib.scrypt`; session tokens are random and only their SHA-256 hash is stored. API keys use the audited `cryptography` Fernet implementation. Set `API_SENTINEL_VAULT_KEY` to a Fernet key before starting the backend (generate one with `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`). Do not commit that value.

The schema adds `vault_users`, `vault_sessions`, and `api_keys`. The last table holds provider/name/description/scopes/dates and `encrypted_key`, never a plaintext secret. `/vault/auth/register`, `/login`, `/logout`, and `/reauth` provide access; `/vault/keys` supports create/list/update/delete. `POST /vault/keys/{id}/reveal` additionally needs recent password re-authentication and should only be used deliberately.

## Lifecycle, scanning, and notifications

Expiry is calculated from the saved ISO date: expired at zero or fewer days, expiring soon within the configurable `warning_days` query parameter (default 30), active otherwise, or no expiry. `/vault/summary` returns the live counts. `/vault/scan-project` scans common source/config formats for selected OpenAI-style, GitHub, and assignment-style tokens and masks every finding. It is heuristic evidence, not a complete secret detector or proof of credential validity. The extension can use the same status data to notify once per status transition; no key is ever included in a notification.

## Security test and limitations

`backend/tests/test_vault.py` inserts `FAKE_TEST_API_KEY_12345`, verifies the database value differs, verifies listing is masked, and verifies reveal fails until re-authentication. Run `python -m pytest backend/tests -q`. The vault is local only; protecting the Fernet environment key, the local database, clipboard, and the signed-in workstation remains the operator's responsibility.
