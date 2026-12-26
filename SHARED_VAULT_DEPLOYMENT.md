# Shared API Key Vault deployment

This setup runs **one** API-Sentinel backend and database. Every VS Code client connects to that service, so signing in with the same vault account shows the same encrypted keys.

## Requirements

- An always-on Linux server, VM, or NAS that both PCs can reach.
- Docker Engine with Docker Compose v2 on that host.
- A private network such as Tailscale, or a DNS name, TLS certificate, and reverse proxy. The extension must use an `https://` URL when traffic leaves the local machine.
- A persistent Docker volume (created by Compose) and regular encrypted backups of it.
- One securely generated, long-lived `API_SENTINEL_VAULT_KEY`. Losing it makes existing vault entries unrecoverable; sharing it makes them decryptable.

## Start the service

On the server, copy `.env.example` to `.env`, then generate and place a Fernet key in `.env`:

```sh
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Set the result as `API_SENTINEL_VAULT_KEY=...`. Do not commit or copy this file to client PCs. Start the server:

```sh
docker compose up -d --build
docker compose ps
```

The supplied Compose configuration listens only on `127.0.0.1:8000`. Put a TLS reverse proxy or your VPN gateway in front of it. Do not publish port 8000 publicly. Keep one Uvicorn worker: the included SQLite configuration supports concurrent readers but only one writer.

For a Tailscale deployment, make the local service available only to your tailnet with a TLS-enabled Tailscale Serve configuration, then use that HTTPS tailnet URL below. For a public DNS deployment, terminate TLS at a reverse proxy and restrict access with a VPN/IP policy before forwarding to `http://127.0.0.1:8000`.

## Connect each PC

On each PC, open VS Code Settings, search for **API Sentinel: Backend Url**, and set:

```text
https://your-private-vault-host.example
```

Then use **API-Sentinel: Vault Sign In** with the same vault account. The extension stores only that PC's session token in VS Code Secret Storage; API keys remain encrypted on the server volume.

## Optional: Sign in with Google

1. In Google Cloud Console, create an **OAuth client ID** of type **Web application**.
2. Add this exact authorized redirect URI: `https://your-private-vault-host.example/vault/auth/google/callback`.
3. Add the client ID, client secret, and callback URL to the server's `.env` as `API_SENTINEL_GOOGLE_CLIENT_ID`, `API_SENTINEL_GOOGLE_CLIENT_SECRET`, and `API_SENTINEL_GOOGLE_REDIRECT_URI`; then restart with `docker compose up -d`.
4. On each PC, select **API-Sentinel: Sign In with Google**. The browser completes Google authentication and the extension receives a one-time vault session.

Google passwords and Google access/refresh tokens are never stored by API-Sentinel. The vault stores the verified Google subject and email only. Google sign-in creates a distinct vault account; it does not automatically merge an existing password-based vault account.

## Operational notes

- `API_SENTINEL_ALLOW_PROJECT_SCAN=false` is intentional. A central server must not scan arbitrary server paths requested by clients. Leave it disabled unless the server is dedicated to trusted local work.
- Back up the Docker volume and the Fernet key separately, with encryption and restricted access. Restore both together.
- This configuration is appropriate for a small shared vault. Move to PostgreSQL before operating multiple backend instances or requiring high write concurrency.
