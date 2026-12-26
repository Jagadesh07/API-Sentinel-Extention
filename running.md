# Running API-Sentinel

Follow these steps (Windows PowerShell) from the project root folder:

```powershell
cd "D:\Madhan Kumar\Web Development Projects\API-Sentinel-Extention"
```

---

## Quick Start (Daily Use)

If dependencies, `.env`, and database migrations are already set up, open **two terminals**:

### Terminal 1 — FastAPI Backend (port `8000`)
```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --reload --port 8000
```

Verify Neon PostgreSQL connectivity and schema readiness:
```powershell
curl http://127.0.0.1:8000/health/ready
```
Expected response includes `"ready": true`, `"provider": "postgresql"`, `"status": "connected"`, and `"tls_mode": "verify-full"`.

### Terminal 2 — React Web Dashboard (port `5173`)
```powershell
npm --prefix dashboard run dev
```
Open **http://127.0.0.1:5173** in your browser.
Check that the sidebar status pill shows **`Neon Connected`**.

### Optional — VS Code Extension
```powershell
npm --prefix extension run compile
```
1. Open the `extension/` folder in VS Code (or keep the repo open).
2. Press **`F5`** to launch the Extension Development Host.
3. Click the **API-Sentinel** shield icon in the Activity Bar.
4. *(Optional)* To install as a `.vsix` instead of pressing `F5`, run `npm --prefix extension run package`.

### Optional — Demo Mock Target Server (port `8001`)
Use this only if you want to run live safe runtime tests against the built-in `demo-project`:
```powershell
.\.venv\Scripts\python.exe demo-project\mock_server.py
```

---

## First-Time Setup

### 1. Python Environment & Dependencies
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend/requirements.txt
```

### 2. Configure `.env`
Copy `.env.example` to `.env` if `.env` does not exist yet:
```powershell
Copy-Item .env.example .env
```

Fill in the required backend variables in `.env` (never commit `.env` or paste secrets into chat):
- `DATABASE_URL` — Neon **pooled** PostgreSQL URL (`api_sentinel_app` runtime role, `?sslmode=verify-full&channel_binding=require`).
- `DIRECT_DATABASE_URL` — Neon **direct** PostgreSQL URL (migration role, `?sslmode=verify-full&channel_binding=require`).
- `API_SENTINEL_VAULT_KEY` — Persistent Fernet encryption key. Generate **once** and never regenerate it:
  ```powershell
  .\.venv\Scripts\python.exe -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
  ```
- Optional Google sign-in: `API_SENTINEL_GOOGLE_CLIENT_ID`, `API_SENTINEL_GOOGLE_CLIENT_SECRET`, `API_SENTINEL_GOOGLE_REDIRECT_URI`.
- Safety flag: `API_SENTINEL_ALLOW_PROJECT_SCAN=false` on shared/remote servers.

### 3. Database Schema Migration (Neon PostgreSQL)
Apply Alembic migrations using `DIRECT_DATABASE_URL`:
```powershell
.\.venv\Scripts\python.exe -m alembic upgrade head
.\.venv\Scripts\python.exe -m alembic current
```

### 4. (Optional) Migrate Existing Local SQLite Vault Data
`api_sentinel.db` is never deleted. Preview first, then apply with automatic backup:
```powershell
# Read-only dry-run (checks record counts & encryption compatibility)
.\.venv\Scripts\python.exe -m backend.scripts.migrate_sqlite_vault_to_postgres --sqlite api_sentinel.db

# Apply migration (creates timestamped backup under backups/)
.\.venv\Scripts\python.exe -m backend.scripts.migrate_sqlite_vault_to_postgres --sqlite api_sentinel.db --apply
```

### 5. Dashboard & Extension Dependencies
```powershell
npm --prefix dashboard install
npm --prefix extension install
```

---

## Verification & Tests

```powershell
# Backend unit & integration tests
.\.venv\Scripts\python.exe -m pytest backend/tests -v

# Dashboard production build check
npm --prefix dashboard run build

# Dashboard Playwright E2E tests (requires backend + dashboard running)
npx --prefix dashboard playwright install chromium   # one-time only
npm --prefix dashboard run test:e2e

# VS Code extension compile & live sync test (requires backend running)
npm --prefix extension run compile
node extension/tests/integration-sync.cjs
```

---

## URLs & Ports Summary

| Component | Default URL |
| --- | --- |
| FastAPI Backend | `http://127.0.0.1:8000` |
| Health / Readiness | `http://127.0.0.1:8000/health/ready` |
| API Docs (Swagger) | `http://127.0.0.1:8000/docs` |
| React Dashboard | `http://127.0.0.1:5173` |
| Demo Mock Server (optional) | `http://127.0.0.1:8001` |

---

## Stopping the Project

Press **`Ctrl + C`** in each running terminal (backend, dashboard, and optional mock server).

---

## Troubleshooting

- **Port `8000` already in use:** Find and stop the old Python/uvicorn process:
  ```powershell
  Get-NetTCPConnection -LocalPort 8000 -State Listen | Select-Object OwningProcess
  Stop-Process -Id <PID> -Force
  ```
- **Sidebar shows `Configuration Required` (`503`):** Check that `DATABASE_URL` and `DIRECT_DATABASE_URL` are set in `.env`, then restart the backend.
- **Sidebar shows `Migration Required` (`503`):** Run `.\.venv\Scripts\python.exe -m alembic upgrade head`.
- **Sidebar shows `Database Unavailable` (`503`):** Confirm internet access, Neon compute status, and that passwords in `.env` are current. Vault writes fail closed (never silently fall back to SQLite).
- **Dashboard connects to a different backend host:** Set `VITE_API_BASE_URL` before running/building the dashboard (never put database URLs in `VITE_*`). In VS Code, update **Settings → API Sentinel: Backend Url** (`apiSentinel.backendUrl`).
- **Stale VS Code warnings:** Reload the Extension Development Host (`Ctrl+Shift+P` → **Developer: Reload Window**) and re-run **API-Sentinel: Run Full Security Scan**.
- **After rotating a Neon password:** Neon's pooler can take a few seconds to refresh its auth cache; wait briefly and restart the backend if authentication fails right after rotation.
