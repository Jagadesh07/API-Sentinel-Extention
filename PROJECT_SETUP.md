# API-Sentinel setup

API-Sentinel runs on a normal student laptop; no GPU, paid service, or special hardware is needed.

## Prerequisites

| Software | Recommended version | Purpose |
|---|---:|---|
| VS Code | 1.90 or newer | Extension host and editor |
| Node.js | 20 LTS or newer | Dashboard and extension |
| npm | bundled with Node | JavaScript packages |
| Python | 3.11–3.12 | FastAPI analysis engine |
| pip | bundled with Python | Python packages |
| Git | current stable | Source control |

Verified on this development machine: VS Code 1.133, Node 20.20, npm 11.18, Python 3.12.10, pip 25.0, and Git 2.52.

## Install

1. Install VS Code, Node.js LTS, Python 3.11+ and Git from their official sites. Ensure Python and Node are added to `PATH`.
2. Create and activate a virtual environment:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r backend/requirements.txt
```

To enable the API Key Vault, create a Fernet key and set it only in your local shell or `.env` file:

```powershell
$env:API_SENTINEL_VAULT_KEY = python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

3. Install dashboard and extension packages:

```powershell
npm --prefix dashboard install
npm --prefix extension install
```

## Run and verify

```powershell
python -m uvicorn backend.app.main:app --reload --port 8000
npm --prefix dashboard run dev
npm --prefix extension run compile
python -m pytest backend/tests -q
```

Open `http://localhost:5173` for the dashboard. In VS Code, open `extension/` and press `F5` to launch an Extension Development Host.

SQLite is included with Python and creates `api_sentinel.db` automatically. Copy `.env.example` to `.env` only for optional settings. No API key is needed; an optional future LLM explanation feature must read its key from an environment variable and never upload source code unless enabled by the user.

To make one vault available from multiple PCs, follow [SHARED_VAULT_DEPLOYMENT.md](SHARED_VAULT_DEPLOYMENT.md). It requires a single hosted backend, persistent storage, and private HTTPS/VPN access.
