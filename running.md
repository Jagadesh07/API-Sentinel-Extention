# Running API-Sentinel

Run the following commands in order from the project root (`D:\development\API Sentinel Extention`).

---

## 1. Install Dependencies (First-Time Setup)

```powershell
python -m pip install -r backend/requirements.txt
npm --prefix dashboard install
npm --prefix extension install
```

Ensure `.env` is configured in the project root (see `.env.example`) with `API_SENTINEL_VAULT_KEY` and your Google OAuth credentials (`API_SENTINEL_GOOGLE_CLIENT_ID`, `API_SENTINEL_GOOGLE_CLIENT_SECRET`, `API_SENTINEL_GOOGLE_REDIRECT_URI`).

---

## 2. Start the Backend Server (FastAPI)

Open **Terminal 1** and run:

```powershell
python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --reload
```

- Health check: `http://127.0.0.1:8000/health`
- Interactive API docs: `http://127.0.0.1:8000/docs`

---

## 3. Start the Web Dashboard (Vite + React)

Open **Terminal 2** and run:

```powershell
npm --prefix dashboard run dev
```

- Dashboard URL: `http://127.0.0.1:5173`

---

## 4. Compile & Run the VS Code Extension

Open **Terminal 3** and compile the extension:

```powershell
npm --prefix extension run compile
```

Then choose one of the following:

- **Option A — Run in Extension Development Host**:
  Press `F5` (or open **Run and Debug** → **Run API-Sentinel Extension**).
- **Option B — Package & Install `.vsix`**:
  ```powershell
  npm --prefix extension run package
  ```
  In **Extensions** (`Ctrl+Shift+X`), open the `...` menu → **Install from VSIX...** → select `extension/api-sentinel-0.1.4.vsix` and reload the window.

---

## 5. (Optional) Start the Demo Vulnerable Mock API

To test live runtime scanning against a local target, open **Terminal 4** and run:

```powershell
python -m uvicorn demo-project.mock_server:app --port 8001
```

Then scan `http://127.0.0.1:8001` from the dashboard or extension.

---

## 6. (Optional) Verify Builds & Tests

```powershell
python -m pytest backend/tests/test_vault.py -v
npm --prefix dashboard run build
npm --prefix extension run compile
```
