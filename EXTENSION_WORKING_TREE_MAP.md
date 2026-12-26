# API-Sentinel VS Code Extension: Working Tree Map

This document explains the code that lives in `extension/`, how VS Code starts it, and how the extension communicates with the local API-Sentinel backend. The extension is a TypeScript VS Code client. It does not analyze contracts, encrypt keys, or store keys by itself; those security-sensitive operations happen in the local FastAPI backend.

## Working tree

```text
extension/
├── src/
│   └── extension.ts             Extension source code and all command handlers
├── out/
│   ├── extension.js             Compiled CommonJS code loaded by VS Code
│   └── extension.js.map         Source map for debugging TypeScript
├── resources/
│   └── shield.svg               Activity Bar icon
├── package.json                 Extension manifest, commands, settings, build scripts
├── package-lock.json            Exact npm dependency versions
├── tsconfig.json                TypeScript compiler configuration
├── .vscodeignore                Files excluded from the installable VSIX
├── LICENSE                      License text
└── api-sentinel-0.1.4.vsix      Installable extension package
```

`node_modules/` is the local npm dependency cache. It is used for development but is excluded from the VSIX. Use `api-sentinel-0.1.4.vsix`.


## Startup sequence

```text
VS Code starts / a registered command runs
        ↓
package.json identifies out/extension.js as the entry module
        ↓
activate(context) in extension.ts runs
        ↓
register the Activity Bar view, diagnostics, and commands
        ↓
commands call the configured local FastAPI backend
        ↓
results appear in the webview, Quick Pick, editor, or notification area
```

VS Code compiles no TypeScript at runtime. Run `npm --prefix extension run compile` after editing `src/extension.ts`; it creates `out/extension.js`, which is what VS Code executes.

## Module-by-module explanation

### `extension/package.json`

This is the VS Code manifest. Its important fields are:

- `main`: points to `./out/extension.js`.
- `engines.vscode`: declares the minimum supported VS Code version.
- `contributes.commands`: makes the six API-Sentinel actions available in the Command Palette.
- `contributes.viewsContainers` and `contributes.views`: add **API-Sentinel** to the Activity Bar and register the **Security Overview** webview.
- `contributes.configuration.apiSentinel.backendUrl`: lets a user change the backend address; it defaults to `http://localhost:8000`.
- `scripts.compile`: runs TypeScript compilation.
- `scripts.package`: packages the compiled extension as a `.vsix` file.

### `extension/src/extension.ts`

This is the complete source module. It imports the VS Code API, defines small TypeScript shapes for backend data, renders the Security Overview, and registers every command inside `activate`.

#### Data types

`Finding`, `Consumer`, and `Report` describe the safe, structured response expected from `POST /scan`. These types provide compile-time checks; they do not alter runtime backend responses.

#### `SentinelDashboard`

This class implements `vscode.WebviewViewProvider`.

1. `resolveWebviewView` is called when VS Code creates the sidebar view.
2. It enables scripts in the isolated webview and listens for its `scan` message.
3. `showReport` saves a completed scan result and rerenders the view.
4. `showError` saves a user-facing error and rerenders it.
5. `render` calls `dashboardHtml` to produce the HTML.

The class holds scan results only in extension memory; it does not persist them or store API keys.

#### `safe` and `dashboardHtml`

`safe` HTML-escapes finding text before interpolation. `dashboardHtml` turns the report into the Activity Bar Security Overview: scan button, impact card, severity bars, and up to eight findings. The webview can only send the `scan` command back to the extension host.

#### `activate(context)`

This is VS Code's entry function. `context` is supplied by VS Code and owns extension resources:

- `context.subscriptions` disposes registered commands and diagnostics when the extension unloads.
- `context.secrets` uses VS Code Secret Storage for the vault session token.
- `context.globalState` remembers which expiry state has already created a notification.

It registers the webview and a diagnostic collection named `api-sentinel`, then registers the commands below.

### Commands and request flows

| Command Palette action | What the extension does | Backend route | Result |
|---|---|---|---|
| `API-Sentinel: Scan Demo` | Locates demo OpenAPI files and sends their paths. It turns consumer evidence into editor warnings. | `POST /scan` | Sidebar report and editor diagnostics. |
| `API-Sentinel: Vault Sign In` | Prompts for vault username/password, submits them, then saves only the returned session token in VS Code Secret Storage. | `POST /vault/auth/login` | Vault session is unlocked. |
| `API-Sentinel: Add API Key` | Prompts for provider, name, secret, optional expiry and scopes. The secret is sent directly to the local backend over the request body. | `POST /vault/keys` | Backend encrypts before database storage; extension only reports success. |
| `API-Sentinel: Manage API Keys` | Fetches masked records, offers a Quick Pick, then allows deliberate reveal/copy or deletion. Reveal asks for the vault password again. | `GET /vault/keys`, `POST /vault/auth/reauth`, `POST /vault/keys/{id}/reveal`, `DELETE /vault/keys/{id}` | Quick Pick contains masked values only; a revealed value is copied to the VS Code clipboard. |
| `API-Sentinel: Check API Key Expiry` | Loads key metadata and warns about expiring/expired records. | `GET /vault/keys` | One notification per key/status/expiry combination. No API key appears in the notification. |
| `API-Sentinel: Scan Project Secrets` | Uses the open workspace path, asks backend to scan it, shows masked findings, and opens a chosen finding's file/line. | `POST /vault/scan-project` | Quick Pick with masked potential exposures. |

The extension also invokes `vaultCheckExpiry` once during activation. If no vault session exists, it simply shows a sign-in reminder when the command is run explicitly; it does not manufacture a session.

## Vault security boundaries

```text
User password ──> extension input box ──> /vault/auth/login ──> backend password verifier
                                                        │
                                                        └── token only ──> VS Code Secret Storage

API key ──> extension input box ──> /vault/keys ──> backend Fernet encryption ──> SQLite encrypted_key

Masked metadata <── GET /vault/keys <── backend ──> Quick Pick / notification
```

- Passwords and API keys are never written to extension configuration, global state, console output, webview HTML, or source files.
- The extension stores the short-lived vault access token with `context.secrets`, rather than in plain-text settings.
- The backend is responsible for encryption/decryption, password hashing, authorization, expiry calculations, and source scanning.
- A full API key is returned only after re-authentication, and the extension copies it to the clipboard. Clipboard contents are controlled by the operating system, so users should clear them after use.

## Backend modules used by the extension

The extension depends on these project files:

| Backend file | Responsibility for the extension |
|---|---|
| `backend/app/main.py` | Exposes `/scan` and all `/vault/*` HTTP routes. |
| `backend/app/vault.py` | Validates sessions, encrypts keys, calculates status, scans files, masks findings. |
| `backend/app/storage.py` | Creates and accesses SQLite tables for scan history, users, sessions, and encrypted API-key metadata. |

Start the backend before using extension features:

```powershell
$env:API_SENTINEL_VAULT_KEY = python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
python -m uvicorn backend.app.main:app --reload --port 8000
```

Keep the generated `API_SENTINEL_VAULT_KEY` private and do not commit it. Register a vault account using the dashboard first, then use **Vault Sign In** in the extension.

## Development, testing, and packaging

1. Open `extension/` in VS Code.
2. Run `npm install` once if `node_modules/` is absent.
3. Start the FastAPI backend from the repository root.
4. Run `npm run compile` inside `extension/`.
5. Press `F5` in VS Code to launch an Extension Development Host.
6. Run the commands listed above from the Command Palette.
7. Run `npm run package` inside `extension/` to produce a VSIX.
8. In normal VS Code, select **Extensions: Install from VSIX...** and choose `extension/api-sentinel-0.1.1.vsix`.

Useful validation commands from the repository root:

```powershell
npm --prefix extension run compile
npm --prefix extension run package
python -m pytest backend/tests -q
```

## Editing guide

- Add a new Command Palette feature: add a command contribution in `package.json`, then register the matching handler in `activate`.
- Add a new backend operation: first create and test the route in `backend/app/main.py`, then call it using the configured `apiSentinel.backendUrl` and the `Authorization: Bearer` token where required.
- Change sidebar visuals: modify `dashboardHtml` and its embedded CSS in `extension.ts`.
- Do not put a real credential in TypeScript, `package.json`, tests, settings, or documentation. Use fake values such as `FAKE_TEST_API_KEY_12345` only.
