# API-Sentinel: Implemented Features and Project Status

This document provides a comprehensive overview of all components, features, modules, and infrastructure implemented to date in the **API-Sentinel** project.

---

## 1. Executive Summary

**API-Sentinel** is a developer-centric security and contract drift monitoring tool. It bridges the gap between API specifications, backend endpoints, and frontend consumer code. It allows developers to detect breaking changes between OpenAPI specifications, identify declarative security weaknesses, pinpoint affected JavaScript/TypeScript client code, run controlled runtime comparisons, and securely manage API keys through an encrypted vault directly inside VS Code and a companion React dashboard.

```
                    ┌───────────────────────────────┐
                    │      VS Code Extension        │
                    │ (Activity Bar, Diagnostics,   │
                    │   Command Palette, Secrets)   │
                    └───────────────┬───────────────┘
                                    │ HTTP / JSON
                                    ▼
┌──────────────────┐        ┌───────────────────────────────┐        ┌──────────────────┐
│  React Dashboard │ ─────> │        FastAPI Backend        │ <───── │ Controlled Demo  │
│ (Vite/TypeScript)│        │ (Orchestration, Analyzers,    │        │  (v1, v2, TS)    │
└──────────────────┘        │      Vault & Security)        │        └──────────────────┘
                            └───────┬───────────────┬───────┘
                                    │               │
                     Fernet / Scrypt│               │ Runtime GET
                                    ▼               ▼
                       ┌────────────────┐   ┌────────────────┐
                       │ SQLite (WAL)   │   │ Target APIs    │
                       │ api_sentinel.db│   │ (User Verified)│
                       └────────────────┘   └────────────────┘
```

---

## 2. Core Implemented Modules

### 2.1. OpenAPI Contract Drift Analyzer
*File: `backend/app/analyzers.py` (`contract_findings`, `load_spec`)*

Compares two OpenAPI (v3) JSON definitions (`old_spec` vs `new_spec`) and detects breaking contract changes:
- **Removed Endpoints**: Identifies API paths present in the old specification that were removed in the new specification.
- **Removed HTTP Methods**: Flags individual HTTP methods (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`) deleted from an existing route.
- **Added Required Parameters**: Detects new parameters in the new specification that are marked as `required: true`, which would break un-updated clients.
- **Removed Response Status Codes**: Detects removal of documented HTTP status codes (e.g., removing a `200` or `201` response).
- **Removed Response Schema Fields**: Detects individual properties removed from `200`/`201` response schemas.
- **Data Type Mutations**: Flags changes in data types for response fields (e.g., `id` changing from `integer` to `string`).
- **Response Structure Drift**: Detects structural schema modifications at the root response level.

---

### 2.2. Declarative OpenAPI Security & Configuration Analyzer
*File: `backend/app/analyzers.py` (`security_findings`)*

Inspects OpenAPI specifications for common security oversights and misconfigurations:
- **Missing Authentication Scheme**: Validates whether `components.securitySchemes` is defined in the specification.
- **Missing Authorization Requirement**: Flags individual routes and methods that lack declared `security` requirements when no global security is set.
- **Unvalidated Request Bodies**: Identifies endpoints whose `requestBody` schema is not marked as required (`required: false` or missing).
- **Sensitive Data Exposure in Responses**: Uses regex pattern matching (`password`, `secret`, `token`, `ssn`, `credit`) on response schema property names to warn developers about potential accidental exposure of sensitive data.

---

### 2.3. Frontend Consumer Impact Discovery
*File: `backend/app/analyzers.py` (`source_consumers`)*

Performs static analysis across JavaScript and TypeScript client codebases:
- **Supported Formats**: Recursively scans `.ts`, `.tsx`, and `.js` files within a specified source directory.
- **Call Pattern Matching**: Recognizes HTTP calls made via native `fetch()` or Axios (`axios.get`, `axios.post`, `axios.put`, `axios.delete`).
- **Route Correlation**: Correlates discovered call paths with routes identified as changed in the contract analysis.
- **Precise Location Evidence**: Extracts exact file paths, 1-indexed line numbers, matched route strings, and surrounding line code snippets.

---

### 2.4. Explainable Impact & Risk Assessment Engine
*File: `backend/app/main.py` (`scan` endpoint)*

Synthesizes findings from contract and security checks, combined with consumer evidence:
- **Severity Levels**: Classifies individual findings into `HIGH`, `MEDIUM`, or `LOW`.
- **Composite Impact Scoring**:
  - `HIGH`: Assigned when high-severity contract drift or security findings exist, especially when coupled with confirmed source-code consumer impact.
  - `MEDIUM`: Assigned when medium-severity findings exist without critical breaking consumer impact.
  - `LOW`: Assigned for minor warnings or informational findings.
- **Transparent Methodology**: The scan report includes an explicit methodology description explaining why the score was assigned, avoiding opaque "black-box" ratings.

---

### 2.5. Controlled Runtime Response Comparison
*File: `backend/app/runtime.py` (`compare_get`), `backend/app/main.py` (`/runtime-compare`)*

Provides bounded, opt-in dynamic verification between two live endpoints:
- **Safety Controls**: Restricted to controlled `GET` requests; redirects are not followed (`follow_redirects=False`); strict 8-second timeout.
- **HTTP Status Comparison**: Detects HTTP status code divergence between the old and new endpoints.
- **Recursive JSON Shape Extraction**: Traverses JSON response bodies to build an abstract type shape (mapping primitives to type names, nested objects to keys, and lists to element shapes).
- **Drift Reporting**: Flags both `status_changed` and `structure_changed` flags without making assumptions about internal backend logic.

---

### 2.6. Secure API Key Vault & Cryptographic Storage
*File: `backend/app/vault.py`, `backend/app/storage.py`*

A local, authenticated credential storage engine built with industry-standard cryptographic primitives:
- **Symmetric Encryption at Rest**:
  - Uses the audited `cryptography.fernet.Fernet` (AES-128-CBC + HMAC-SHA256).
  - Encrypts raw API keys immediately upon receipt before saving to SQLite (`api_keys.encrypted_key`).
  - Master key loaded via `API_SENTINEL_VAULT_KEY` environment variable; secrets are never stored in plaintext.
- **Password Hashing**:
  - Salted `hashlib.scrypt` with $N=16384, r=8, p=1$ and 16-byte cryptographically secure random salts.
  - Verification uses constant-time string comparison (`hmac.compare_digest`).
- **Session Management**:
  - Generates 32-byte URL-safe session tokens (`secrets.token_urlsafe(32)`).
  - Only SHA-256 hashes of session tokens are stored in the database (`vault_sessions.token_hash`).
  - Default session validity of 8 hours with explicit `/vault/auth/logout` revocation.
- **Sensitive Key Retrieval & Re-Authentication**:
  - Decryption only occurs when explicitly invoked via `POST /vault/keys/{id}/reveal`.
  - Requires fresh password re-authentication (`POST /vault/auth/reauth`) within a 5-minute window (`REAUTH_MINUTES = 5`).
- **Masking Everywhere**:
  - Standard listings and UI displays only return masked values (e.g., `sk-••••••••••••••••` or `••••••••••••••••`).

---

### 2.7. Dual Authentication: Local Vault & Google OAuth 2.0
*File: `backend/app/vault.py`, `backend/app/main.py`*

Supports two complete authentication workflows:
1. **Local Authentication**:
   - Registration with password strength enforcement (`/vault/auth/register`).
   - Sign in generating Bearer token (`/vault/auth/login`).
   - Session logout (`/vault/auth/logout`).
   - Re-authentication for sensitive actions (`/vault/auth/reauth`).
2. **Google OAuth 2.0 / OpenID Connect**:
   - PKCE/State handoff flow designed for both browser and VS Code extension use (`/vault/auth/google/start`).
   - State and nonce hashed before storing in `vault_google_states`.
   - Browser callback route (`/vault/auth/google/callback`) verifies authorization code and Google ID token signature via `google.oauth2.id_token` and `google.auth.transport.requests`.
   - Polling endpoint (`/vault/auth/google/poll`) delivers a one-time encrypted session token back to the client.
   - Dedicated identity mapping table (`vault_google_identities`).

---

### 2.8. API Key Lifecycle & Expiry Monitoring
*File: `backend/app/vault.py` (`status`), `backend/app/main.py` (`/vault/summary`, `/vault/keys`)*

Automates credential health monitoring based on ISO expiry dates:
- **Status Calculations**:
  - `EXPIRED`: Remaining days $\le 0$.
  - `EXPIRING SOON`: Remaining days $\le$ configurable threshold (default: 30 days).
  - `ACTIVE`: Key is valid and beyond the warning threshold.
  - `NO EXPIRY`: Key has no recorded expiration date.
- **Summary Metrics**:
  - Aggregate counts delivered via `/vault/summary` for instant dashboard and sidebar rendering.
- **Metadata Management**:
  - Full CRUD support: provider, key name, description, expiry date, and scopes/permissions.

---

### 2.9. Static Project Secret Exposure Scanner
*File: `backend/app/vault.py` (`scan_project`), `backend/app/main.py` (`/vault/scan-project`)*

Heuristic scanner to prevent accidental credential commits:
- **Target Files**: Recursively checks `.py`, `.js`, `.ts`, `.tsx`, `.jsx`, `.json`, `.env`, `.yaml`, and `.yml`.
- **Detection Patterns**:
  - OpenAI-style secret keys (`\bsk-[A-Za-z0-9_-]{16,}\b`)
  - GitHub personal access tokens (`\bgh[pousr]_[A-Za-z0-9_]{20,}\b`)
  - Generic secret/token assignments (`(?i)(?:api[_-]?key|secret|token)\s*[:=]\s*['"]...['"]`)
- **Safe Reporting**: Masks all matched tokens (preserving only the first 3 characters) before returning findings.
- **Server Deployment Protection**: Can be disabled remotely using `API_SENTINEL_ALLOW_PROJECT_SCAN=false` to prevent path traversal on shared servers.

---

### 2.10. VS Code Extension
*Directory: `extension/` (Source: `src/extension.ts`, Manifest: `package.json`)*

A TypeScript extension running in VS Code (tested up to package `v0.1.2`):
- **Custom Activity Bar Container**: Custom "API-Sentinel" Activity Bar icon (`resources/shield.svg`).
- **Interactive Security Overview Webview**:
  - Live risk level display (`HIGH`, `MEDIUM`, `LOW`, `NOT SCANNED`).
  - Affected consumer counter.
  - Severity breakdown bars (High, Medium, Low).
  - Interactive collapsible findings list with tags and classification details.
  - Direct action triggers for contract scans and vault operations.
- **In-Editor Diagnostics**:
  - Binds scan findings directly into the VS Code Problems panel and editor lines using `vscode.languages.createDiagnosticCollection('api-sentinel')`.
  - Puts warning squiggles directly on affected frontend consumer code lines.
- **Command Palette Commands**:
  - `API-Sentinel: Scan Demo` (`apiSentinel.scan`)
  - `API-Sentinel: Create Vault Account` (`apiSentinel.vaultRegister`)
  - `API-Sentinel: Vault Sign In` (`apiSentinel.vaultLogin`)
  - `API-Sentinel: Sign In with Google` (`apiSentinel.vaultGoogleLogin`)
  - `API-Sentinel: Add API Key` (`apiSentinel.vaultAddKey`)
  - `API-Sentinel: Manage API Keys` (`apiSentinel.vaultManageKeys`)
  - `API-Sentinel: Check API Key Expiry` (`apiSentinel.vaultCheckExpiry`)
  - `API-Sentinel: Scan Project Secrets` (`apiSentinel.vaultScanSecrets`)
- **Secure Token Storage**:
  - Uses VS Code's native `context.secrets` (Secret Storage API) to store the vault session token securely.
- **Non-Intrusive Expiry Notifications**:
  - Automatically runs on activation; uses `context.globalState` to ensure only one alert is issued per key status transition.

---

### 2.11. React Web Dashboard
*Directory: `dashboard/` (Source: `src/main.tsx`, `src/styles.css`)*

A Vite + React 18 single-page application:
- **Authentication Gateway**: Local sign-in, account creation, and Google OAuth browser handoff.
- **Live Lifecycle Summary Cards**: Interactive count cards for `Active`, `Expiring soon`, `Expired`, and `No expiry`.
- **Encrypted Key Addition Form**: Supports provider, key name, raw API key (password input), description, expiry date, and scopes.
- **Key Management Table**: Displays provider, key name, masked secret, status badge, expiry date, with actions for:
  - **Reveal / Copy**: Prompts for password re-auth, temporarily displays plaintext, and copies it to the system clipboard.
  - **Delete**: Prompts for confirmation and deletes the record.

---

### 2.12. SQLite Persistence Layer
*File: `backend/app/storage.py`*

Provides resilient local storage (`api_sentinel.db`):
- **WAL Mode Enabled**: Uses `PRAGMA journal_mode=WAL` for concurrent readers without write blocking, with 30-second busy timeouts.
- **Database Schema**:
  1. `scans`: Scan history reports with timestamps and JSON bodies.
  2. `vault_users`: User credentials (username, scrypt password hash, created date).
  3. `vault_sessions`: Active session token SHA-256 hashes, user IDs, expiry dates, and re-auth timestamps.
  4. `api_keys`: Fernet-encrypted keys, user association, provider, name, description, scopes, expiry dates, and timestamps.
  5. `vault_google_identities`: Google subject ID, user ID foreign key, and verified email.
  6. `vault_google_states`: Ephemeral OAuth state hashes, nonces, expiry dates, encrypted tokens, and error messages.

---

### 2.13. Containerization & Shared Deployment Setup
*Files: `Dockerfile`, `compose.yaml`, `SHARED_VAULT_DEPLOYMENT.md`*

- **Docker Container**: Hardened Python 3.12-slim container running Uvicorn with a non-root user (`sentinel:10001`).
- **Docker Compose**: Pre-configured service with named volume persistence (`api-sentinel-data:/data`), host loopback binding (`127.0.0.1:8000`), and disabled remote project scanning for multi-user safety.
- **Shared Architecture Guide**: Comprehensive instructions for deploying a team vault server over Tailscale VPN or reverse proxy with HTTPS.

---

### 2.14. Controlled Demo Project & Test Assets
*Directory: `demo-project/`*

A deterministic testing testbed used for evaluation:
- `demo-project/api-v1/openapi.json`: Initial API contract with `/users` and `/legacy` routes.
- `demo-project/api-v2/openapi.json`: Mutated contract with deliberate drift (removed `/legacy`, mutated `id` from integer to string, deleted `email` property, added required `page` query parameter, removed security scheme, exposed `password` field).
- `demo-project/frontend/users.ts`: Client consumer executing `fetch('/users')` and reading `user.email`, generating concrete evidence of consumer disruption.

---

## 3. Automated Test Coverage
*Directory: `backend/tests/`*

All tests pass deterministically via `pytest`:
- **`test_analyzers.py`**:
  - Tests contract drift detection (verifies endpoint removal and data type changes).
  - Tests security vulnerability detection (verifies missing authentication and sensitive fields).
  - Tests client source consumer detection.
  - Tests full scan orchestration and persistence into SQLite.
- **`test_vault.py`**:
  - Tests key encryption at rest (verifies database record differs from plaintext).
  - Tests masked output verification.
  - Tests enforcement of password re-authentication before reveal.
  - Tests expiry status calculation and secret scanner masking.
  - Tests Google OAuth state generation, nonce verification, and token retrieval flow.

---

## 4. Summary of Implemented API Endpoints

| Method | Endpoint | Description | Auth Required |
|---|---|---|---|
| `GET` | `/health` | Service health status check | No |
| `POST` | `/scan` | Executes contract, security, and consumer analysis | No |
| `GET` | `/history` | Returns recent 20 scan history summaries | No |
| `POST` | `/runtime-compare` | Compares live GET responses and JSON shapes | No |
| `POST` | `/vault/auth/register` | Registers a new vault user account | No |
| `POST` | `/vault/auth/login` | Authenticates vault user and returns Bearer token | No |
| `POST` | `/vault/auth/google/start` | Initiates Google OAuth flow, returns auth URL & state | No |
| `GET` | `/vault/auth/google/callback` | Google OAuth callback handler verifying tokens | No |
| `GET` | `/vault/auth/google/poll` | Polls for completed Google OAuth login token | No |
| `POST` | `/vault/auth/logout` | Revokes the current session token | Bearer Token |
| `POST` | `/vault/auth/reauth` | Re-verifies password to grant a 5-minute reveal window | Bearer Token |
| `GET` | `/vault/keys` | Lists all stored keys with masked values and status | Bearer Token |
| `POST` | `/vault/keys` | Encrypts and stores a new API key | Bearer Token |
| `GET` | `/vault/summary` | Returns counts of keys by lifecycle status | Bearer Token |
| `PATCH` | `/vault/keys/{id}` | Updates metadata for an existing key | Bearer Token |
| `DELETE` | `/vault/keys/{id}` | Deletes an API key from the vault | Bearer Token |
| `POST` | `/vault/keys/{id}/reveal` | Decrypts and returns the raw API key | Bearer + Reauth |
| `POST` | `/vault/scan-project` | Scans workspace files for leaked API keys/secrets | Bearer Token |

---

## 5. Implementation Status Checklist

Based on the project roadmap defined in `DEVELOPMENT_PLAN.md` and subsequent security feature additions:

| Stage | Feature / Scope | Status | Notes |
|:---:|---|:---:|---|
| **1** | Architecture, structure, environment verification | **Complete** | Full directory structure established |
| **2** | FastAPI backend & SQLite persistence | **Complete** | Operational with WAL mode |
| **3** | Selected OpenAPI contract checks | **Complete** | Endpoints, methods, params, types, schemas |
| **4** | Declarative security/configuration checks | **Complete** | Schemes, requirements, validation, sensitive fields |
| **5** | JS/TS consumer discovery | **Complete** | Regex matching for `fetch` and Axios calls |
| **6** | Controlled runtime response comparison | **Complete** | Recursive JSON shape and status comparison |
| **7** | Explainable impact assessment | **Complete** | HIGH / MEDIUM / LOW rule-based scoring |
| **8** | VS Code extension & Activity Bar view | **Complete** | Manifest, commands, and modern webview UI |
| **9** | React web dashboard | **Complete** | React 18 + Vite SPA |
| **10** | In-editor code diagnostics | **Complete** | VS Code `DiagnosticCollection` warnings |
| **11** | SQLite scan history | **Complete** | Persistent scan log retrieval |
| **12** | JSON report export | **Complete** | Structured JSON report output |
| **13** | Unit and integration tests | **Complete** | Automated Pytest suite |
| **14** | Controlled demo and evaluation protocol | **Complete** | `demo-project` testbed |
| **15** | End-to-end integration checks | **Complete** | Verified across backend, extension, and dashboard |
| **16** | Advanced API Discovery Engine | **Complete** | Normalized endpoints, $ref resolution, anomaly checks |
| **17** | Comprehensive OpenAPI Spec Analysis | **Complete** | 20 inspection facets, schema constraints, mass assignment |
| **18** | Automated Input Generation Engine | **Complete** | Deterministic baseline, boundary, negative, and safe canaries |
| **19** | Safe Bounded Fuzzing & Target Allowlisting | **Complete** | Strict localhost/allowlist checks, timeout, concurrency bounds |
| **20** | Operation Dependency Detection | **Complete** | Producer-consumer graph linking response fields to parameters |
| **21** | Stateful Sequence Generation | **Complete** | Multi-step CRUD lifecycles with state variable propagation |
| **22** | Dynamic Spec vs Runtime Reconciliation | **Complete** | SPEC_RUNTIME_MISMATCH detection for status, fields, and auth |
| **23** | Version-Aware API Drift Monitoring | **Complete** | BREAKING, POTENTIALLY BREAKING, NON BREAKING, SECURITY |
| **24** | Vulnerability Correlation & Risk Scoring | **Complete** | Unified deduplicated findings with explainable scoring |
| **25** | Extended SQLite Logging & Full Reporting | **Complete** | Normalized tables for operations, tests, runs, findings |
| **+** | Secure API Key Vault (Fernet encryption at rest) | **Complete** | AES-128-CBC + HMAC-SHA256 encrypted storage |
| **+** | Expiry monitoring & proactive notifications | **Complete** | Status calculations and VS Code warning popups |
| **+** | Google OAuth 2.0 Sign-In | **Complete** | Browser PKCE/State flow with Google token verification |
| **+** | Workspace secret exposure scanner | **Complete** | Scans code for OpenAI, GitHub, and generic tokens |
| **+** | Docker & Shared Vault Deployment | **Complete** | Compose config, Dockerfile, and deployment guide |

---

## 6. Extended API Endpoints Reference

| Method | Endpoint | Description | Auth Required |
|---|---|---|---|
| `POST` | `/api/discover` | Normalized API endpoint discovery and anomaly detection | No |
| `POST` | `/api/analyze-spec` | Comprehensive 20-facet OpenAPI security and schema analysis | No |
| `POST` | `/api/generate-inputs` | Generates deterministic baseline, boundary, and canary test inputs | No |
| `POST` | `/api/dependencies` | Discovers producer-consumer dependencies between operations | No |
| `POST` | `/api/sequences` | Generates stateful operational sequences (CRUD lifecycles) | No |
| `POST` | `/api/fuzz` | Bounded safe fuzzing execution against authorized targets | No (Allowlist enforced) |
| `POST` | `/api/reconcile` | Reconciles OpenAPI spec expectations against runtime responses | No |
| `POST` | `/api/drift` | Version-aware contract drift categorization (BREAKING/NON_BREAKING) | No |
| `POST` | `/api/full-scan` | Executes full 4-stage vulnerability detection pipeline | No (Allowlist enforced) |
| `POST` | `/api/scan-cancel` | Signals cancellation event to active scans | No |
| `GET` | `/api/history/filter` | Queries scan history filtered by severity, category, or endpoint | No |
| `GET` | `/api/scans/{scan_id}` | Retrieves full JSON scan report by ID | No |

---

## 7. How to Run the Implemented Project

### 7.1. Start Backend
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r backend/requirements.txt

# Generate a Fernet key for the vault
$env:API_SENTINEL_VAULT_KEY = python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"

# Start FastAPI server
python -m uvicorn backend.app.main:app --reload --port 8000
```

### 7.2. Run Dashboard
```powershell
npm --prefix dashboard install
npm --prefix dashboard run dev
# Open the displayed URL (default http://localhost:5173)
```

### 7.3. Run VS Code Extension
1. Open the project root in VS Code.
2. In a terminal, run:
   ```powershell
   npm --prefix extension install
   npm --prefix extension run compile
   ```
3. Press `F5` to open the **Extension Development Host**.
4. In the Extension Development Host:
   - Click the **API-Sentinel** shield icon in the Activity Bar to open the Security Overview.
   - Run **API-Sentinel: Run Full Security Scan** or **API-Sentinel: Scan Demo** from the Command Palette (`Ctrl+Shift+P`).
   - Use **API-Sentinel: Discover API**, **Generate Test Cases**, or **Analyze Dependencies**.
   - Use **API-Sentinel: Vault Sign In** or **API-Sentinel: Sign In with Google** to unlock the vault.

### 7.4. Run Test Suite
```powershell
python -m pytest backend/tests -v
```
*(20 tests passing across all pipeline modules and regression suites)*

