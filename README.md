# API-Sentinel

**Developer-centric REST API security testing, contract drift monitoring, and encrypted credential management.**

API-Sentinel analyzes OpenAPI specifications, detects breaking changes and their exact impact on frontend consumers, maps multi-step API dependencies, generates and executes safe bounded runtime tests against authorized targets, and reconciles specification contracts with observed behavior — all unified behind a **React web dashboard**, a **VS Code extension**, and a **Neon PostgreSQL-backed encrypted API Key Vault**.

---

## Table of Contents

- [Core Capabilities](#core-capabilities)
- [System Architecture](#system-architecture)
- [Repository Structure](#repository-structure)
- [Technology Stack](#technology-stack)
- [Security & Safety Guarantees](#security--safety-guarantees)
- [Quick Start](#quick-start)
- [API Overview](#api-overview)
- [Testing & Verification](#testing--verification)
- [Built-In Demo Playground](#built-in-demo-playground)
- [Known Limitations & Production Checklist](#known-limitations--production-checklist)
- [Documentation](#documentation)

---

## Core Capabilities

### 1. API Security & Contract Analysis Pipeline
A deterministic, rule-based pipeline (no external AI/LLM dependency):

1. **API Discovery** (`backend/app/discovery.py`) — Extracts normalized endpoints, parameters, request/response schemas, server URLs, and security requirements; resolves internal `$ref` pointers; flags specification anomalies.
2. **Specification Security Analysis** (`backend/app/spec_analyzer.py`, `backend/app/analyzers.py`) — Detects missing authentication schemes, overly permissive overrides (`security: [{}]`), unprotected mutating/privileged routes, unsafe `TRACE` methods, missing validation constraints, potential mass assignment (`additionalProperties: true`), insecure HTTP server URLs, and sensitive response fields (`password`, `token`, `api_key`, etc.).
3. **Version-Aware Contract Drift** (`backend/app/drift.py`) — Compares OpenAPI `v1` vs `v2` (including `$ref` resolution and parameter type changes) and classifies mutations as `BREAKING`, `POTENTIALLY_BREAKING`, `NON_BREAKING`, or `SECURITY_RELEVANT`.
4. **Frontend Consumer Impact Tracing** (`backend/app/analyzers.py`) — Scans JS/TS/JSX/TSX source files for `fetch`, `axios`, wrapper calls, and template literals (e.g., `` `/users/${userId}` ``); accurately links HTTP methods and OpenAPI routes; skips Fetch/Axios response helpers (`.json()`, `.ok`, `.status`, etc.); distinguishes **removed** response properties from **retained** properties on changed routes.
5. **Dependency & Sequence Mapping** (`backend/app/dependencies.py`) — Builds a producer-consumer graph (e.g., `POST /users` → `id` → `GET /users/{id}`, `POST /auth/login` → `token` → secured routes) and generates stateful CRUD/auth workflows.
6. **Automated Input Generation** (`backend/app/input_generator.py`) — Generates deterministic baseline, missing-required, empty/null, integer boundary, invalid-type, invalid-enum, mass-assignment, malformed-JSON, and non-destructive canary payloads.
7. **Safe Bounded Runtime Execution & Fuzzing** (`backend/app/fuzzer.py`, `backend/app/runtime.py`) — Executes opt-in, rate-limited, cancellable tests strictly against authorized allowlisted targets (with dry-run mode enabled by default and automatic credential redaction).
8. **Specification vs Runtime Reconciliation** (`backend/app/reconciliation.py`) — Flags undocumented status codes, unavailable routes, unauthenticated access on secured endpoints, accepted missing required parameters, missing/undocumented response fields, and strict JSON type mismatches (excluding `bool` from `int`/`number`).
9. **Finding Correlation & Explainable Risk Scoring** (`backend/app/correlation.py`) — Preserves distinct drift mutations, matches consumers exactly by route, deduplicates identical findings, and assigns `HIGH`, `MEDIUM`, or `LOW` risk with plain-text scoring rationale and remediation guidance.
10. **Persistent Scan History** (`backend/app/storage.py`) — Stores scan reports and normalized analysis tables locally in SQLite (`api_sentinel.db`, WAL mode).

### 2. Encrypted API Key Vault (Neon PostgreSQL)
A dedicated cloud-persistent vault with strict cryptographic and authorization boundaries:

- **Authoritative Storage** — Backed by **Neon PostgreSQL 18.7** via SQLAlchemy 2.x, Psycopg 3, and Alembic migrations (`0001_initial_vault_schema`). Fails closed with `HTTP 503` if unconfigured or unreachable — **never silently falls back to SQLite or browser storage**.
- **Full Credential Lifecycle** — Import third-party credentials (OpenAI, GitHub, Stripe, etc.), generate cryptographically random internal API-Sentinel keys (`asv_…`, refusing to spoof third-party providers), list masked metadata, edit metadata/environment/expiry, rotate, revoke, delete, and review sanitized audit logs.
- **Least-Privilege Database Access** — Runtime connections (`DATABASE_URL`) use the restricted `api_sentinel_app` role (DML-only on the 6 vault tables; no DDL or `alembic_version` privileges); migrations use `DIRECT_DATABASE_URL` separately.
- **Encryption & Identity** — Versioned Fernet encryption at rest (`API_SENTINEL_VAULT_KEY` kept outside the database), salted `scrypt` password hashing (`n=2^14, r=8, p=1`), SHA-256 hashed opaque session tokens and OAuth states, local password re-authentication, and subject-bound Google OAuth 2.0 / OpenID Connect re-authentication for key reveals.
- **Hardcoded Secret Scanner** — Scans local project files (with a `2 MB` size limit and automatic exclusions for `.git`, `node_modules`, `.venv`, `__pycache__`, and `backups/`) for common secret patterns and reports masked locations.

### 3. Dual Developer Interfaces
- **React Web Dashboard** (`dashboard/src/main.tsx`) — 8-tab SPA (`Security Pipeline`, `Vulnerabilities`, `API Inventory`, `Contract Drift`, `Dependencies`, `Reconciliation`, `Scan History`, `API Key Vault`) featuring a live database health indicator (`Neon Connected` / `Migration Required` / `Configuration Required` / `Database Unavailable`), 60-second auto-clear for revealed secrets, configurable `VITE_API_BASE_URL`, and full logout state wiping.
- **VS Code Extension** (`extension/src/extension.ts`) — Adds the **API-Sentinel Security Overview** sidebar webview, multi-line editor diagnostic squiggles grouped per file, VS Code `SecretStorage` token storage, and **19 Command Palette commands** synchronized with the same Neon-backed vault.

---

## System Architecture

```text
React Dashboard (127.0.0.1:5173, VITE_API_BASE_URL)
VS Code Extension (19 commands, SecretStorage, apiSentinel.backendUrl)
        │
        │  Authenticated HTTP (Bearer opaque token, Cache-Control: no-store)
        ▼
FastAPI Backend (127.0.0.1:8000, Python 3.11+, sync vault routes)
   ├── Security Pipeline & Scan History ──► SQLite (api_sentinel.db, WAL mode)
   │     (discovery, spec_analyzer, drift, dependencies, input_generator,
   │      fuzzer/runtime [SSRF-guarded], reconciliation, correlation)
   │
   └── API Key Vault (fail-closed HTTP 503; zero silent fallback)
         ├── vault_service.py    (validation, BOLA checks, audit, lifecycle)
         ├── vault_crypto.py     (versioned Fernet ring, scrypt, CSPRNG)
         ├── vault_repository.py (SQLAlchemy 2.x ORM, user_id-scoped)
         ├── rate_limit.py       (sliding-window HTTP 429 protection)
         └── db.py               (Psycopg 3, sslmode=verify-full + certifi CA)
               │
               ▼
         Neon PostgreSQL (database: neondb)
           ├── Runtime role:   api_sentinel_app  (pooled, DML-only)
           └── Migration role: neondb_owner      (direct, Alembic only)
```

---

## Repository Structure

```text
API-Sentinel-Extention/
├── backend/
│   ├── alembic/                      # Alembic migration environment & 0001_initial_vault_schema
│   ├── app/                          # 19 FastAPI, pipeline, and vault modules
│   │   ├── main.py                   # API routes, middleware, CORS, security headers
│   │   ├── db.py                     # SQLAlchemy/Psycopg 3 engine, TLS verify-full, health check
│   │   ├── storage.py                # SQLite persistence for non-vault scan history
│   │   ├── vault*.py                 # Facade, models, crypto, repository, service
│   │   ├── rate_limit.py             # Auth & reveal sliding-window rate limiter
│   │   ├── discovery.py              # OpenAPI extraction, $ref resolver, SSRF allowlist
│   │   ├── spec_analyzer.py          # Deep OpenAPI security/validation analyzer
│   │   ├── analyzers.py              # Contract diffing & frontend consumer tracing
│   │   ├── drift.py                  # Version-aware drift classifier
│   │   ├── dependencies.py           # Producer-consumer graph & CRUD sequence generator
│   │   ├── input_generator.py        # Deterministic boundary, negative & canary generator
│   │   ├── fuzzer.py                 # Safe bounded runtime test executor & sanitizer
│   │   ├── runtime.py                # Allowlist-guarded endpoint comparison
│   │   ├── reconciliation.py         # Spec vs runtime mismatch & JSON type verifier
│   │   └── correlation.py            # Deduplication & explainable risk scoring
│   ├── scripts/
│   │   ├── migrate_sqlite_vault_to_postgres.py  # Dry-run, backup, idempotent SQLite → Neon migration
│   │   └── setup_least_privilege_role.py        # Provisions api_sentinel_app runtime role
│   ├── tests/                        # 11 pytest modules (33 unit & integration tests)
│   └── requirements.txt              # Python dependencies
├── dashboard/
│   ├── src/                          # React 18 + TypeScript + Vite SPA
│   ├── tests/e2e/                    # 4 Playwright Chromium E2E specs (all 8 tabs + Vault)
│   ├── playwright.config.ts          # Traces/screenshots/videos disabled for secret safety
│   └── package.json
├── extension/
│   ├── src/extension.ts              # VS Code extension (webview, diagnostics, 19 commands)
│   ├── tests/integration-sync.cjs    # Headless activation & live Neon sync test
│   ├── resources/shield.svg          # Activity Bar icon
│   └── package.json
├── demo-project/
│   ├── api-v1/openapi.json           # Baseline OpenAPI specification
│   ├── api-v2/openapi.json           # Mutated specification with deliberate flaws
│   ├── frontend/users.ts             # Simulated TypeScript API consumer
│   └── mock_server.py                # Local demo server (port 8001)
├── alembic.ini                       # Alembic configuration
├── compose.yaml / Dockerfile         # Container deployment configuration
├── .env.example                      # Safe backend environment template
└── running.md                        # Step-by-step startup & troubleshooting guide
```

---

## Technology Stack

| Layer | Technologies |
| --- | --- |
| **Backend** | Python 3.11+, FastAPI, Uvicorn, HTTPX, Pydantic |
| **Vault Database** | Neon PostgreSQL 18.7, SQLAlchemy 2.x, Psycopg 3 (`psycopg[binary]`), Alembic |
| **Non-Vault Storage** | SQLite 3 (WAL mode) |
| **Security & Crypto** | `cryptography` (versioned Fernet), `hashlib.scrypt`, `secrets`, `google-auth`, `certifi` |
| **Web Dashboard** | React 18, TypeScript, Vite |
| **VS Code Extension** | TypeScript, VS Code Extension API, `SecretStorage` |
| **Testing & QA** | Pytest, Playwright Chromium (E2E), Node extension integration harness |

---

## Security & Safety Guarantees

- **Zero Client-Side Secrets** — Neither the React dashboard nor the VS Code extension ever receives database URLs, encryption keys, or raw API secrets in storage (`localStorage`/`sessionStorage`/`IndexedDB`). Only opaque bearer session tokens are held (`sessionStorage` in browser, `SecretStorage` in VS Code).
- **Verified Transport Security** — Remote PostgreSQL connections default to `sslmode=verify-full` with CA certificate and hostname verification via `certifi`, preserving `channel_binding=require`.
- **Fail-Closed Outage Handling** — Vault writes return `HTTP 503` when PostgreSQL is unconfigured, unmigrated, or unreachable; transactions roll back cleanly on failure with zero fallback to SQLite or browser caches.
- **Strict Ownership Isolation (BOLA/IDOR)** — Every vault query filters by the authenticated backend `user_id`; cross-account attempts return `404` and commit sanitized `AUTH_FORBIDDEN` audit events.
- **SSRF & Redirect Protection** — URL scanning (`_load_spec_from_url`), fuzzing (`fuzzer.py`), and `/runtime-compare` (`runtime.py`) restrict requests to `localhost`, `127.0.0.1`, `::1`, `testserver`, or explicit `API_SENTINEL_ALLOWED_TARGETS` env entries, validate every redirect hop (`follow_redirects=False`), and unconditionally block cloud metadata addresses (`169.254.*`, `metadata.google.internal`).
- **Response Hardening & Abuse Control** — All `/vault*` and `/health*` responses include `Cache-Control: no-store, private`, `Pragma: no-cache`, and `X-Content-Type-Options: nosniff`. Sliding-window rate limits protect registration, login, re-authentication, Google OAuth start, and key reveals (`HTTP 429` + `Retry-After`).
- **Non-Destructive Testing & Redaction** — Authorization headers, cookies, passwords, tokens, and API keys are masked before storage or logging. All generated security payloads are safe canaries.
- **Privacy-Conscious Audit Log** — `vault_audit_events` tracks auth, CRUD, reveal, rotation, revocation, denied access, and migration events without storing raw secrets, passwords, or tokens.

---

## Quick Start

For full setup, migration, and troubleshooting steps, see **[running.md](running.md)**.

```powershell
# 1. Start the FastAPI backend (port 8000)
.\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --reload --port 8000

# 2. Verify live Neon PostgreSQL readiness
curl http://127.0.0.1:8000/health/ready

# 3. Start the React dashboard (port 5173)
npm --prefix dashboard run dev

# 4. Compile the VS Code extension (then press F5 in VS Code)
npm --prefix extension run compile
```

---

## API Overview

| Group | Endpoints |
| --- | --- |
| **Health** | `GET /health`, `GET /health/ready` |
| **Pipeline** | `POST /api/full-scan`, `POST /api/discover`, `POST /api/analyze-spec`, `POST /api/drift`, `POST /api/dependencies`, `POST /api/sequences`, `POST /api/generate-inputs`, `POST /api/fuzz`, `POST /api/reconcile`, `POST /api/scan-cancel`, `POST /scan`, `POST /runtime-compare` |
| **Scan History** | `GET /history`, `GET /api/history/filter`, `GET /api/scans/{scan_id}` |
| **Vault Auth** | `POST /vault/auth/register`, `POST /vault/auth/login`, `POST /vault/auth/logout`, `GET /vault/auth/me`, `POST /vault/auth/reauth`, `POST /vault/auth/google/start`, `POST /vault/auth/google/reauth/start`, `GET /vault/auth/google/callback`, `GET /vault/auth/google/poll` |
| **Vault Keys & Audit** | `GET /vault/keys`, `GET /vault/keys/{id}`, `GET /vault/summary`, `POST /vault/keys`, `POST /vault/keys/import`, `POST /vault/keys/generate`, `PATCH /vault/keys/{id}`, `POST /vault/keys/{id}/revoke`, `POST /vault/keys/{id}/rotate`, `DELETE /vault/keys/{id}`, `POST /vault/keys/{id}/reveal`, `GET /vault/audit`, `POST /vault/scan-project` |

Interactive Swagger documentation is available at `http://127.0.0.1:8000/docs` while the backend is running.

---

## Testing & Verification

Latest verified results are recorded in **[API_SENTINEL_OMEGA_VERIFICATION_REPORT.md](API_SENTINEL_OMEGA_VERIFICATION_REPORT.md)** and `api_sentinel_verification_results.json`.

| Suite | Command | Latest Result |
| --- | --- | --- |
| Backend unit, vault, migration & security tests | `.\.venv\Scripts\python.exe -m pytest backend/tests -v` | **33 passed, 0 failed** |
| Dashboard production build | `npm --prefix dashboard run build` | **Passed** (`tsc -b && vite build`) |
| Dashboard Playwright Chromium E2E | `npm --prefix dashboard run test:e2e` | **4/4 specs passed** (all 8 tabs + full Vault lifecycle, refresh, storage clear, fresh context, isolation, `503` outage UX) |
| Extension TypeScript compile | `npm --prefix extension run compile` | **Passed** (`0` errors) |
| Extension activation & live Neon sync | `node extension/tests/integration-sync.cjs` | **7/7 checks passed** (19 commands, bidirectional Neon sync) |
| Git & bundle secret scans | Automated regex audit | **0 matches** |

---

## Built-In Demo Playground

`demo-project/` provides a deterministic, intentionally vulnerable local testbed:
- `api-v1/openapi.json` — baseline spec with bearer auth and strict schemas.
- `api-v2/openapi.json` — mutated spec introducing breaking changes (removed `/legacy`, removed `email` on `/users`, required `page` query param, changed `/users/{id}` path parameter from `integer` to `string`), dropped global auth, weakened validation (`additionalProperties: true`), and an unprotected `/admin/config` route returning `api_key`.
- `frontend/users.ts` — consumer code exercising `/users`, `` `/users/${userId}` ``, and `/legacy`.
- `mock_server.py` — local FastAPI target on port `8001` exhibiting mass assignment and unauthenticated admin exposure for safe experimentation.

---

## Known Limitations & Production Checklist

- **Local vs. Remote Hosting** — Connecting a `localhost:8000` backend to Neon makes vault *data* cloud-persistent across restarts and browser clears, not remotely reachable from other networks. Multi-device access requires hosting FastAPI behind HTTPS (or a private VPN such as Tailscale) and setting `VITE_API_BASE_URL` / `apiSentinel.backendUrl`.
- **Rate Limiter & Browser Sessions** — The built-in rate limiter is in-memory (single process); deploy reverse-proxy/edge rate limiting before scaling horizontally. Browser dashboard sessions use `sessionStorage` bearer tokens; migrating to `HttpOnly; Secure; SameSite=Lax` cookies with CSRF tokens is recommended for public multi-user hosting.
- **Credential Hygiene** — Rotate any database credentials shared outside `.env`, terminate stale Neon sessions, and preserve `API_SENTINEL_VAULT_KEY` securely outside the database.
- **Frontend Analysis Scope** — Static consumer tracing uses deterministic regex heuristics rather than a full TypeScript AST compiler.
- **Dashboard Dependency Advisories** — `npm audit --omit=dev` flags 3 advisories (`vite`, `es-toolkit`, `source-map-js`) documented in the verification report for deliberate upgrade review.
- **Non-Vault Storage** — Security scan history remains in local SQLite (`api_sentinel.db`), requiring `--workers 1` in Docker deployments.
- **Extension Host Verification** — Automated extension sync tests run in a headless Node host harness (`code` CLI unavailable on PATH); interactive Electron GUI testing and live Google OAuth consent remain manual checks.

---

## Documentation

| Document | Purpose |
| --- | --- |
| [running.md](running.md) | Step-by-step setup, startup, testing, and troubleshooting guide |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Component diagram and security boundary overview |
| [API_KEY_FEATURE.md](API_KEY_FEATURE.md) | Vault schema, endpoints, imported vs. generated keys, and re-authentication |
| [SHARED_VAULT_DEPLOYMENT.md](SHARED_VAULT_DEPLOYMENT.md) | Shared HTTPS deployment, Neon migrations, and SQLite data migration |
| [API_SENTINEL_OMEGA_VERIFICATION_REPORT.md](API_SENTINEL_OMEGA_VERIFICATION_REPORT.md) | Complete system health audit, security findings, performance benchmarks, and verification evidence |
