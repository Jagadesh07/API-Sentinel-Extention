# API-Sentinel — OMEGA System Verification Report

> **Audit Timestamp:** `2026-12-26T16:19Z` | **App Version:** `0.2.0` | **Git HEAD:** `77e157b` (+ working-tree modifications)  
> **Zero secrets, passwords, hashes, ciphertext blobs, or raw keys appear in this report.**

---

## A. Executive Summary

- **Overall System Status:** **BLOCKED — SECURITY OR VERIFICATION REQUIREMENTS REMAIN**
- **Functional & Integration Health:** Every implemented backend, database, encryption, Playwright browser, VS Code extension (headless harness), and security-pipeline check **passed** after applying 4 targeted fixes discovered during this audit.
- **Critical Security Blockers:**
  1. **Database credential rotation unverified (`SEC-OMEGA-001`):** Both the `neondb_owner` password (`DIRECT_DATABASE_URL`) and the `api_sentinel_app` password (`DATABASE_URL`) were previously shared in chat. Rotation in the Neon Console + terminating pre-existing sessions + updating `.env` directly (never via chat) could not be confirmed from the workspace alone.
- **Additional Non-Critical Findings:**
  - `dashboard` production-dependency audit reported **3 advisories** (`vite@8.3.0` critical dev-server advisories, `es-toolkit` high, `source-map-js` high). Not auto-upgraded via `--force` to avoid breaking the build.
  - Interactive VS Code Electron GUI testing and live Google OAuth provider click-through were not executed (no `code` CLI on PATH; no interactive Google consent session).
- **Local Application Readiness:** Ready for local development/testing on `127.0.0.1` once both Neon passwords are rotated.
- **Public Production Deployment Readiness:** **NOT YET READY** — requires rotated credentials, HTTPS hosting (not `localhost`), edge/distributed rate limiting, hardened cookie/CSRF option for browser sessions, `API_SENTINEL_ALLOW_PROJECT_SCAN=false`, and dependency advisory remediation.

---

## B. System Architecture (Verified Live)

```text
React Dashboard (http://127.0.0.1:5173, Vite 8.3.0, 8 tabs)
VS Code Extension (extension/out/extension.js, 19 registered commands, SecretStorage)
        |  Authenticated HTTP (Bearer session token, Cache-Control: no-store)
        v
FastAPI Backend (http://127.0.0.1:8000, Python 3.11.9, SQLAlchemy 2.x, Psycopg 3)
        ├── Security Analysis Pipeline → SQLite (api_sentinel.db)
        │     discovery → spec_analyzer → drift → dependencies → input_generator
        │     → fuzzer/runtime (SSRF-guarded) → reconciliation → correlation
        └── API Key Vault (fail-closed HTTP 503; zero silent SQLite/browser fallback)
              ├── vault_service → vault_crypto (Fernet v1+/scrypt/CSPRNG) → vault_repository
              └── Neon PostgreSQL 18.7 (AWS ap-southeast-1, db: neondb, sslmode=verify-full)
                    ├── Runtime:   api_sentinel_app  (pooled, DML-only on 6 vault tables)
                    └── Migration: neondb_owner      (direct, Alembic 0001_initial_vault_schema)
```

---

## C. Database Health

| Property | Observed Evidence | Status |
| --- | --- | --- |
| Runtime pooled connection | `select_1=1`, `db=neondb`, `role=api_sentinel_app`, `pg=18.7`, `1678.06ms` cold connect | PASS |
| Direct migration connection | `db=neondb`, `role=neondb_owner`, `806.61ms` connect | PASS |
| Transient DNS note | First `alembic current` hit transient `getaddrinfo failed`; immediate retry resolved cleanly (`A`/`AAAA`) and passed | OBSERVED |
| Transport security (TLS) | `sslmode=verify-full` + `channel_binding=require` + `certifi` CA bundle on both endpoints | PASS |
| Runtime role privileges | `rolsuper=False, rolcreatedb=False, rolcreaterole=False, rolbypassrls=False`; `DELETE,INSERT,SELECT,UPDATE` strictly on 6 vault tables; no `alembic_version` access | PASS |
| Alembic revision | `0001_initial_vault_schema (head)` | PASS |
| Tables present | `alembic_version`, `api_keys`, `vault_audit_events`, `vault_auth_identities`, `vault_google_states`, `vault_sessions`, `vault_users` | PASS |
| Referential / uniqueness integrity | `orphan_keys=0, orphan_identities=0, dup_identities=0, dup_users=0` | PASS |
| Sequence alignment | `vault_users` (max 1, next 15), `vault_auth_identities` (max 1, next 2), `api_keys` (max 1, next 14), `vault_audit_events` (max 2, next 83) — all `ok=True` | PASS |
| Existing user data & encryption | `vault_users=1, vault_auth_identities=1, api_keys=1, vault_sessions=0, vault_google_states=0, vault_audit_events=2`; `decrypt_compatible=1/1` | PASS |
| SQLite source & backup | `api_sentinel.db` intact; backup `backups/api_sentinel.backup.20261226T154302Z.db` present | PASS |
| `/health/ready` | `HTTP 200`, `cache-control: no-store, private`, `x-content-type-options: nosniff`, `tls_mode: verify-full` | PASS |
| Cloud persistence & outage | Previously verified backend OS restart persistence + isolated unreachable Postgres returning `HTTP 503` with zero SQLite fallback; re-verified browser refresh, storage deletion, fresh context & `503` UX in Playwright | PASS |

---

## D. Feature Verification Matrix

| Subsystem / Feature | Status | Supporting Evidence |
| --- | --- | --- |
| Workspace & imports (19 backend modules) | PASS | All 19 modules imported cleanly |
| Neon pooled & direct connectivity | PASS | Live `SELECT 1`, `verify-full` TLS, `channel_binding=require` |
| Least-privilege role `api_sentinel_app` | PASS | Catalog confirmed `(False, False, False, False)` & 6-table DML-only |
| Alembic schema & integrity | PASS | `0001_initial_vault_schema`, 0 orphans/duplicates, all sequences valid |
| Existing encrypted user data | PASS | `1/1` decrypt-compatible without secret exposure |
| Auth (register, login, scrypt, hashed tokens, logout) | PASS | Pytest + Playwright (`401` after logout) + Extension harness |
| Google OAuth login & subject-bound re-auth | PASS | Automated unit/integration tests pass; **live Google provider consent UI skipped** |
| Vault CRUD (`generate`, `import`, `list`, `reveal`, `edit`, `rotate`, `revoke`, `delete`, `idempotency`) | PASS | Pytest + Playwright (`E2E-03`–`E2E-12`) + Extension (`EXT-03`–`EXT-06`) |
| Cloud persistence (refresh, clear storage, fresh context) | PASS | Playwright `vault-persistence.spec.ts` passed (`7.4s`); OS reboot not performed |
| Cross-account isolation (BOLA/IDOR) | PASS | Pytest (`404` + `AUTH_FORBIDDEN` audit) + Playwright (`vault-security.spec.ts`) |
| Database outage UX & rollback | PASS | Pytest rollback + simulated `503` in Playwright (`vault-security.spec.ts`) |
| Dashboard tabs (8 implemented tabs) | PASS | `dashboard-tabs.spec.ts` passed (`2.8s`), `0` console/page errors *(note: there is no separate `Tests` tab in the UI)* |
| VS Code extension (headless harness) | PASS | `extension/tests/integration-sync.cjs` `7/7` pass, all 19 commands, bidirectional Neon sync |
| VS Code extension (native Electron GUI) | SKIPPED | `code` CLI not installed on PATH |
| API discovery, spec analysis, dependencies, input gen | PASS | Covered by `pytest backend/tests -v` (`33/33`) |
| Contract drift & consumer diagnostics | PASS | `GET /users` (`email`, `removed`), `GET /users/{id}` (`name`, `retained`), `GET /legacy` (removed), zero `json` false positives |
| Fuzzer, safe runtime & SSRF guards | PASS | Live `POST /runtime-compare` → `403`, `POST /api/full-scan` unauthorized URL → `400`; dry-run & sanitization pass |
| Runtime reconciliation | PASS | Fixed `bool`-vs-`int` and multi-type checks; regression tests pass |
| Risk correlation & scan determinism | PASS | Fixed drift-finding overwrite & substring match; repeated live scans returned identical `34` findings (`551.5ms`) |
| Secret scanner & file-size guard | PASS | Added 2 MB cap & `backups/` exclusion; synthetic secret test passes |
| Dependency & secret leakage audit | PASS | `pip check` clean; `extension` 0 advisories; `dashboard` 3 advisories (documented); Git/history/bundle scans `0` hits |

---

## E. Security Audit Findings

| ID | Severity | Component | Finding & Root Cause | Remediation | Retest | Remaining Risk |
| --- | --- | --- | --- | --- | --- | --- |
| `SEC-OMEGA-001` | **CRITICAL** | `.env` / Neon Console | Both `neondb_owner` and `api_sentinel_app` passwords were shared in chat prior to this audit; rotation cannot be proven from local files alone | Rotate both roles in Neon Console, terminate old sessions, update `.env` locally (never in chat) | **OPEN (BLOCKER)** | Exposure until rotated |
| `SEC-OMEGA-002` | **HIGH** | `runtime.py` & `/runtime-compare` | `compare_get()` accepted arbitrary URLs with no `is_target_allowed()` check (SSRF risk to metadata/private IPs) | Added allowlist validation in `compare_get()` & mapped `PermissionError` → HTTP `403` in `main.py` | **PASS** (unit + live `403`) | DNS rebinding hardening recommended for multi-tenant use |
| `SEC-OMEGA-003` | **HIGH** (dev-only) | `dashboard/package.json` (`vite@8.3.0`) | `npm audit --omit=dev` flagged 3 advisories (`vite` critical, `es-toolkit` high, `source-map-js` high) | Documented; not force-upgraded to avoid breaking build | OPEN (non-local-blocker) | Low locally (bound to `127.0.0.1`); review before deployment |
| `SEC-OMEGA-004` | **MEDIUM** | `reconciliation.py` | `isinstance(True, int)` treated booleans as integers; string/boolean/array/object mismatches unchecked | Excluded `bool` from `int`/`number` and added full JSON type checks | **PASS** | Low |
| `SEC-OMEGA-005` | **MEDIUM** | `correlation.py` | Drift findings keyed only by endpoint (overwrote earlier mutations on `/users`); consumer link used substring `in` (`"/users" in "/users/{id}"`) | Keyed drift by `(endpoint, title, detail hash)` and changed consumer match to `==` | **PASS** (`34` deterministic findings) | Low |
| `SEC-OMEGA-006` | **LOW** | `vault_service.py` | `scan_project()` lacked file-size cap and `backups/` directory exclusion | Added `2 MB` size limit and excluded `backups/` | **PASS** | Low |
| `SEC-OMEGA-007` | **LOW** | `main.py` / `rate_limit.py` / `sessionStorage` | In-memory rate limiter is single-process; browser session token lives in `sessionStorage` | Documented for public hosting (edge rate limit + `HttpOnly; Secure` cookies + CSRF) | DOCUMENTED | Production multi-instance deployment |

---

## F. Automated Test Results

| Category | Test Files / Suites | Individual Cases | Passed | Failed | Skipped / Blocked | Duration |
| --- | --- | --- | --- | --- | --- | --- |
| Backend Pytest (`pytest backend/tests -v`) | 11 files | 33 | 33 | 0 | 0 | `8.79s` |
| Playwright Chromium E2E (`npm --prefix dashboard run test:e2e`) | 4 specs | 4 tests (all 8 tabs + E2E-01–15) | 4 | 0 | 0 | `1.5m` |
| VS Code Extension Harness (`extension/tests/integration-sync.cjs`) | 1 harness | 7 checks (19 commands) | 7 | 0 | 0 (Electron GUI skipped) | ~`10s` |
| Live Neon DB & SSRF Verification | 1 live check | 7 checks | 7 | 0 | 0 | ~`10s` |
| Builds (`dashboard` + `extension`) | 2 builds | 2 | 2 | 0 | 0 | `<1s` |
| Secret & Dependency Audits | 4 checks | 4 | 4 | 0 | 0 (`vite` advisory noted) | ~`16s` |

*(1 upstream Starlette `TestClient` deprecation warning in pytest; `0` errors.)*

---

## G. Performance & Resource Measurements

| Metric | Measurement | Conditions / Sample Size |
| --- | --- | --- |
| Runtime pooled cold connect + `SELECT 1` | `1678.06 ms` | Neon AWS `ap-southeast-1`, `verify-full`, n=1 |
| Direct migration connect + `SELECT 1` | `806.61 ms` | Neon AWS `ap-southeast-1`, `verify-full`, n=1 |
| Live `/health/ready` (warm, incl. schema check) | median `836.84 ms` (min `701.81`, max `1056.96`) | HTTP over `127.0.0.1:8000` → Neon, n=5 |
| Live `/api/full-scan` (demo v1 vs v2, static) | `551.5 ms` | 34 correlated findings, SQLite save |
| Dashboard production build | `366 ms` | `tsc -b && vite build` |
| FastAPI `python` process (PID `23260`) | `102.9 MB` RSS, `4.08 s` CPU | Idle + light requests |
| Vite `node` process (PID `20320`) | `86.3 MB` RSS, `1.94 s` CPU | Idle dev server |

*(Remote round-trip latency dominates Neon calls because the workspace connects over the internet to AWS `ap-southeast-1`; co-locating the backend in `ap-southeast-1` eliminates this overhead in production.)*

---

## H. Repairs Applied

1. [backend/app/runtime.py](backend/app/runtime.py) & [backend/app/main.py](backend/app/main.py): Added `is_target_allowed()` SSRF validation to `compare_get()` and returned HTTP `403` from `/runtime-compare`. Verified with unit test + live `403` probe.
2. [backend/app/reconciliation.py](backend/app/reconciliation.py): Fixed `bool` passing `isinstance(..., int)` and added `number`, `string`, `boolean`, `array`, `object` type checks. Verified with regression test.
3. [backend/app/correlation.py](backend/app/correlation.py): Prevented distinct drift mutations on the same route from overwriting each other and changed consumer matching from substring `in` to exact `==`. Verified with regression test + live scan (`34` findings).
4. [backend/app/vault_service.py](backend/app/vault_service.py): Added `2 MB` file size guard and excluded `backups/` in `scan_project()`.
5. Added regression tests in [test_fuzzer_and_runtime.py](backend/tests/test_fuzzer_and_runtime.py), [test_reconciliation.py](backend/tests/test_reconciliation.py), [test_correlation_and_risk.py](backend/tests/test_correlation_and_risk.py), and [dashboard/tests/e2e/dashboard-tabs.spec.ts](dashboard/tests/e2e/dashboard-tabs.spec.ts).

---

## I. Remaining Limitations

1. **Mandatory credential rotation (`SEC-OMEGA-001`)**: Rotate both `neondb_owner` and `api_sentinel_app` passwords in Neon Console, terminate old sessions, and update `.env` directly.
2. **Native VS Code Electron GUI & live Google OAuth UI**: Not executed interactively (`code` CLI unavailable; Google consent requires user browser interaction).
3. **OS reboot**: Backend OS-process restart and browser storage deletion were verified; full Windows reboot was not executed.
4. **Dashboard `npm audit`**: `vite@8.3.0`, `es-toolkit`, and `source-map-js` advisories remain to be upgraded intentionally in a dedicated dependency PR.
5. **Public deployment**: Still local-only (`127.0.0.1:8000` / `127.0.0.1:5173`).
6. **Non-vault scan history**: Continues using SQLite (`api_sentinel.db`).

---

## J. Recovery & Rollback

- Keep `API_SENTINEL_VAULT_KEY` unchanged; never regenerate it.
- All code fixes are minimal, backward-compatible, and isolated to `runtime.py`, `main.py`, `reconciliation.py`, `correlation.py`, and `vault_service.py` (revert via `git checkout -- <file>` if ever needed).
- `api_sentinel.db` and `backups/api_sentinel.backup.20261226T154302Z.db` remain intact; zero destructive database operations were performed.
- Synthetic test cleanup confirmed: `CLEANED_PW_USERS=4`, `EXT_CLEANUP=1`, final Neon counts `vault_users=1, vault_auth_identities=1, api_keys=1, vault_sessions=0, vault_google_states=0, vault_audit_events=2`.
- Normal backend (`127.0.0.1:8000`) and dashboard (`127.0.0.1:5173`) remain running and healthy.
