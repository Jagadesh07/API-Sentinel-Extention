# Implementation Guide

This guide documents the functional source files, responsibilities, and data flows across the API-Sentinel platform.

---

## 1. Backend Modules (`backend/app/`)

### `backend/app/discovery.py`
- **Purpose**: API Discovery Engine.
- **Responsibilities**: Extracts normalized `APIEndpoint` records from OpenAPI specs, resolves internal `$ref` schema references, validates servers and tags, and detects structural anomalies (duplicate `operationId` values, undocumented path parameters, missing request/response schemas).
- **Security Boundary**: Implements `is_target_allowed()`, enforcing strict allowlisting (only `localhost`, `127.0.0.1`, or explicit user-allowed hosts). Fails closed against unauthorized public targets and cloud metadata endpoints.

### `backend/app/spec_analyzer.py`
- **Purpose**: Comprehensive OpenAPI Specification Security Analyzer.
- **Responsibilities**: Evaluates specifications across 20 distinct inspection facets. Detects missing authentication schemes, missing authorization on mutating/privileged routes, overly permissive security declarations (`security: [{}]`), unvalidated request bodies, unconstrained strings/integers, unbounded arrays, potential Mass Assignment risks (`additionalProperties: true`), sensitive response properties (`password`, `secret`, `token`, `ssn`), and unsafe HTTP methods (`TRACE`).

### `backend/app/input_generator.py`
- **Purpose**: Automated Input Generation Engine.
- **Responsibilities**: Generates deterministic test cases: valid baseline inputs, boundary integers, string lengths, missing required fields, nulls, invalid data types, invalid enums, invalid formats, mass assignment probes, and safe non-destructive security canaries (SQLi, XSS, and path traversal test strings). Bounded by `max_cases_per_endpoint`.

### `backend/app/dependencies.py`
- **Purpose**: API Operation Dependency and Stateful Sequence Generation Engine.
- **Responsibilities**: Discovers producer-consumer relationships between endpoints (e.g. `POST /users` producing `id` consumed by `GET /users/{id}`, or `POST /auth/login` producing `token` consumed by secured endpoints). Builds directed dependency graphs and generates stateful operational sequences (CRUD workflows and Auth-then-Access flows) with state variable binding.

### `backend/app/fuzzer.py`
- **Purpose**: Safe Bounded Fuzzing and Runtime Execution Engine.
- **Responsibilities**: Asynchronously executes test cases against authorized targets using `httpx.AsyncClient`. Enforces concurrency limits (`asyncio.Semaphore`), strict request timeouts, per-request delays, cancellation event checking, and dry-run mode. Sanitizes and masks all sensitive credentials (authorization headers, passwords, cookies) from observations before persistence.

### `backend/app/reconciliation.py`
- **Purpose**: Dynamic Specification vs Runtime Reconciliation Engine.
- **Responsibilities**: Compares documented OpenAPI expectations against actual runtime responses. Flags `SPEC_RUNTIME_MISMATCH` findings for undocumented status codes, missing fields, unexpected shadow properties, data type mismatches, and unauthenticated access permitted on secured endpoints.

### `backend/app/drift.py`
- **Purpose**: Version-Aware Contract Drift Engine.
- **Responsibilities**: Compares specification versions and classifies mutations into `BREAKING`, `POTENTIALLY_BREAKING`, `NON_BREAKING`, and `SECURITY_RELEVANT`. Correlates drift directly with frontend client callers.

### `backend/app/correlation.py`
- **Purpose**: Vulnerability Correlation and Explainable Risk Scoring Engine.
- **Responsibilities**: Deduplicates and unifies findings across static specification analysis, contract drift, runtime reconciliation, fuzzing anomalies, and frontend consumer evidence. Computes rule-based `HIGH`, `MEDIUM`, and `LOW` risk ratings accompanied by plain-text explanations.

### `backend/app/analyzers.py`
- **Purpose**: Baseline deterministic contract, security, and consumer analyzers.
- **Responsibilities**: `load_spec` reads OpenAPI JSON; `contract_findings` compares routes, methods, parameters, and response schemas; `security_findings` performs declarative checks; `source_consumers` scans JS/TS code for `fetch`, `axios`, wrapper functions, template literals, and property access.

### `backend/app/storage.py`
- **Purpose**: SQLite persistence layer with WAL mode.
- **Responsibilities**: Manages 14 relational tables: `scans`, `vault_users`, `vault_sessions`, `api_keys`, `vault_google_identities`, `vault_google_states`, `api_operations`, `generated_test_cases`, `test_runs`, `dependencies`, `api_sequences`, `runtime_observations`, `vulnerability_findings`, and `specification_versions`. Provides query filtering for scan history and sanitized reporting.

### `backend/app/runtime.py`
- **Purpose**: Controlled GET runtime comparison.
- **Responsibilities**: Bounded GET status and recursive JSON shape comparison between two live URLs.

### `backend/app/vault.py`
- **Purpose**: Secure API Key Vault logic.
- **Responsibilities**: Salted scrypt password hashing, Fernet symmetric encryption at rest, session management, Google OAuth PKCE/State flow, expiry tracking, and project secret scanning with masking.

### `backend/app/main.py`
- **Purpose**: FastAPI application orchestration.
- **Responsibilities**: Exposes all REST endpoints for discovery, specification analysis, input generation, dependency detection, sequences, safe fuzzing, reconciliation, drift monitoring, full security scans, history filtering, and vault lifecycle management.

---

## 2. VS Code Extension (`extension/`)

### `extension/src/extension.ts`
- **Responsibilities**:
  - Implements `SentinelDashboard` webview provider with metrics snapshot, correlated findings, action triggers, and vault controls.
  - Registers 16 commands: full scan, quick scan demo, discover API, generate test cases, analyze dependencies, run safe runtime tests (with user confirmation modal), reconcile spec, cancel scan, and full vault credential operations.
  - Creates warning diagnostics in the VS Code editor for lines of code affected by contract drift or vulnerabilities.
  - Stores vault session tokens securely in VS Code `context.secrets`.

---

## 3. React Web Dashboard (`dashboard/`)

### `dashboard/src/main.tsx` & `dashboard/src/styles.css`
- **Responsibilities**:
  - Full single-page React 18 + Vite application with tabbed navigation: Security Pipeline, Vulnerabilities, API Inventory, Contract Drift, Dependencies & Sequences, Reconciliation, Scan History, and API Key Vault.
  - Supports full scan execution with target URL configuration, runtime testing toggles, and dry-run simulation mode.
  - Provides severity filtering, remediation action tables, and full encrypted vault CRUD.

---

## 4. Controlled Demo Environment (`demo-project/`)

- `demo-project/api-v1/openapi.json`: Baseline API specification with user lifecycle and authentication endpoints.
- `demo-project/api-v2/openapi.json`: Mutated specification exhibiting breaking drift, missing security, mass assignment schemas, and unauthenticated privileged paths.
- `demo-project/frontend/users.ts`: Consumer script making direct, parameterized, and template literal calls to API endpoints.
- `demo-project/mock_server.py`: Local mock FastAPI server simulating responses deterministically on localhost for safe runtime verification and reconciliation testing.
