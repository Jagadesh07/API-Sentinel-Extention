# API-Sentinel

API-Sentinel is a developer-centric security testing, contract drift monitoring, and vulnerability detection platform for RESTful APIs. It implements the four-stage vulnerability detection pipeline from foundational API security literature:

1. **API Discovery**: Extracts normalized endpoints, parameters, schemas, and security requirements; resolves local references; detects specification inconsistencies.
2. **Automated Input Generation**: Generates deterministic valid baseline, boundary, negative, and safe security test cases from OpenAPI schemas.
3. **Execution & Monitoring**: Executes bounded, safe fuzzing and runtime verification against authorized localhost/allowlisted targets with strict timeouts and secret sanitization.
4. **Vulnerability Logging & Reconciliation**: Dynamically reconciles specification expectations against observed runtime behavior, correlates findings with frontend consumer impact, calculates explainable risk scores, and logs sanitized telemetry to SQLite.

---

## Architecture and Core Pipeline

```
OpenAPI Specification
        ↓
[1] API Discovery Engine (Normalized APIEndpoints, $ref Resolution, Inconsistency Checks)
        ↓
[2] Comprehensive Specification Analysis (20 Inspection Facets, Weakness Detection)
        ↓
[3] Contract Drift Monitoring (BREAKING, POTENTIALLY BREAKING, NON BREAKING, SECURITY RELEVANT)
        ↓
[4] Frontend Consumer Discovery (Fetch, Axios, Template Literals, Property Access Tracing)
        ↓
[5] Dependency & Sequence Engine (Producer-Consumer Graph, Stateful CRUD Workflows)
        ↓
[6] Automated Input Generator (Boundary Values, Negative Tests, Safe Canaries)
        ↓
[7] Safe Runtime Execution & Fuzzer (Strict Allowlist, Bounded Concurrency, Secret Sanitization)
        ↓
[8] Specification vs Runtime Reconciliation (SPEC_RUNTIME_MISMATCH, Field Drifts)
        ↓
[9] Finding Correlation & Rule-Based Risk Scoring (HIGH / MEDIUM / LOW with Explainability)
        ↓
[10] SQLite Vulnerability Logging & Reporting (Sanitized Storage, Normalized Relational Tables)
        ↓
VS Code Extension + React Dashboard
```

---

## Feature Implementation Status

### IMPLEMENTED
- **API Discovery**: Normalized `APIEndpoint` schema, parameter extraction, internal `$ref` resolution, anomaly detection (duplicate operation IDs, undocumented path parameters, missing schemas).
- **Comprehensive Spec Analysis**: 20 inspection facets including missing authentication schemes, missing authorization on mutating/privileged paths, unvalidated request bodies, unconstrained strings/integers, unbounded arrays, potential mass assignment, sensitive response properties, and unsafe HTTP methods (`TRACE`).
- **Automated Input Generation**: Deterministic baseline, boundary integer, string length, missing required, null value, invalid data type, invalid enum, unexpected property (mass assignment probing), and safe non-destructive injection probes (SQLi/XSS/path traversal canaries).
- **Operation Dependency Detection**: Producer-consumer analysis linking responses (e.g. `id`, `token`) to path parameters and headers.
- **Stateful Sequence Generation**: CRUD lifecycle and Auth-then-Access workflow generation with state variable propagation.
- **Safe Runtime Fuzzing & Execution**: Target allowlist enforcement (localhost, 127.0.0.1, explicit allowlist; fails closed on unauthorized targets), bounded concurrency, timeouts, rate limiting, cancellation tokens, and dry-run mode.
- **Specification vs Runtime Reconciliation**: Flags `SPEC_RUNTIME_MISMATCH` for status code mismatches, undocumented fields, missing fields, type mismatches, and unauthenticated access on secured endpoints.
- **Continuous API Drift Monitoring**: Version-aware drift categorization into `BREAKING`, `POTENTIALLY_BREAKING`, `NON_BREAKING`, and `SECURITY_RELEVANT`.
- **Enhanced Frontend Impact Analysis**: Scans JS/TS code for `fetch`, `axios`, wrapper functions, template literals, and response property access with confidence levels.
- **Vulnerability Correlation & Explainable Risk Scoring**: Deduplicates findings and scores risk as `HIGH`, `MEDIUM`, or `LOW` with plain-text rationale.
- **Encrypted API Key Vault**: Fernet symmetric encryption at rest, salted scrypt password hashing, session tokens, re-authentication for secret reveals, expiry tracking, Google OAuth 2.0 / OpenID Connect, and project secret scanning.
- **VS Code Extension**: Activity Bar Security Overview webview, in-editor diagnostic squiggles, 9 Command Palette actions, and Secret Storage integration.
- **React Web Dashboard**: React 18 + Vite SPA featuring full pipeline execution, vulnerability browsing, inventory, drift, dependency visualization, reconciliation, and vault management.
- **Deterministic Testbed**: Controlled `demo-project` (`api-v1`, `api-v2`, `users.ts`, `mock_server.py`) and 20 automated Pytest tests.

### PARTIALLY IMPLEMENTED
- **Static Frontend Analysis**: Regex/pattern-based AST approximation. Full TypeScript AST semantic resolution is reserved for future scope.
- **Runtime Testing Scope**: Bounded to GET/POST/PUT/PATCH/DELETE with non-destructive payloads on allowlisted targets.

### FUTURE WORK / NOT IMPLEMENTED
- Third-party crawler or internet-wide active penetration testing (intentionally excluded for safety and scope).
- Machine learning, reinforcement learning, LLM auto-generation (not claimed; pipeline is fully deterministic and rule-based).
- Distributed PostgreSQL backend cluster (local SQLite with WAL mode is standard for this tool).

---

## Installation and Running

### 1. Backend Setup
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r backend/requirements.txt

# Set Fernet master key for the vault
$env:API_SENTINEL_VAULT_KEY = python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"

# Start the FastAPI server
python -m uvicorn backend.app.main:app --reload --port 8000
```

### 2. Dashboard
```powershell
npm --prefix dashboard install
npm --prefix dashboard run dev
# Open the displayed URL (default http://localhost:5173)
```

### 3. VS Code Extension
```powershell
npm --prefix extension install
npm --prefix extension run compile
```
Press `F5` in VS Code to launch the Extension Development Host.

### 4. Automated Tests
```powershell
python -m pytest backend/tests -v
```

---

## Safety and Operational Guardrails

- **Target Allowlisting**: Fuzzing and runtime tests strictly reject any URL outside `localhost`, `127.0.0.1`, or explicit user-configured allowlists. Public targets fail closed.
- **Zero Credential Exposure**: Authorization headers, passwords, cookies, and tokens are masked (`Bearer ••••••••` and `••••••••`) prior to storage in database logs, observation records, or reports.
- **Non-Destructive Testing**: All generated security payloads are safe canary strings to detect input validation handling without causing data destruction.
