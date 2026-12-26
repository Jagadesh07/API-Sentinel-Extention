# Architecture

```text
VS Code → API-Sentinel Extension → FastAPI Analysis Engine → SQLite
       ↘ React Dashboard             ├─ Contract Analyzer
                                      ├─ Security Analyzer
                                      ├─ Source-Code Analyzer
                                      ├─ Runtime Validator
                                      └─ Evidence/Impact Engine
```

The extension collects paths from the current workspace, invokes the local backend, and presents findings in a sidebar and editor diagnostics. The React dashboard calls the same backend and renders a scan summary.

The contract analyzer compares OpenAPI JSON documents and reports selected breaking changes. The security analyzer reviews OpenAPI configuration for missing security declarations, validation gaps, and likely sensitive fields. The source analyzer identifies JavaScript/TypeScript HTTP calls and response-field references. The runtime validator makes opt-in, controlled GET requests to two URLs and compares status and JSON shapes; it is kept separate from static findings. The evidence engine combines evidence with transparent rules: high-severity breaking changes used by a consumer are HIGH; high static findings or breaking changes are HIGH; medium evidence is MEDIUM; otherwise LOW. SQLite persists scan summaries and findings.

