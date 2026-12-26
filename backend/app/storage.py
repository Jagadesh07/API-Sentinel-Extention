"""SQLite persistence for local scan history."""
import json
import os
import sqlite3
from pathlib import Path
from typing import Any, Optional

# A shared deployment must point every backend process at the same persistent
# volume.  Keep the default for local development, but allow an absolute path
# (for example /data/api_sentinel.db in Docker) in production.
DB_PATH = Path(os.getenv("API_SENTINEL_DATABASE", "api_sentinel.db")).expanduser()


def _connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH, timeout=30)
    # WAL permits readers while a writer is committing. SQLite is still a
    # single-writer database, so the deployed service must use one worker.
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA busy_timeout=30000")
    connection.execute("PRAGMA foreign_keys=ON")
    return connection


def initialize() -> None:
    with _connect() as connection:
        # Existing tables
        connection.execute("CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY, created_at TEXT DEFAULT CURRENT_TIMESTAMP, report TEXT NOT NULL)")
        connection.execute("CREATE TABLE IF NOT EXISTS vault_users (id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP)")
        connection.execute("CREATE TABLE IF NOT EXISTS vault_sessions (token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires_at TEXT NOT NULL, reauth_until TEXT, FOREIGN KEY(user_id) REFERENCES vault_users(id))")
        connection.execute("CREATE TABLE IF NOT EXISTS api_keys (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, provider TEXT NOT NULL, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', encrypted_key TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP, updated_at TEXT DEFAULT CURRENT_TIMESTAMP, expiry_date TEXT, scopes TEXT NOT NULL DEFAULT '', FOREIGN KEY(user_id) REFERENCES vault_users(id))")
        connection.execute("CREATE TABLE IF NOT EXISTS vault_google_identities (subject TEXT PRIMARY KEY, user_id INTEGER UNIQUE NOT NULL, email TEXT NOT NULL, name TEXT NOT NULL DEFAULT '', picture TEXT NOT NULL DEFAULT '', FOREIGN KEY(user_id) REFERENCES vault_users(id))")
        for col in ("name", "picture"):
            try:
                connection.execute(f"ALTER TABLE vault_google_identities ADD COLUMN {col} TEXT NOT NULL DEFAULT ''")
            except sqlite3.OperationalError:
                pass
        connection.execute("CREATE TABLE IF NOT EXISTS vault_google_states (state_hash TEXT PRIMARY KEY, nonce TEXT NOT NULL, expires_at TEXT NOT NULL, token_encrypted TEXT, error TEXT)")

        # Extended vulnerability detection pipeline tables
        connection.execute("CREATE TABLE IF NOT EXISTS api_operations (id INTEGER PRIMARY KEY, scan_id INTEGER, path TEXT NOT NULL, method TEXT NOT NULL, operation_id TEXT, tags TEXT, raw_spec TEXT, FOREIGN KEY(scan_id) REFERENCES scans(id))")
        connection.execute("CREATE TABLE IF NOT EXISTS generated_test_cases (id INTEGER PRIMARY KEY, scan_id INTEGER, tc_id TEXT, endpoint TEXT NOT NULL, method TEXT NOT NULL, category TEXT NOT NULL, parameter TEXT, location TEXT, payload TEXT, expected_result TEXT, risk_level TEXT, FOREIGN KEY(scan_id) REFERENCES scans(id))")
        connection.execute("CREATE TABLE IF NOT EXISTS test_runs (id INTEGER PRIMARY KEY, scan_id INTEGER, target_url TEXT, total_tests INTEGER, passed INTEGER, failed INTEGER, anomalies INTEGER, created_at TEXT DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(scan_id) REFERENCES scans(id))")
        connection.execute("CREATE TABLE IF NOT EXISTS dependencies (id INTEGER PRIMARY KEY, scan_id INTEGER, source_op TEXT NOT NULL, target_op TEXT NOT NULL, produced_value TEXT, consumed_param TEXT, confidence REAL, reason TEXT, FOREIGN KEY(scan_id) REFERENCES scans(id))")
        connection.execute("CREATE TABLE IF NOT EXISTS api_sequences (id INTEGER PRIMARY KEY, scan_id INTEGER, name TEXT NOT NULL, sequence_json TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(scan_id) REFERENCES scans(id))")
        connection.execute("CREATE TABLE IF NOT EXISTS runtime_observations (id INTEGER PRIMARY KEY, test_run_id INTEGER, endpoint TEXT, method TEXT, status_code INTEGER, elapsed_ms REAL, anomaly TEXT, sanitized_request TEXT, sanitized_response TEXT, FOREIGN KEY(test_run_id) REFERENCES test_runs(id))")
        connection.execute("CREATE TABLE IF NOT EXISTS vulnerability_findings (id INTEGER PRIMARY KEY, scan_id INTEGER, finding_id TEXT, category TEXT, severity TEXT, confidence TEXT, title TEXT, description TEXT, endpoint TEXT, method TEXT, evidence TEXT, remediation TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(scan_id) REFERENCES scans(id))")
        connection.execute("CREATE TABLE IF NOT EXISTS specification_versions (id INTEGER PRIMARY KEY, spec_name TEXT NOT NULL, version TEXT, content_hash TEXT, raw_spec TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP)")


def save(report: dict[str, Any]) -> int:
    # Also supports direct use by tests and command-line callers before app startup.
    initialize()
    with _connect() as connection:
        cursor = connection.execute("INSERT INTO scans(report) VALUES(?)", (json.dumps(report),))
        scan_id = int(cursor.lastrowid)

        # Populate normalized tables if available in report
        try:
            # 1. API Endpoints / Operations
            endpoints = report.get("api_inventory") or report.get("endpoints") or []
            for ep in endpoints:
                connection.execute(
                    "INSERT INTO api_operations(scan_id, path, method, operation_id, tags, raw_spec) VALUES(?, ?, ?, ?, ?, ?)",
                    (scan_id, ep.get("path", ""), ep.get("method", ""), ep.get("operation_id", ""), json.dumps(ep.get("tags", [])), json.dumps(ep))
                )

            # 2. Generated Test Cases
            gen_tests = report.get("generated_tests", {}).get("test_cases", [])
            for tc in gen_tests:
                connection.execute(
                    "INSERT INTO generated_test_cases(scan_id, tc_id, endpoint, method, category, parameter, location, payload, expected_result, risk_level) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (scan_id, tc.get("id", ""), tc.get("endpoint", ""), tc.get("method", ""), tc.get("category", ""), tc.get("parameter", ""), tc.get("location", ""), json.dumps(tc.get("value", "")), tc.get("expected_result", ""), tc.get("risk_level", ""))
                )

            # 3. Dependencies
            deps = report.get("dependencies", [])
            for d in deps:
                connection.execute(
                    "INSERT INTO dependencies(scan_id, source_op, target_op, produced_value, consumed_param, confidence, reason) VALUES(?, ?, ?, ?, ?, ?, ?)",
                    (scan_id, d.get("source_operation", ""), d.get("target_operation", ""), d.get("produced_value", ""), d.get("consumed_parameter", ""), float(d.get("confidence_score", 0.0)), d.get("reason", ""))
                )

            # 4. Sequences
            seqs = report.get("sequences", [])
            for s in seqs:
                connection.execute(
                    "INSERT INTO api_sequences(scan_id, name, sequence_json) VALUES(?, ?, ?)",
                    (scan_id, s.get("name", ""), json.dumps(s))
                )

            # 5. Vulnerability Findings
            findings = report.get("correlated_findings") or report.get("findings") or []
            for f in findings:
                connection.execute(
                    "INSERT INTO vulnerability_findings(scan_id, finding_id, category, severity, confidence, title, description, endpoint, method, evidence, remediation) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (scan_id, f.get("id", ""), f.get("category", ""), f.get("severity", ""), f.get("confidence", "HIGH"), f.get("title", ""), f.get("description", f.get("detail", "")), f.get("endpoint", f.get("path", "")), f.get("method", ""), json.dumps(f.get("evidence", [])), f.get("remediation", ""))
                )

            # 6. Runtime observations & test run
            runtime_res = report.get("runtime_results")
            if runtime_res and isinstance(runtime_res, dict):
                obs_list = runtime_res.get("observations", [])
                anomalies = runtime_res.get("anomalies_detected", 0)
                cur = connection.execute(
                    "INSERT INTO test_runs(scan_id, target_url, total_tests, passed, failed, anomalies) VALUES(?, ?, ?, ?, ?, ?)",
                    (scan_id, runtime_res.get("target", ""), len(obs_list), len(obs_list) - anomalies, 0, anomalies)
                )
                run_id = cur.lastrowid
                for o in obs_list:
                    connection.execute(
                        "INSERT INTO runtime_observations(test_run_id, endpoint, method, status_code, elapsed_ms, anomaly, sanitized_request, sanitized_response) VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
                        (run_id, o.get("endpoint", ""), o.get("method", ""), o.get("response", {}).get("status_code", 0) if o.get("response") else 0, o.get("elapsed_ms", 0.0), json.dumps(o.get("anomaly", {})), json.dumps(o.get("request", {})), json.dumps(o.get("response", {})))
                    )
        except Exception:
            # Table inserts must never fail the overall report persistence
            pass

        return scan_id


def history() -> list[dict[str, Any]]:
    initialize()
    with _connect() as connection:
        rows = connection.execute("SELECT id, created_at, report FROM scans ORDER BY id DESC LIMIT 20").fetchall()
    return [{"id": row[0], "created_at": row[1], "summary": json.loads(row[2]).get("summary", {})} for row in rows]


def get_scan(scan_id: int) -> Optional[dict[str, Any]]:
    """Retrieve complete JSON scan report by ID."""
    initialize()
    with _connect() as connection:
        row = connection.execute("SELECT id, created_at, report FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if not row:
        return None
    data = json.loads(row[2])
    data["id"] = row[0]
    data["created_at"] = row[1]
    return data


def filter_history(
    severity: Optional[str] = None,
    category: Optional[str] = None,
    endpoint: Optional[str] = None,
    limit: int = 50
) -> list[dict[str, Any]]:
    """Query scan history with optional filters on severity, category, or endpoint."""
    initialize()
    with _connect() as connection:
        query = "SELECT s.id, s.created_at, s.report FROM scans s ORDER BY s.id DESC LIMIT ?"
        rows = connection.execute(query, (limit,)).fetchall()

    filtered = []
    for row in rows:
        try:
            report = json.loads(row[2])
            findings = report.get("correlated_findings") or report.get("findings") or []

            # Apply in-memory filters on findings
            matched_findings = findings
            if severity:
                matched_findings = [f for f in matched_findings if str(f.get("severity", "")).upper() == severity.upper()]
            if category:
                matched_findings = [f for f in matched_findings if category.lower() in str(f.get("category", "")).lower()]
            if endpoint:
                matched_findings = [f for f in matched_findings if endpoint.lower() in str(f.get("endpoint", f.get("path", ""))).lower()]

            if matched_findings or (not severity and not category and not endpoint):
                filtered.append({
                    "id": row[0],
                    "created_at": row[1],
                    "summary": report.get("summary", {}),
                    "matched_findings_count": len(matched_findings),
                    "top_findings": matched_findings[:5]
                })
        except Exception:
            continue

    return filtered

