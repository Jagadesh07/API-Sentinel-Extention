"""Local authenticated API-key vault. Secrets are encrypted at rest with Fernet."""
import base64
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

from .storage import DB_PATH, _connect, initialize

SESSION_HOURS = 8
REAUTOH_MINUTES = 5
DEFAULT_EXPIRY_WARNING_DAYS = 30
GOOGLE_STATE_MINUTES = 10

def _connection() -> sqlite3.Connection:
    initialize()
    con = _connect()
    con.row_factory = sqlite3.Row
    return con

def _fernet() -> Fernet:
    key = os.getenv("API_SENTINEL_VAULT_KEY")
    if not key:
        raise ValueError("API_SENTINEL_VAULT_KEY must be set to a Fernet key before using the vault")
    return Fernet(key.encode())

def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    derived = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return f"{base64.b64encode(salt).decode()}${base64.b64encode(derived).decode()}"

def verify_password(password: str, encoded: str) -> bool:
    salt_b64, digest_b64 = encoded.split("$", 1)
    candidate = hash_password(password, base64.b64decode(salt_b64))
    return hmac.compare_digest(candidate, encoded)

def register(username: str, password: str) -> None:
    if len(username.strip()) < 3 or len(password) < 12:
        raise ValueError("Username must have 3 characters and password must have 12 characters")
    try:
        with _connection() as con:
            con.execute("INSERT INTO vault_users(username, password_hash) VALUES (?, ?)", (username.strip(), hash_password(password)))
    except sqlite3.IntegrityError as error:
        raise ValueError("Username already exists") from error

def login(username: str, password: str) -> str:
    with _connection() as con:
        user = con.execute("SELECT id, password_hash FROM vault_users WHERE username = ?", (username.strip(),)).fetchone()
        if not user or not verify_password(password, user["password_hash"]):
            raise PermissionError("Invalid vault credentials")
        return _create_session(con, int(user["id"]))

def _token_hash(token: str) -> str: return hashlib.sha256(token.encode()).hexdigest()

def _create_session(con: sqlite3.Connection, user_id: int) -> str:
    token = secrets.token_urlsafe(32)
    expiry = datetime.now(timezone.utc) + timedelta(hours=SESSION_HOURS)
    con.execute("INSERT INTO vault_sessions(token_hash, user_id, expires_at) VALUES (?, ?, ?)", (_token_hash(token), user_id, expiry.isoformat()))
    return token

def current_user(token: str | None, require_reauth: bool = False) -> int:
    if not token: raise PermissionError("Vault authentication required")
    with _connection() as con:
        row = con.execute("SELECT user_id, expires_at, reauth_until FROM vault_sessions WHERE token_hash = ?", (_token_hash(token),)).fetchone()
        now = datetime.now(timezone.utc)
        if not row or datetime.fromisoformat(row["expires_at"]) <= now: raise PermissionError("Vault session is invalid or expired")
        if require_reauth and (not row["reauth_until"] or datetime.fromisoformat(row["reauth_until"]) <= now):
            is_google = con.execute("SELECT 1 FROM vault_google_identities WHERE user_id = ?", (int(row["user_id"]),)).fetchone()
            if not is_google:
                raise PermissionError("Re-authentication required to reveal a key")
    return int(row["user_id"])

def reauthenticate(token: str, password: str) -> None:
    user_id = current_user(token)
    with _connection() as con:
        row = con.execute("SELECT password_hash FROM vault_users WHERE id = ?", (user_id,)).fetchone()
        if not row or not verify_password(password, row["password_hash"]): raise PermissionError("Invalid vault credentials")
        until = (datetime.now(timezone.utc) + timedelta(minutes=REAUTOH_MINUTES)).isoformat()
        con.execute("UPDATE vault_sessions SET reauth_until = ? WHERE token_hash = ?", (until, _token_hash(token)))

def logout(token: str | None) -> None:
    if token:
        with _connection() as con: con.execute("DELETE FROM vault_sessions WHERE token_hash = ?", (_token_hash(token),))

def create_google_state() -> tuple[str, str]:
    """Create a one-time browser-login state; only its hash reaches SQLite."""
    state, nonce = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    expires = datetime.now(timezone.utc) + timedelta(minutes=GOOGLE_STATE_MINUTES)
    with _connection() as con:
        con.execute("DELETE FROM vault_google_states WHERE expires_at <= ?", (datetime.now(timezone.utc).isoformat(),))
        con.execute("INSERT INTO vault_google_states(state_hash, nonce, expires_at) VALUES (?, ?, ?)", (_token_hash(state), nonce, expires.isoformat()))
    return state, nonce

def google_nonce(state: str) -> str:
    with _connection() as con:
        row = con.execute("SELECT nonce, expires_at FROM vault_google_states WHERE state_hash = ?", (_token_hash(state),)).fetchone()
    if not row or datetime.fromisoformat(row["expires_at"]) <= datetime.now(timezone.utc):
        raise PermissionError("Google sign-in request is invalid or expired")
    return str(row["nonce"])

def complete_google_login(state: str, subject: str, email: str, name: str = "", picture: str = "") -> None:
    """Link a verified Google subject to a vault user and finish one-time login."""
    with _connection() as con:
        request = con.execute("SELECT expires_at FROM vault_google_states WHERE state_hash = ?", (_token_hash(state),)).fetchone()
        if not request or datetime.fromisoformat(request["expires_at"]) <= datetime.now(timezone.utc):
            raise PermissionError("Google sign-in request is invalid or expired")
        identity = con.execute("SELECT user_id FROM vault_google_identities WHERE subject = ?", (subject,)).fetchone()
        if identity:
            user_id = int(identity["user_id"])
            con.execute("UPDATE vault_google_identities SET email = ?, name = ?, picture = ? WHERE subject = ?", (email, name, picture, subject))
        else:
            username = f"google-{subject}"
            con.execute("INSERT INTO vault_users(username, password_hash) VALUES (?, ?)", (username, hash_password(secrets.token_urlsafe(48))))
            user_id = int(con.execute("SELECT last_insert_rowid()").fetchone()[0])
            con.execute("INSERT INTO vault_google_identities(subject, user_id, email, name, picture) VALUES (?, ?, ?, ?, ?)", (subject, user_id, email, name, picture))
        encrypted = _fernet().encrypt(_create_session(con, user_id).encode()).decode()
        con.execute("UPDATE vault_google_states SET token_encrypted = ?, error = NULL WHERE state_hash = ?", (encrypted, _token_hash(state)))


def get_profile(user_id: int) -> dict[str, Any]:
    """Return profile metadata (including Google email, name, and avatar) for the active user."""
    with _connection() as con:
        user = con.execute("SELECT username FROM vault_users WHERE id = ?", (user_id,)).fetchone()
        if not user:
            raise LookupError("User not found")
        google = con.execute("SELECT email, name, picture FROM vault_google_identities WHERE user_id = ?", (user_id,)).fetchone()
    if google:
        return {
            "username": str(user["username"]),
            "provider": "google",
            "email": str(google["email"]),
            "name": str(google["name"] or ""),
            "picture": str(google["picture"] or ""),
        }
    return {"username": str(user["username"]), "provider": "local", "email": "", "name": "", "picture": ""}

def fail_google_login(state: str, message: str) -> None:
    with _connection() as con:
        con.execute("UPDATE vault_google_states SET error = ? WHERE state_hash = ?", (message[:200], _token_hash(state)))

def google_login_result(state: str) -> dict[str, str]:
    with _connection() as con:
        row = con.execute("SELECT expires_at, token_encrypted, error FROM vault_google_states WHERE state_hash = ?", (_token_hash(state),)).fetchone()
        if not row or datetime.fromisoformat(row["expires_at"]) <= datetime.now(timezone.utc):
            raise PermissionError("Google sign-in request is invalid or expired")
        if row["error"]:
            con.execute("DELETE FROM vault_google_states WHERE state_hash = ?", (_token_hash(state),))
            return {"status": "error", "detail": str(row["error"])}
        if not row["token_encrypted"]:
            return {"status": "pending"}
        token = _fernet().decrypt(row["token_encrypted"].encode()).decode()
        con.execute("DELETE FROM vault_google_states WHERE state_hash = ?", (_token_hash(state),))
        return {"status": "complete", "access_token": token}

def status(expiry_date: str | None, warning_days: int = DEFAULT_EXPIRY_WARNING_DAYS) -> str:
    if not expiry_date: return "NO EXPIRY"
    remaining = (date.fromisoformat(expiry_date) - date.today()).days
    if remaining <= 0: return "EXPIRED"
    return "EXPIRING SOON" if remaining <= warning_days else "ACTIVE"

def mask(secret: str) -> str:
    return f"{secret[:3]}{'•' * max(8, min(16, len(secret) - 3))}" if len(secret) > 3 else "••••••••"

def _row(row: sqlite3.Row, warning_days: int = DEFAULT_EXPIRY_WARNING_DAYS) -> dict[str, Any]:
    item = dict(row); item.pop("encrypted_key", None); item["status"] = status(item["expiry_date"], warning_days); item["masked_key"] = "••••••••••••••••"; return item

def list_keys(user_id: int, warning_days: int = DEFAULT_EXPIRY_WARNING_DAYS) -> list[dict[str, Any]]:
    with _connection() as con: rows = con.execute("SELECT * FROM api_keys WHERE user_id = ? ORDER BY updated_at DESC", (user_id,)).fetchall()
    return [_row(row, warning_days) for row in rows]

def save_key(user_id: int, data: dict[str, Any]) -> dict[str, Any]:
    encrypted = _fernet().encrypt(data["api_key"].encode()).decode()
    with _connection() as con:
        cur = con.execute("INSERT INTO api_keys(user_id, provider, name, description, encrypted_key, expiry_date, scopes) VALUES (?, ?, ?, ?, ?, ?, ?)", (user_id, data["provider"], data["name"], data.get("description", ""), encrypted, data.get("expiry_date"), data.get("scopes", "")))
        row = con.execute("SELECT * FROM api_keys WHERE id = ?", (cur.lastrowid,)).fetchone()
    return _row(row)

def update_key(user_id: int, key_id: int, data: dict[str, Any]) -> dict[str, Any]:
    fields = {k: v for k, v in data.items() if k in {"provider", "name", "description", "expiry_date", "scopes"} and v is not None}
    if not fields: raise ValueError("No metadata changes supplied")
    assignments = ", ".join(f"{k} = ?" for k in fields) + ", updated_at = CURRENT_TIMESTAMP"
    with _connection() as con:
        con.execute(f"UPDATE api_keys SET {assignments} WHERE id = ? AND user_id = ?", (*fields.values(), key_id, user_id))
        row = con.execute("SELECT * FROM api_keys WHERE id = ? AND user_id = ?", (key_id, user_id)).fetchone()
    if not row: raise LookupError("Key not found")
    return _row(row)

def delete_key(user_id: int, key_id: int) -> None:
    with _connection() as con:
        if not con.execute("DELETE FROM api_keys WHERE id = ? AND user_id = ?", (key_id, user_id)).rowcount: raise LookupError("Key not found")

def reveal_key(user_id: int, key_id: int) -> str:
    with _connection() as con: row = con.execute("SELECT encrypted_key FROM api_keys WHERE id = ? AND user_id = ?", (key_id, user_id)).fetchone()
    if not row: raise LookupError("Key not found")
    try: return _fernet().decrypt(row["encrypted_key"].encode()).decode()
    except InvalidToken as error: raise ValueError("Stored key cannot be decrypted") from error

SECRET_PATTERNS = [("OpenAI-style secret", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")), ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")), ("Generic assignment", re.compile(r"(?i)(?:api[_-]?key|secret|token)\s*[:=]\s*['\"]([^'\"\s]{12,})"))]
def scan_project(source_dir: str) -> list[dict[str, Any]]:
    root = Path(source_dir).resolve()
    if not root.is_dir(): raise ValueError("Source directory does not exist")
    findings = []
    for path in root.rglob("*"):
        if not path.is_file() or path.suffix.lower() not in {".py", ".js", ".ts", ".tsx", ".jsx", ".json", ".env", ".yaml", ".yml"}: continue
        try: lines = path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError): continue
        for number, line in enumerate(lines, 1):
            for title, pattern in SECRET_PATTERNS:
                match = pattern.search(line)
                if match:
                    value = match.group(1) if match.lastindex else match.group(0)
                    findings.append({"title": "Potential Secret Exposure", "kind": title, "file": str(path), "line": number, "value": mask(value), "severity": "HIGH", "recommendation": "Move the secret to secure storage or environment configuration."})
    return findings
