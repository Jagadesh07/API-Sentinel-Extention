import sqlite3
from cryptography.fernet import Fernet
from backend.app import storage, vault

def setup_vault(monkeypatch, tmp_path):
    monkeypatch.setattr(storage, "DB_PATH", tmp_path / "vault.db")
    monkeypatch.setattr(vault, "DB_PATH", tmp_path / "vault.db")
    monkeypatch.setenv("API_SENTINEL_VAULT_KEY", Fernet.generate_key().decode())

def test_vault_encrypts_masks_and_requires_reauth(monkeypatch, tmp_path):
    setup_vault(monkeypatch, tmp_path); vault.register("tester", "a-safe-test-password")
    token = vault.login("tester", "a-safe-test-password"); user = vault.current_user(token)
    created = vault.save_key(user, {"provider":"Example", "name":"test", "api_key":"FAKE_TEST_API_KEY_12345", "expiry_date":None})
    assert created["masked_key"] != "FAKE_TEST_API_KEY_12345"
    with sqlite3.connect(storage.DB_PATH) as con: encrypted = con.execute("SELECT encrypted_key FROM api_keys").fetchone()[0]
    assert encrypted != "FAKE_TEST_API_KEY_12345"
    try: vault.current_user(token, require_reauth=True); assert False
    except PermissionError: pass
    vault.reauthenticate(token, "a-safe-test-password")
    assert vault.reveal_key(vault.current_user(token, require_reauth=True), created["id"]) == "FAKE_TEST_API_KEY_12345"

def test_expiry_and_secret_scanner(monkeypatch, tmp_path):
    setup_vault(monkeypatch, tmp_path)
    assert vault.status(None) == "NO EXPIRY" and vault.status("2000-01-01") == "EXPIRED"
    project = tmp_path / "project"; project.mkdir(); (project / "config.ts").write_text("const token = 'sk_FAKE_TEST_SECRET_123456789';")
    findings = vault.scan_project(str(project))
    assert findings and "FAKE_TEST_SECRET" not in findings[0]["value"]

def test_google_login_handoff(monkeypatch, tmp_path):
    monkeypatch.setattr(storage, "DB_PATH", tmp_path / "vault.db")
    monkeypatch.setattr(vault, "DB_PATH", tmp_path / "vault.db")
    monkeypatch.setenv("API_SENTINEL_VAULT_KEY", Fernet.generate_key().decode())
    state, nonce = vault.create_google_state()
    assert vault.google_nonce(state) == nonce
    vault.complete_google_login(state, "google-subject-123", "person@example.test", "Test Person", "https://example.test/avatar.png")
    result = vault.google_login_result(state)
    assert result["status"] == "complete"
    user_id = vault.current_user(result["access_token"])
    assert user_id
    profile = vault.get_profile(user_id)
    assert profile["provider"] == "google"
    assert profile["email"] == "person@example.test"
    assert profile["name"] == "Test Person"
    assert profile["picture"] == "https://example.test/avatar.png"
    try: vault.google_login_result(state); assert False
    except PermissionError: pass
