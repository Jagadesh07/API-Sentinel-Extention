"""Cryptographic primitives for the API-Sentinel Vault.

Preserves full compatibility with existing Fernet ciphertext (version 1) and
existing salted hashlib.scrypt password hashes (n=2**14, r=8, p=1).
Supports optional versioned key rotation via API_SENTINEL_VAULT_ACTIVE_VERSION
and API_SENTINEL_VAULT_KEY_V<N> environment variables without invalidating
previously encrypted records.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets

from cryptography.fernet import Fernet, InvalidToken

from .db import VaultConfigurationError

_VERSION_KEY_PATTERN = re.compile(r"^API_SENTINEL_VAULT_KEY_V([1-9][0-9]*)$")


def _load_keyring() -> tuple[dict[int, Fernet], int]:
    """Load configured Fernet keys mapped by integer version.

    Never auto-generates an ephemeral key; fails closed if missing or invalid.
    """
    keys: dict[int, Fernet] = {}
    primary = (os.getenv("API_SENTINEL_VAULT_KEY") or "").strip()
    if primary:
        try:
            keys[1] = Fernet(primary.encode("utf-8"))
        except Exception as err:
            raise VaultConfigurationError(
                "API_SENTINEL_VAULT_KEY is not a valid Fernet key."
            ) from err

    for env_name, env_value in os.environ.items():
        match = _VERSION_KEY_PATTERN.match(env_name)
        if not match or not env_value.strip():
            continue
        version = int(match.group(1))
        try:
            keys[version] = Fernet(env_value.strip().encode("utf-8"))
        except Exception as err:
            raise VaultConfigurationError(
                f"{env_name} is not a valid Fernet key."
            ) from err

    if not keys:
        raise VaultConfigurationError(
            "API_SENTINEL_VAULT_KEY must be set to a persistent Fernet key before using the vault."
        )

    raw_active = (os.getenv("API_SENTINEL_VAULT_ACTIVE_VERSION") or "").strip()
    if raw_active:
        try:
            active = int(raw_active)
        except ValueError as err:
            raise VaultConfigurationError(
                "API_SENTINEL_VAULT_ACTIVE_VERSION must be a positive integer."
            ) from err
        if active not in keys:
            raise VaultConfigurationError(
                f"Active encryption key version {active} is not configured."
            )
    else:
        active = max(keys.keys())

    return keys, active


def active_key_version() -> int:
    _keys, active = _load_keyring()
    return active


def encrypt_secret(plaintext: str) -> tuple[str, int]:
    """Encrypt a secret using the active Fernet key version."""
    if not plaintext:
        raise ValueError("Secret value cannot be empty.")
    keys, active = _load_keyring()
    ciphertext = keys[active].encrypt(plaintext.encode("utf-8")).decode("utf-8")
    return ciphertext, active


def decrypt_secret(ciphertext: str, key_version: int = 1) -> str:
    """Decrypt a Fernet-encrypted secret using its recorded version or fallback ring."""
    keys, _active = _load_keyring()
    order: list[int] = []
    if key_version in keys:
        order.append(key_version)
    order.extend(v for v in sorted(keys.keys(), reverse=True) if v != key_version)

    raw = ciphertext.encode("utf-8")
    for ver in order:
        try:
            return keys[ver].decrypt(raw).decode("utf-8")
        except InvalidToken:
            continue
    raise ValueError("Stored key cannot be decrypted with the configured vault encryption key(s).")


def can_decrypt_secret(ciphertext: str, key_version: int = 1) -> bool:
    """Verify decryption compatibility without returning or exposing the secret."""
    try:
        decrypt_secret(ciphertext, key_version)
        return True
    except ValueError:
        return False


def hash_password(password: str, salt: bytes | None = None) -> str:
    """Hash a password with salted scrypt (n=2**14, r=8, p=1), matching existing vault format."""
    salt = salt or secrets.token_bytes(16)
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1)
    return f"{base64.b64encode(salt).decode('ascii')}${base64.b64encode(derived).decode('ascii')}"


def verify_password(password: str, encoded: str) -> bool:
    """Constant-time password verification against a stored scrypt hash."""
    try:
        salt_b64, _digest_b64 = encoded.split("$", 1)
        candidate = hash_password(password, base64.b64decode(salt_b64))
        return hmac.compare_digest(candidate, encoded)
    except Exception:
        return False


def token_hash(token: str) -> str:
    """One-way SHA-256 hash for opaque session tokens and OAuth state values."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def generate_opaque_token() -> str:
    return secrets.token_urlsafe(32)


def generate_internal_api_key(prefix: str = "asv") -> str:
    """Generate a cryptographically secure API-Sentinel internal key.

    Note: This is exclusively for API-Sentinel-issued tokens and never claims to
    generate valid third-party provider credentials.
    """
    clean_prefix = re.sub(r"[^a-z0-9]", "", prefix.lower())[:8] or "asv"
    return f"{clean_prefix}_{secrets.token_urlsafe(32)}"


def mask_secret(secret: str) -> str:
    """Produce a safe non-recoverable masked identifier for display and storage."""
    if len(secret) >= 12:
        return f"{secret[:3]}{'•' * 12}"
    return "••••••••••••••••"
