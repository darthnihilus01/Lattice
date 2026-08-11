"""
app/crypto.py — Envelope encryption helpers.

Security model
──────────────
• One master key lives in the environment (MASTER_ENCRYPTION_KEY).
  It is used *only* to wrap/unwrap per-user data keys.  It never
  encrypts observation content directly.

• At registration a random 32-byte data key is generated for each user.
  It is immediately wrapped (encrypted) with the master key and the
  ciphertext is stored in users.encryption_key_encrypted.
  The plaintext data key is NEVER written anywhere — not to the DB,
  not to a module-level variable, not to a cache.

• Per request, a router calls `unwrap_key(user.encryption_key_encrypted)`
  to recover the data key in a local variable.  The variable goes out of
  scope at the end of the request.  Even if a connection pool later serves
  a different user's request on the same thread, no key material leaks.

• All encryption uses AES-256-GCM (authenticated encryption).  A random
  96-bit nonce is generated for every encrypt() call, so the same plaintext
  never produces the same ciphertext.

Wire format for stored ciphertext strings
──────────────────────────────────────────
  "<nonce_b64>:<tag_b64>:<ciphertext_b64>"

Both wrap_key() and encrypt() use this format.
"""

import base64
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ── Internal helpers ──────────────────────────────────────────────────────────


def _encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode()


def _decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s.encode())


def _master_key_bytes(master_key_hex: str) -> bytes:
    """Decode the hex master key to raw bytes. Validates length."""
    raw = bytes.fromhex(master_key_hex)
    if len(raw) != 32:
        raise ValueError(
            "MASTER_ENCRYPTION_KEY must be exactly 32 bytes (64 hex chars). "
            f"Got {len(raw)} bytes."
        )
    return raw


def _aes_gcm_encrypt(plaintext: bytes, key: bytes) -> str:
    """
    Encrypt *plaintext* with *key* using AES-256-GCM.

    Returns "<nonce_b64>:<ciphertext_with_tag_b64>".
    The GCM tag is appended to the ciphertext by the AESGCM class.
    """
    nonce = os.urandom(12)  # 96-bit nonce — recommended for GCM
    aesgcm = AESGCM(key)
    ct = aesgcm.encrypt(nonce, plaintext, associated_data=None)
    return f"{_encode(nonce)}:{_encode(ct)}"


def _aes_gcm_decrypt(token: str, key: bytes) -> bytes:
    """
    Decrypt a token produced by _aes_gcm_encrypt.

    Raises cryptography.exceptions.InvalidTag if the ciphertext has been
    tampered with (authenticated encryption guarantee).
    """
    parts = token.split(":", 1)
    if len(parts) != 2:
        raise ValueError(f"Malformed ciphertext token: expected 2 parts, got {len(parts)}")
    nonce, ct = _decode(parts[0]), _decode(parts[1])
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ct, associated_data=None)


# ── Public API ────────────────────────────────────────────────────────────────


def generate_data_key() -> bytes:
    """
    Generate a fresh random 32-byte data key for a new user.

    The caller is responsible for immediately passing this to wrap_key()
    and NOT storing the plaintext bytes anywhere persistent.
    """
    return os.urandom(32)


def wrap_key(raw_key: bytes, master_key_hex: str) -> str:
    """
    Encrypt *raw_key* with the master key.

    Returns an opaque string safe to store in users.encryption_key_encrypted.
    The plaintext key is never stored.
    """
    master = _master_key_bytes(master_key_hex)
    return _aes_gcm_encrypt(raw_key, master)


def unwrap_key(wrapped: str, master_key_hex: str) -> bytes:
    """
    Decrypt *wrapped* (from users.encryption_key_encrypted) to recover the
    raw 32-byte data key.

    IMPORTANT: Store the return value only in a local variable.
    Do NOT assign it to a module-level name, a cache, or any object
    whose lifetime exceeds the current request.
    """
    master = _master_key_bytes(master_key_hex)
    return _aes_gcm_decrypt(wrapped, master)


def encrypt(plaintext: str, data_key: bytes) -> str:
    """
    Encrypt *plaintext* with the user's *data_key*.

    Returns an opaque string suitable for storage in encrypted text columns.
    """
    return _aes_gcm_encrypt(plaintext.encode(), data_key)


def decrypt(token: str, data_key: bytes) -> str:
    """
    Decrypt a value produced by encrypt().

    Raises ValueError / cryptography.exceptions.InvalidTag on any
    tampering or key mismatch.
    """
    return _aes_gcm_decrypt(token, data_key).decode()
