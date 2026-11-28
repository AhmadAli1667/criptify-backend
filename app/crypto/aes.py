"""
AES-256-GCM. Encrypts file contents and users' private keys.
Stored format: 12-byte nonce + ciphertext (GCM tag included, so tampering is detected).
"""
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def new_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def encrypt(key: bytes, data: bytes) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, data, None)


def decrypt(key: bytes, blob: bytes) -> bytes:
    return AESGCM(key).decrypt(blob[:12], blob[12:], None)
