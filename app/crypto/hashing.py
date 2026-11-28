"""
SHA-256 hashing. Used for file integrity checks and for storing tokens safely.
"""
import hashlib


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
