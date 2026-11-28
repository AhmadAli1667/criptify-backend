"""
Base64 helpers. Binary values (keys, signatures) are stored as text in the database.
"""
import base64


def to_b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def from_b64(text: str) -> bytes:
    return base64.b64decode(text)
