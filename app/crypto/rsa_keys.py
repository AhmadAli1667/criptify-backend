"""
RSA-2048. Creates key pairs and wraps/unwraps AES keys with the server key (OAEP).
"""
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from app.core.config import SERVER_RSA_PRIVATE_KEY

OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def new_key_pair() -> tuple[str, str]:
    """Return (private_pem, public_pem)."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    public_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()
    return private_pem, public_pem


def load_private(pem: str):
    return serialization.load_pem_private_key(pem.encode(), password=None)


def load_public(pem: str):
    return serialization.load_pem_public_key(pem.encode())


_server_key = load_private(SERVER_RSA_PRIVATE_KEY)


def wrap_key(aes_key: bytes) -> bytes:
    return _server_key.public_key().encrypt(aes_key, OAEP)


def unwrap_key(wrapped: bytes) -> bytes:
    return _server_key.decrypt(wrapped, OAEP)
