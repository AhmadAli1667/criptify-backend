"""
Per-user signing keys. Created on first login.
The private key is stored AES-encrypted with the server's key-encryption key.
"""
from app.core.config import KEY_ENCRYPTION_KEY
from app.crypto import aes, rsa_keys
from app.crypto.encoding import from_b64, to_b64

KEK = from_b64(KEY_ENCRYPTION_KEY)


def create_user_keys() -> tuple[str, str]:
    """Return (public_pem, encrypted_private_key)."""
    private_pem, public_pem = rsa_keys.new_key_pair()
    return public_pem, to_b64(aes.encrypt(KEK, private_pem.encode()))


def user_private_key(profile: dict) -> str:
    return aes.decrypt(KEK, from_b64(profile["private_key_enc"])).decode()
