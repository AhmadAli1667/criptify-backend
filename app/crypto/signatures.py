"""
Digital signatures (RSA-PSS + SHA-256).
The uploader signs the file's hash. Anyone can verify it with the uploader's public key.
"""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

from app.crypto.rsa_keys import load_private, load_public

PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)


def sign(private_pem: str, message: bytes) -> bytes:
    return load_private(private_pem).sign(message, PSS, hashes.SHA256())


def verify(public_pem: str, message: bytes, signature: bytes) -> bool:
    try:
        load_public(public_pem).verify(signature, message, PSS, hashes.SHA256())
        return True
    except InvalidSignature:
        return False
