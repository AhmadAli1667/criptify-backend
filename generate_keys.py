"""
Run once: python generate_keys.py
Prints the two secret keys to paste into .env (and Render's environment settings).
"""
import base64
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
pem = key.private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption(),
).decode()

print("SERVER_RSA_PRIVATE_KEY=" + pem.strip().replace("\n", "\\n"))
print("KEY_ENCRYPTION_KEY=" + base64.b64encode(os.urandom(32)).decode())
