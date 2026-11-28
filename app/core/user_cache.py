"""
Short memory of logged-in users, so most requests skip the two Supabase lookups.
Keyed by the SHA-256 of the login token. Entries expire after USER_CACHE_SECONDS;
a tier change forgets that user at once.
"""
import time

from app.core.config import USER_CACHE_SECONDS
from app.crypto.hashing import sha256

_users: dict[str, tuple[float, dict]] = {}


def get(token: str) -> dict | None:
    hit = _users.get(sha256(token.encode()))
    if hit and hit[0] > time.time():
        return hit[1]
    return None


def put(token: str, profile: dict) -> None:
    now = time.time()
    for key, (expires, _) in list(_users.items()):
        if expires <= now:
            _users.pop(key, None)
    _users[sha256(token.encode())] = (now + USER_CACHE_SECONDS, profile)


def forget(user_id: str) -> None:
    for key, (_, profile) in list(_users.items()):
        if profile["id"] == user_id:
            _users.pop(key, None)
