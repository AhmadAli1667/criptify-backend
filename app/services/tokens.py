"""
Time-limited access tokens.
The raw token is given to the requester; the database keeps only its SHA-256 hash.
"""
import secrets

from app.core.clock import now
from app.core.db import supabase
from app.crypto.hashing import sha256


def issue(request: dict) -> str:
    raw = secrets.token_urlsafe(32)
    supabase.table("access_tokens").insert({
        "request_id": request["id"],
        "file_id": request["file_id"],
        "user_id": request["requester_id"],
        "token_hash": sha256(raw.encode()),
        "expires_at": request["expires_at"],
    }).execute()
    return raw


def is_valid(raw: str, file_id: str, user_id: str) -> bool:
    rows = (
        supabase.table("access_tokens").select("id")
        .eq("token_hash", sha256(raw.encode()))
        .eq("file_id", file_id)
        .eq("user_id", user_id)
        .gt("expires_at", now().isoformat())
        .execute().data
    )
    return bool(rows)
