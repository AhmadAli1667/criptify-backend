"""
Time-limited access tokens.
The raw token is given to the requester; the database keeps only its SHA-256 hash.
"""
import secrets

from app.core.clock import now
from app.core.db import supabase
from app.crypto.hashing import sha256
from app.services.lookup import get_row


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


def request_for(raw: str, file_id: str, user_id: str) -> dict | None:
    """The access request behind a live token, or None if the token is wrong or expired."""
    rows = (
        supabase.table("access_tokens").select("request_id")
        .eq("token_hash", sha256(raw.encode()))
        .eq("file_id", file_id)
        .eq("user_id", user_id)
        .gt("expires_at", now().isoformat())
        .execute().data
    )
    return get_row("access_requests", rows[0]["request_id"]) if rows else None


def use_once(request_id: str) -> bool:
    """Marks a download request as used. False if it was already used (one download only)."""
    rows = (
        supabase.table("access_requests").update({"used_at": now().isoformat()})
        .eq("id", request_id).is_("used_at", "null")
        .execute().data
    )
    return bool(rows)
