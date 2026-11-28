"""
Login check for protected routes.
The frontend logs in with Supabase Auth and sends its JWT. We verify it here and
load the user's profile (tier + keys). First login creates the profile and RSA keys.
Recent logins are remembered for a few minutes (user_cache) to keep requests fast.
"""
from fastapi import Header, HTTPException

from app.core import user_cache
from app.core.db import supabase
from app.services.keys import create_user_keys


def current_user(authorization: str | None = Header(None)) -> dict:
    if not authorization:
        raise HTTPException(401, "Login required")
    token = authorization.removeprefix("Bearer ").strip()

    cached = user_cache.get(token)
    if cached:
        return cached
    profile = _load_profile(token)
    user_cache.put(token, profile)
    return profile


def _load_profile(token: str) -> dict:
    try:
        user = supabase.auth.get_user(token).user
    except Exception:
        user = None
    if user is None:
        raise HTTPException(401, "Invalid or expired login")

    rows = supabase.table("profiles").select("*").eq("id", user.id).execute().data
    if rows:
        return rows[0]

    public_key, private_key_enc = create_user_keys()
    profile = {
        "id": user.id,
        "email": user.email,
        "tier": 1,
        "public_key": public_key,
        "private_key_enc": private_key_enc,
    }
    supabase.table("profiles").insert(profile).execute()
    return profile


def require_tier(user: dict, tier: int) -> None:
    if user["tier"] < tier:
        raise HTTPException(403, f"Tier {tier} or higher required")
