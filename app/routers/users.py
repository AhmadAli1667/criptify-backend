"""
Users. Anyone can read their own profile; admins list users and change tiers.
Private keys are never returned.
"""
from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from app.core import user_cache
from app.core.auth import current_user, require_tier
from app.core.config import MAX_TIER
from app.core.db import supabase
from app.services import audit

router = APIRouter(prefix="/users", tags=["users"])

PUBLIC_FIELDS = "id, email, tier, created_at"


class TierChange(BaseModel):
    tier: int = Field(ge=1, le=MAX_TIER)


@router.get("/me")
def me(user=Depends(current_user)):
    return {"id": user["id"], "email": user["email"], "tier": user["tier"]}


@router.get("")
def list_users(user=Depends(current_user)):
    require_tier(user, MAX_TIER)
    return supabase.table("profiles").select(PUBLIC_FIELDS).order("created_at").execute().data


@router.patch("/{user_id}/tier")
def change_tier(user_id: str, body: TierChange, user=Depends(current_user)):
    require_tier(user, MAX_TIER)
    supabase.table("profiles").update({"tier": body.tier}).eq("id", user_id).execute()
    user_cache.forget(user_id)
    audit.log("TIER_CHANGED", user["id"], detail=f"user {user_id} -> tier {body.tier}")
    return {"ok": True}
