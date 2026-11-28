"""
Full audit log. Admins (tier 3) only.
"""
from fastapi import APIRouter, Depends

from app.core.auth import current_user, require_tier
from app.core.config import MAX_TIER
from app.core.db import supabase

router = APIRouter(prefix="/audit", tags=["audit"])


@router.get("")
def all_logs(user=Depends(current_user)):
    require_tier(user, MAX_TIER)
    return (
        supabase.table("audit_logs").select("*, profiles(email), files(name)")
        .order("created_at", desc=True).limit(200).execute().data
    )
