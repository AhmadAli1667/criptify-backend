"""
Broadcasts. Tier 2+ can post guidelines; everyone can read them.
"""
from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from app.core.auth import current_user, require_tier
from app.core.db import supabase
from app.services import audit

router = APIRouter(prefix="/broadcasts", tags=["broadcasts"])


class NewBroadcast(BaseModel):
    message: str = Field(min_length=1, max_length=1000)


@router.get("")
def list_broadcasts(user=Depends(current_user)):
    return (
        supabase.table("broadcasts").select("id, message, created_at, profiles(email)")
        .order("created_at", desc=True).limit(50).execute().data
    )


@router.post("")
def post_broadcast(body: NewBroadcast, user=Depends(current_user)):
    require_tier(user, 2)
    supabase.table("broadcasts").insert({"author_id": user["id"], "message": body.message}).execute()
    audit.log("BROADCAST", user["id"], detail=body.message[:80])
    return {"ok": True}
