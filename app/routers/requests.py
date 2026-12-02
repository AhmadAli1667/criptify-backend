"""
Access request routes.
Requester: ask for a file (preview or download), see own requests, claim a token once approved.
Approver:  inbox of requests they may decide (owner first, higher tiers after escalation).
           An approver can turn a download request into preview only.
"""
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from app.core.auth import current_user, require_tier
from app.core.clock import hours_from_now, is_past, minutes_from_now, now
from app.core.config import MAX_TIER, PREVIEW_MINUTES, TOKEN_HOURS
from app.core.db import supabase
from app.services import audit, escalation, suspicious, tokens
from app.services.lookup import get_row
from app.services.preview import can_preview

router = APIRouter(prefix="/requests", tags=["requests"])


class NewRequest(BaseModel):
    file_id: str
    reason: str = ""
    mode: Literal["download", "preview"] = "download"


class Decision(BaseModel):
    approve: bool
    preview_only: bool = False


@router.post("")
def create_request(body: NewRequest, user=Depends(current_user)):
    f = get_row("files", body.file_id)
    if f["owner_id"] == user["id"]:
        raise HTTPException(400, "You own this file")
    if body.mode == "preview" and not can_preview(f["mime_type"]):
        raise HTTPException(400, "This file type cannot be previewed")

    pending = (
        supabase.table("access_requests").select("id")
        .eq("file_id", f["id"]).eq("requester_id", user["id"]).eq("status", "pending")
        .execute().data
    )
    if pending:
        raise HTTPException(400, "You already have a pending request for this file")

    owner = get_row("profiles", f["owner_id"])
    saved = supabase.table("access_requests").insert({
        "file_id": f["id"],
        "requester_id": user["id"],
        "reason": body.reason,
        "access_mode": body.mode,
        "approver_tier": owner["tier"],
        "last_escalated_at": now().isoformat(),
    }).execute().data[0]

    audit.log("ACCESS_REQUESTED", user["id"], f["id"], f"{body.mode}: {body.reason}")
    suspicious.check(user["id"])
    return {"id": saved["id"], "status": "pending", "mode": body.mode}


@router.get("/mine")
def my_requests(user=Depends(current_user)):
    return (
        supabase.table("access_requests")
        .select("id, file_id, status, reason, access_mode, used_at, escalation_level, expires_at, created_at, files(name, mime_type)")
        .eq("requester_id", user["id"]).order("created_at", desc=True).execute().data
    )


@router.get("/inbox")
def inbox(user=Depends(current_user)):
    rows = (
        supabase.table("access_requests")
        .select("*, files(name, owner_id, mime_type), requester:profiles!requester_id(email)")
        .eq("status", "pending").order("created_at").execute().data
    )
    return [r for r in rows if escalation.can_decide(r, r["files"], user)]


@router.post("/escalate-now")
def escalate_now(user=Depends(current_user)):
    """Admin demo button: run the escalation check immediately."""
    require_tier(user, MAX_TIER)
    return {"escalated": escalation.run()}


@router.post("/{request_id}/decide")
def decide(request_id: str, body: Decision, user=Depends(current_user)):
    r = get_row("access_requests", request_id)
    if r["status"] != "pending":
        raise HTTPException(400, "Already decided")
    f = get_row("files", r["file_id"])
    if not escalation.can_decide(r, f, user):
        raise HTTPException(403, "You cannot decide this request")

    requester = get_row("profiles", r["requester_id"])
    update = {
        "status": "approved" if body.approve else "denied",
        "decided_by": user["id"],
        "decided_at": now().isoformat(),
    }
    if body.approve:
        update["expires_at"] = hours_from_now(TOKEN_HOURS[requester["tier"]])
        if body.preview_only:
            if not can_preview(f["mime_type"]):
                raise HTTPException(400, "This file type cannot be previewed")
            update["access_mode"] = "preview"
    supabase.table("access_requests").update(update).eq("id", request_id).execute()

    mode = update.get("access_mode", r["access_mode"])
    action = "ACCESS_GRANTED" if body.approve else "ACCESS_DENIED"
    detail = f"{mode} for {requester['email']}" if body.approve else f"for {requester['email']}"
    audit.log(action, user["id"], r["file_id"], detail)
    return {"status": update["status"], "mode": mode}


@router.post("/{request_id}/token")
def claim_token(request_id: str, user=Depends(current_user)):
    r = get_row("access_requests", request_id)
    if r["requester_id"] != user["id"]:
        raise HTTPException(403, "Not your request")
    if r["status"] != "approved":
        raise HTTPException(400, "Request is not approved")
    if is_past(r["expires_at"]):
        raise HTTPException(410, "Access has expired")
    if r["access_mode"] == "download" and r["used_at"]:
        raise HTTPException(410, "Already downloaded. Request the file again for another copy.")

    if r["access_mode"] == "preview" and not r["used_at"]:
        # The preview clock starts the first time it is opened.
        r["used_at"] = now().isoformat()
        r["expires_at"] = minutes_from_now(PREVIEW_MINUTES[user["tier"]])
        supabase.table("access_requests").update(
            {"used_at": r["used_at"], "expires_at": r["expires_at"]}
        ).eq("id", request_id).execute()

    raw = tokens.issue(r)
    audit.log("TOKEN_ISSUED", user["id"], r["file_id"], f"{r['access_mode']}, expires {r['expires_at']}")
    return {"token": raw, "mode": r["access_mode"], "expires_at": r["expires_at"]}
