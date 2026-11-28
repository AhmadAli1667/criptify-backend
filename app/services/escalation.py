"""
Permission routing and escalation.
A request first goes to the file owner. If nobody answers within ESCALATION_HOURS,
it moves up one tier, and anyone of that tier or higher can decide.
The requester never sees who the approvers are.
"""
from app.core.clock import hours_ago, now
from app.core.config import ESCALATION_HOURS, MAX_TIER
from app.core.db import supabase
from app.services import audit


def can_decide(request: dict, file: dict, user: dict) -> bool:
    if user["id"] == request["requester_id"]:
        return False
    if user["id"] == file["owner_id"]:
        return True
    return request["escalation_level"] > 0 and user["tier"] >= request["approver_tier"]


def run() -> int:
    """Escalate every overdue pending request. Returns how many moved."""
    overdue = (
        supabase.table("access_requests").select("*")
        .eq("status", "pending")
        .lt("last_escalated_at", hours_ago(ESCALATION_HOURS))
        .execute().data
    )
    moved = 0
    for r in overdue:
        if r["escalation_level"] > 0 and r["approver_tier"] >= MAX_TIER:
            continue  # already at the top
        new_tier = min(r["approver_tier"] + 1, MAX_TIER)
        supabase.table("access_requests").update({
            "approver_tier": new_tier,
            "escalation_level": r["escalation_level"] + 1,
            "last_escalated_at": now().isoformat(),
        }).eq("id", r["id"]).execute()
        audit.log("ESCALATED", file_id=r["file_id"], detail=f"No answer, sent to tier {new_tier}")
        moved += 1
    return moved
