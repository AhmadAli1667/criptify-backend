"""
Suspicious activity detection.
Flags a user who, within 10 minutes, uses 5+ invalid tokens or sends 10+ access requests.
The flag is written to the audit log as SUSPICIOUS (shown in red to admins).
"""
from app.core.clock import hours_ago
from app.core.db import supabase
from app.services import audit

LIMITS = {"INVALID_TOKEN": 5, "ACCESS_REQUESTED": 10}


def check(user_id: str) -> None:
    rows = (
        supabase.table("audit_logs").select("action")
        .eq("user_id", user_id)
        .gte("created_at", hours_ago(10 / 60))
        .execute().data
    )
    actions = [r["action"] for r in rows]
    if "SUSPICIOUS" in actions:
        return  # already flagged recently
    for action, limit in LIMITS.items():
        count = actions.count(action)
        if count >= limit:
            audit.log("SUSPICIOUS", user_id=user_id, detail=f"{count}x {action} in 10 minutes")
            return
