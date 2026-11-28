"""
Audit trail. Every upload, request, decision, download and failure is recorded.
"""
from app.core.db import supabase


def log(action: str, user_id: str | None = None, file_id: str | None = None, detail: str = "") -> None:
    supabase.table("audit_logs").insert(
        {"action": action, "user_id": user_id, "file_id": file_id, "detail": detail}
    ).execute()
