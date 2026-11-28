"""
Fetch single rows by id, or fail with 404.
"""
from fastapi import HTTPException

from app.core.db import supabase


def get_row(table: str, row_id: str) -> dict:
    rows = supabase.table(table).select("*").eq("id", row_id).execute().data
    if not rows:
        raise HTTPException(404, "Not found")
    return rows[0]
