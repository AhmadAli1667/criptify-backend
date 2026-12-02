"""
Which files can be shown in the app's read-only viewer.
"""
from app.core.config import PREVIEW_TYPES


def can_preview(mime_type: str) -> bool:
    return mime_type.startswith(PREVIEW_TYPES)
