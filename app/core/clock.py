"""
Time helpers. Everything is stored in UTC as ISO strings.
"""
from datetime import datetime, timedelta, timezone


def now() -> datetime:
    return datetime.now(timezone.utc)


def hours_from_now(hours: float) -> str:
    return (now() + timedelta(hours=hours)).isoformat()


def minutes_from_now(minutes: float) -> str:
    return (now() + timedelta(minutes=minutes)).isoformat()


def hours_ago(hours: float) -> str:
    return (now() - timedelta(hours=hours)).isoformat()


def is_past(iso: str) -> bool:
    return datetime.fromisoformat(iso) < now()
