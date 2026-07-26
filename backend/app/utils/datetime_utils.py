"""Datetime helpers for MongoDB-safe UTC handling."""
from datetime import datetime, timezone


def utc_now() -> datetime:
    """Current UTC time stored as naive datetime for MongoDB."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def as_utc(dt: datetime) -> datetime:
    """Normalize a datetime to UTC-aware for safe comparisons."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)
