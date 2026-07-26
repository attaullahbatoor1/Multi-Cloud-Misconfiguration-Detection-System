"""In-memory login rate limiting (use Redis in production)."""
from datetime import datetime, timedelta, timezone
from typing import Dict

login_attempts: Dict[str, list] = {}


def is_rate_limited(identifier: str, max_attempts: int = 5, window_minutes: int = 15) -> bool:
    """Return True if identifier has exceeded the failed-login rate limit."""
    now = datetime.now(timezone.utc)

    if identifier not in login_attempts:
        return False

    login_attempts[identifier] = [
        attempt for attempt in login_attempts[identifier]
        if now - attempt < timedelta(minutes=window_minutes)
    ]

    return len(login_attempts[identifier]) >= max_attempts


def record_failed_attempt(identifier: str, window_minutes: int = 15) -> None:
    """Record a failed login attempt for rate limiting."""
    now = datetime.now(timezone.utc)

    if identifier not in login_attempts:
        login_attempts[identifier] = []

    login_attempts[identifier] = [
        attempt for attempt in login_attempts[identifier]
        if now - attempt < timedelta(minutes=window_minutes)
    ]
    login_attempts[identifier].append(now)


def clear_rate_limit(identifier: str) -> None:
    """Clear failed-login attempts after a successful login or password reset."""
    login_attempts.pop(identifier, None)
