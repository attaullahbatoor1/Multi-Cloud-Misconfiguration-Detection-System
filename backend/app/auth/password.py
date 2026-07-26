"""Password hashing utilities using bcrypt directly."""
import asyncio
import bcrypt


def hash_password(password: str) -> str:
    """Hash a password using bcrypt."""
    return bcrypt.hashpw(
        password.encode("utf-8"),
        bcrypt.gensalt(rounds=12),
    ).decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plain password against a hashed password."""
    if not plain_password or not hashed_password:
        return False

    if isinstance(hashed_password, bytes):
        hashed_password = hashed_password.decode("utf-8")

    try:
        return bcrypt.checkpw(
            plain_password.encode("utf-8"),
            hashed_password.encode("utf-8"),
        )
    except (ValueError, TypeError):
        return False


async def hash_password_async(password: str) -> str:
    """Run bcrypt hashing in a thread so the event loop is not blocked."""
    return await asyncio.to_thread(hash_password, password)


async def verify_password_async(plain_password: str, hashed_password: str) -> bool:
    """Run bcrypt verification in a thread so the event loop is not blocked."""
    return await asyncio.to_thread(verify_password, plain_password, hashed_password)
